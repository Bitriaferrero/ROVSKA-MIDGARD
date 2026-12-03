#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LDAP: comprobación de bind anónimo y contextos de nombres.

La consulta al rootDSE suele estar permitida por diseño; el hallazgo se emite
solo cuando además se puede consultar un ``namingContext`` real sin
credenciales. Nunca se prueban contraseñas: eso sería fuerza bruta.
"""

from __future__ import annotations

import re

from ..models import Host
from .base import Tool, ToolContext, ToolResult, ToolSpec, finding


CONTEXT_RE = re.compile(r"^namingContexts:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
DN_RE = re.compile(r"^dn:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
RESULT_RE = re.compile(r"^result:\s*0\s+Success", re.IGNORECASE | re.MULTILINE)
BIND_FAILURE_RE = re.compile(
    r"ldap_bind:.*(invalid credentials|strong\(er\) authentication required|unwilling to perform)",
    re.IGNORECASE,
)
FAILED_MARKERS = (
    "can't contact ldap server",
    "connection refused",
    "timed out",
    "no such file or directory",
)


class LdapTool(Tool):
    spec = ToolSpec(
        name="ldap",
        binary="ldapsearch",
        category="infra",
        description="Consulta LDAP: bind anónimo y contextos de nombres expuestos.",
        phase="recon",
        profiles=("infra", "deep", "attack"),
        attack=("T1087", "T1069.002"),
    )

    def run(self, ctx: ToolContext) -> ToolResult:
        if not self.available(ctx.runner):
            return self.missing(ctx)
        result = ToolResult(tool=self.name)
        for host in ctx.hosts:
            if not any(port.port in {389, 636} for port in host.ports):
                continue
            self._scan(ctx, host, result)
        return result

    def _scan(self, ctx: ToolContext, host: Host, result: ToolResult) -> None:
        ports = {port.port for port in host.ports}
        use_ldaps = 636 in ports and 389 not in ports
        scheme = "ldaps" if use_ldaps else "ldap"
        port = 636 if use_ldaps else 389
        env = {"LDAPTLS_REQCERT": "never"} if use_ldaps else None
        uri = f"{scheme}://{host.ip}:{port}"

        info = {"uri": uri, "naming_contexts": [], "base": "", "anonymous": False}
        base = str(ctx.options.get("ldap_base") or "").strip()
        contexts: list[str] = []
        if not base:
            output = self._run(
                ctx,
                [
                    "ldapsearch",
                    "-x",
                    "-LLL",
                    "-o",
                    "nettimeout=5",
                    "-H",
                    uri,
                    "-s",
                    "base",
                    "-b",
                    "",
                    "namingContexts",
                ],
                env,
            )
            if output is None:
                return
            contexts = _contexts(output)
            info["naming_contexts"] = contexts
            if not contexts:
                if _bind_rejected(output):
                    result.good.append(
                        f"{host.ip}: LDAP no permite consulta anónima de contextos."
                    )
                return
            base = contexts[0]

        output = self._run(
            ctx,
            [
                "ldapsearch",
                "-x",
                "-LLL",
                "-o",
                "nettimeout=5",
                "-H",
                uri,
                "-b",
                base,
                "-s",
                "base",
                "(objectClass=*)",
                "dn",
            ],
            env,
        )
        if output is None:
            return
        info["base"] = base
        anonymous = bool(RESULT_RE.search(output) or DN_RE.search(output))
        info["anonymous"] = anonymous
        if not anonymous:
            if _bind_rejected(output):
                result.good.append(
                    f"{host.ip}: LDAP rechaza el bind anónimo en {base}."
                )
            return

        context_text = ", ".join(contexts[:4]) if contexts else base
        result.findings.append(
            finding(
                "MEDIO",
                "LDAP permite bind anónimo",
                host.ip,
                f"{host.ip}:{port} permite consultar «{base}» sin credenciales "
                f"(contextos: {context_text}).",
                "Deshabilitar el bind anónimo, limitar la lectura del directorio y "
                "exigir autenticación; revisar qué atributos quedan expuestos.",
                cwe=["CWE-306"],
                tags=["ldap", "misconfig"],
                source="ldap",
                confidence="alta",
            )
        )
        result.meta.setdefault("ldap", {})[host.ip] = info

    def _run(self, ctx: ToolContext, argv: list[str], env: dict | None) -> str | None:
        cmd = ctx.run(argv, timeout=min(ctx.timeout, 60), env=env)
        output = cmd.output or ""
        if cmd.returncode != 0 and any(
            marker in output.lower() for marker in FAILED_MARKERS
        ):
            ctx.warn(f"ldap: {argv[-1]} no respondió ({cmd.returncode})")
            return None
        return output


def _contexts(output: str) -> list[str]:
    return [item.strip() for item in CONTEXT_RE.findall(output or "") if item.strip()]


def _bind_rejected(output: str) -> bool:
    return bool(BIND_FAILURE_RE.search(output or ""))
