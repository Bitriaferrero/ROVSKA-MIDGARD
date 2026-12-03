#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMB con smbmap: permisos anónimos sobre los recursos compartidos.

Complementa a ``enum4linux-ng`` con una segunda vía cuando el servidor SMB
responde de forma parcial. Solo usa credenciales vacías (sesión nula) y no
intenta fuerza bruta: eso queda para el adaptador de Hydra.
"""

from __future__ import annotations

import re

from ..models import Host
from .base import Tool, ToolContext, ToolResult, ToolSpec, finding


PERMISSION_RE = re.compile(r"^[A-Z][A-Z ,]*$")
IGNORED_SHARES = {"ipc$", "print$"}
FAILED_MARKERS = (
    "status_logon_failure",
    "status_access_denied",
    "logon failure",
    "access is denied",
    "authentication error",
    "invalid credentials",
)


class SmbMapTool(Tool):
    spec = ToolSpec(
        name="smbmap",
        binary="smbmap",
        category="infra",
        description="Permisos de recursos SMB y sesión nula con smbmap.",
        phase="recon",
        profiles=("infra", "deep", "attack"),
        attack=("T1135", "T1021.002"),
    )

    def run(self, ctx: ToolContext) -> ToolResult:
        if not self.available(ctx.runner):
            return self.missing(ctx)
        result = ToolResult(tool=self.name)
        for host in ctx.hosts:
            if not any(port.port in {139, 445} for port in host.ports):
                continue
            self._scan(ctx, host, result)
        return result

    def _scan(self, ctx: ToolContext, host: Host, result: ToolResult) -> None:
        argv = [
            "smbmap",
            "-H",
            host.ip,
            "-u",
            "",
            "-p",
            "",
            "--no-banner",
            "-q",
        ]
        cmd = ctx.run(argv, timeout=min(ctx.timeout, 120))
        shares = parse_shares(cmd.output)
        info = {
            "shares": shares,
            "read": sum(1 for item in shares if "READ" in item["permissions"]),
            "write": sum(1 for item in shares if "WRITE" in item["permissions"]),
        }
        result.meta.setdefault("smbmap", {})[host.ip] = info

        readable = [
            item
            for item in shares
            if item["name"].lower() not in IGNORED_SHARES
            and "READ" in item["permissions"]
        ]
        writable = [item for item in readable if "WRITE" in item["permissions"]]
        if writable:
            detail = ", ".join(f"{item['name']} ({item['permissions']})" for item in writable[:6])
            result.findings.append(
                finding(
                    "ALTO",
                    "Recurso SMB con escritura anónima",
                    host.ip,
                    f"{host.ip}:445 permite escribir sin credenciales en: {detail}.",
                    "Deshabilitar la sesión nula, revisar permisos NTFS y exigir autenticación.",
                    cwe=["CWE-284"],
                    tags=["smb", "valid-accounts"],
                    source="smbmap",
                    confidence="alta",
                )
            )
        elif readable:
            detail = ", ".join(
                f"{item['name']} ({item['permissions']})" for item in readable[:6]
            )
            result.findings.append(
                finding(
                    "MEDIO",
                    "Recursos SMB legibles sin credenciales",
                    host.ip,
                    f"{host.ip}:445 permite leer sin credenciales: {detail}.",
                    "Restringir la sesión nula y revisar qué información queda expuesta.",
                    cwe=["CWE-284"],
                    tags=["smb", "info-disclosure"],
                    source="smbmap",
                    confidence="alta",
                )
            )
        elif any(marker in cmd.output.lower() for marker in FAILED_MARKERS):
            result.good.append(
                f"{host.ip}: smbmap no obtuvo acceso anónimo a recursos SMB."
            )


def parse_shares(output: str) -> list[dict]:
    """Extrae nombre, permisos y comentario de la tabla de smbmap."""
    shares: list[dict] = []
    seen: set[str] = set()
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("[+]", "[-]", "[!]", "[*]", "Disk", "----")):
            continue
        parts = re.split(r"\t+|\s{2,}", line)
        if len(parts) < 2:
            continue
        name = parts[0].strip()
        permissions = " ".join(parts[1].strip().upper().split())
        if not name or name.lower() in seen or not PERMISSION_RE.match(permissions):
            continue
        seen.add(name.lower())
        shares.append(
            {
                "name": name,
                "permissions": permissions,
                "comment": parts[2].strip() if len(parts) > 2 else "",
            }
        )
    return shares
