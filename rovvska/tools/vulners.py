#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVEs conocidas vía la API de Vulners (la misma que usa ``vulners.nse``).

Se implementa como adaptador propio, en lugar de lanzar el script NSE, para
poder aplicar caché, deduplicación, presupuesto de consultas y un estado
honesto: si la API responde 403/429 o se agota el tiempo, el escaneo debe
decir «CVEs no consultadas», nunca fingir que no hay CVEs.
"""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from .. import db
from ..models import Host, Port
from .base import Tool, ToolContext, ToolResult, ToolSpec, finding


API_ENDPOINT = "https://vulners.com/api/v3/burp/software/"
# Es el User-Agent que usa vulners.nse. Con un UA genérico Cloudflare
# devuelve 403, así que no debe cambiarse sin probar el endpoint.
USER_AGENT = "Vulners NMAP Plugin 1.2"

DEFAULT_MIN_CVSS = 0.0
DEFAULT_MAX_QUERIES = 60
DEFAULT_TIMEOUT = 10
DEFAULT_BUDGET = 90
DEFAULT_CACHE_DAYS = 14.0
DEFAULT_MAX_CVES = 80

# nmap identifica algunos servicios con un nombre que Vulners no reconoce.
# Se prueban como respaldo, nunca en lugar del nombre original.
PRODUCT_ALIASES: dict[str, tuple[str, ...]] = {
    "mikrotik": ("RouterOS",),
}


class VulnersError(RuntimeError):
    """Fallo controlado al consultar la API."""


@dataclass(frozen=True)
class _Query:
    key: str
    kind: str  # "cpe" | "software"
    software: str
    version: str


@dataclass
class _Entry:
    ip: str
    port: Port
    label: str
    queries: list[_Query] = field(default_factory=list)
    effective_query: str = ""


@dataclass
class _State:
    results: dict[str, list[dict]] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    cache_hits: int = 0
    api_queries: int = 0
    max_queries: int = DEFAULT_MAX_QUERIES
    cache_ttl: float = DEFAULT_CACHE_DAYS
    deadline: float = 0.0


def _as_float(value, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _as_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def severity_for_cvss(score: float) -> str:
    """Escala CVSS 3.x/4.x a la severidad usada por ROVSKA."""
    if score >= 9.0:
        return "CRÍTICO"
    if score >= 7.0:
        return "ALTO"
    if score >= 4.0:
        return "MEDIO"
    if score > 0:
        return "BAJO"
    return "INFO"


def parse_cpe_version(cpe: str) -> str:
    """Extrae la versión de un CPE 2.2 (``cpe:/``) o 2.3 (``cpe:2.3:``)."""
    text = (cpe or "").strip()
    if not text:
        return ""
    if text.startswith("cpe:2.3:"):
        parts = text.split(":")
        candidate = parts[5] if len(parts) > 5 else ""
    elif text.startswith("cpe:/"):
        parts = text.split(":")
        candidate = parts[4] if len(parts) > 4 else ""
    else:
        return ""
    candidate = urllib.parse.unquote(candidate).strip()
    if candidate in {"", "*", "-"}:
        return ""
    return candidate


def normalize_bulletins(search: list) -> list[dict]:
    """Reduce la respuesta de Vulners a los campos que usa ROVSKA."""
    out: list[dict] = []
    seen: set[str] = set()
    for item in search or []:
        if not isinstance(item, dict):
            continue
        source = item.get("_source") if isinstance(item.get("_source"), dict) else {}
        bulletin_id = str(source.get("id") or item.get("id") or "").strip()
        if not bulletin_id or bulletin_id in seen:
            continue
        seen.add(bulletin_id)
        family = str(source.get("bulletinFamily") or "").strip().lower()
        cvss = source.get("cvss") if isinstance(source.get("cvss"), dict) else {}
        try:
            score = float(cvss.get("score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        out.append(
            {
                "id": bulletin_id,
                "family": family,
                "type": str(source.get("type") or ""),
                "cvss": score,
                "severity": str(cvss.get("severity") or ""),
                "is_exploit": family == "exploit",
            }
        )
    return out


class VulnersTool(Tool):
    spec = ToolSpec(
        name="vulners",
        binary="vulners",
        category="vuln",
        description=(
            "CVEs conocidas por CPE/producto+versión mediante la API de Vulners "
            "(caché, deduplicación y estado de consulta explícito)."
        ),
        phase="vuln",
        essential=True,
        profiles=("quick", "deep"),
        attack=("T1595", "T1596"),
    )

    def available(self, runner) -> bool:  # noqa: ARG002 - es una consulta HTTP
        return True

    def run(self, ctx: ToolContext) -> ToolResult:
        options = ctx.options or {}
        result = ToolResult(tool=self.name)
        enabled = options.get("vulners_enabled", True)
        if isinstance(enabled, str):
            enabled = enabled.strip().lower() not in {"0", "false", "no", "off"}
        if not enabled:
            result.skipped = True
            result.meta["reason"] = "desactivado por opción vulners_enabled"
            ctx.info("vulners: desactivado por opción; no se consulta la API")
            return result
        entries = self._collect(ctx)
        if not entries:
            result.skipped = True
            result.meta["reason"] = "sin servicios con CPE o producto+versión"
            ctx.info("vulners: no hay servicios con CPE o producto+versión; no se consulta la API")
            return result

        state = _State(
            max_queries=max(1, _as_int(options.get("vulners_max_queries"), DEFAULT_MAX_QUERIES)),
            cache_ttl=max(0.0, _as_float(options.get("vulners_cache_days"), DEFAULT_CACHE_DAYS)),
            deadline=time.monotonic()
            + max(5, _as_int(options.get("vulners_budget"), DEFAULT_BUDGET)),
        )
        min_cvss = _as_float(options.get("vulners_min_cvss"), DEFAULT_MIN_CVSS)
        max_cves = max(1, _as_int(options.get("vulners_max_cves"), DEFAULT_MAX_CVES))
        timeout = max(3, _as_int(options.get("vulners_timeout"), DEFAULT_TIMEOUT))

        consulted = 0
        unconsulted = 0
        for entry in entries:
            bulletins = self._resolve_entry(ctx, entry, state, timeout)
            if bulletins is None:
                unconsulted += 1
                continue
            consulted += 1
            self._add_finding(entry, bulletins, result, min_cvss=min_cvss, max_cves=max_cves)

        unique_queries = len({query.key for entry in entries for query in entry.queries})
        reasons: dict[str, int] = {}
        for reason in state.errors.values():
            reasons[reason] = reasons.get(reason, 0) + 1
        reason_text = "; ".join(f"{reason} (x{count})" for reason, count in sorted(reasons.items()))
        status = "ok" if unconsulted == 0 else ("partial" if consulted else "unconsulted")

        result.meta["vulners"] = {
            "status": status,
            "services": len(entries),
            "consulted_services": consulted,
            "unconsulted_services": unconsulted,
            "unique_queries": unique_queries,
            "api_queries": state.api_queries,
            "cache_hits": state.cache_hits,
            "failed_queries": len(state.errors),
            "failures": dict(state.errors),
        }
        ctx.info(
            f"vulners: {len(entries)} servicio(s), {unique_queries} consulta(s) únicas, "
            f"{state.api_queries} a la API, {state.cache_hits} desde caché, "
            f"{len(state.errors)} fallida(s)"
        )
        if unconsulted:
            message = f"CVEs no consultadas para {unconsulted} servicio(s): {reason_text}"
            ctx.warn(f"vulners: {message}")
            result.error = message
            if not consulted:
                result.ok = False

        self._write_evidence(ctx, entries, state, result)
        return result

    # -- recogida y resolución -----------------------------------------

    def _collect(self, ctx: ToolContext) -> list[_Entry]:
        entries: list[_Entry] = []
        for host in ctx.hosts or []:
            for port in host.ports or []:
                entry = self._entry(host, port)
                if entry is not None:
                    entries.append(entry)
        return entries

    def _entry(self, host: Host, port: Port) -> _Entry | None:
        product = (port.product or "").strip()
        version = (port.version or "").strip()
        queries: list[_Query] = []

        for cpe in port.cpe or []:
            cpe = (cpe or "").strip()
            cpe_version = parse_cpe_version(cpe)
            if not cpe or not cpe_version:
                continue
            queries.append(_Query(f"cpe:{cpe.lower()}", "cpe", cpe, cpe_version))
            break  # con un CPE válido es suficiente; el resto son variantes

        if product and version and product.lower() not in {"unknown", "tcpwrapped"}:
            queries.append(
                _Query(
                    f"sw:{product.lower()}|{version.lower()}",
                    "software",
                    product,
                    version,
                )
            )
            product_low = product.lower()
            for marker, aliases in PRODUCT_ALIASES.items():
                if marker not in product_low:
                    continue
                for alias in aliases:
                    queries.append(
                        _Query(
                            f"sw:{alias.lower()}|{version.lower()}",
                            "software",
                            alias,
                            version,
                        )
                    )

        # Sin duplicados dentro del mismo servicio.
        unique: list[_Query] = []
        seen: set[str] = set()
        for query in queries:
            if query.key not in seen:
                seen.add(query.key)
                unique.append(query)
        if not unique:
            return None

        label = " ".join(part for part in (product, version) if part).strip()
        if not label:
            label = (port.cpe or [""])[0] or port.service or "servicio"
        return _Entry(ip=host.ip, port=port, label=label, queries=unique)

    def _resolve_entry(
        self,
        ctx: ToolContext,
        entry: _Entry,
        state: _State,
        timeout: int,
    ) -> list[dict] | None:
        """Consulta las claves del servicio hasta obtener resultados.

        Devuelve ``None`` si *ninguna* consulta pudo completarse (no se sabe si
        hay CVEs); devuelve ``[]`` si se consultó y no hay coincidencias.
        """
        consulted = False
        failed = False
        for query in entry.queries:
            bulletins = self._resolve_query(ctx, query, state, timeout)
            if bulletins is None:
                failed = True
                continue
            consulted = True
            if bulletins:
                entry.effective_query = query.key
                return bulletins
        # Si una consulta de respaldo falló, no se puede afirmar «sin CVEs».
        if failed:
            return None
        return [] if consulted else None

    def _resolve_query(
        self,
        ctx: ToolContext,
        query: _Query,
        state: _State,
        timeout: int,
    ) -> list[dict] | None:
        if query.key in state.results:
            return state.results[query.key]
        if query.key in state.errors:
            return None

        try:
            cached = db.vulners_cache_get(query.key, state.cache_ttl)
        except Exception as exc:  # noqa: BLE001 - la caché no debe romper el escaneo
            ctx.warn(f"vulners: caché no disponible ({exc}); se consulta la API")
            cached = None
        if cached is not None:
            state.results[query.key] = cached
            state.cache_hits += 1
            return cached

        if state.api_queries >= state.max_queries:
            state.errors[query.key] = "presupuesto de consultas agotado"
            return None
        if time.monotonic() >= state.deadline:
            state.errors[query.key] = "tiempo máximo de consulta agotado"
            return None

        state.api_queries += 1
        try:
            bulletins = self._fetch(query, timeout)
        except VulnersError as exc:
            state.errors[query.key] = str(exc)
            return None

        state.results[query.key] = bulletins
        if state.cache_ttl > 0:
            try:
                db.vulners_cache_put(query.key, bulletins)
            except Exception as exc:  # noqa: BLE001
                ctx.warn(f"vulners: no se pudo guardar la caché ({exc})")
        return bulletins

    # -- HTTP -----------------------------------------------------------

    def _fetch(self, query: _Query, timeout: int) -> list[dict]:
        params = urllib.parse.urlencode(
            {"software": query.software, "version": query.version, "type": query.kind}
        )
        url = f"{API_ENDPOINT}?{params}"
        status, body = self._request(url, timeout)
        if status == 429:
            raise VulnersError("HTTP 429 (límite de peticiones)")
        if status in {401, 403}:
            raise VulnersError(f"HTTP {status} (bloqueado por el servicio)")
        if status != 200:
            raise VulnersError(f"HTTP {status}")
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise VulnersError("respuesta no JSON") from exc
        if not isinstance(payload, dict):
            raise VulnersError("respuesta inesperada")
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        result = str(payload.get("result") or "").strip().lower()
        if result == "warning":
            # Vulners usa warning/errorCode 401 para «no hay coincidencias»;
            # eso es una consulta válida sin resultados, no un fallo.
            warning = str(data.get("warning") or "")
            try:
                error_code = int(data.get("errorCode") or 0)
            except (TypeError, ValueError):
                error_code = 0
            if error_code == 401 or "nothing found" in warning.lower():
                return []
            raise VulnersError(f"aviso de la API: {warning or 'sin detalle'}")
        if result != "ok":
            detail = data.get("error") or data.get("warning") or result or "sin detalle"
            raise VulnersError(f"error de la API: {detail}")
        search = data.get("search")
        if not isinstance(search, list):
            return []
        return normalize_bulletins(search)

    def _request(self, url: str, timeout: int) -> tuple[int, str]:
        request = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        context = ssl.create_default_context()
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                body = response.read(4_000_000).decode("utf-8", errors="replace")
                return int(response.status), body
        except urllib.error.HTTPError as exc:
            body = exc.read(65536).decode("utf-8", errors="replace") if exc.fp else ""
            return int(exc.code), body
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(exc, TimeoutError) or "timed out" in str(reason).lower():
                raise VulnersError("timeout") from exc
            if isinstance(exc, ssl.SSLError):
                raise VulnersError(f"TLS: {reason}") from exc
            raise VulnersError(f"sin conexión ({reason})") from exc

    # -- hallazgos y evidencia -------------------------------------------

    def _add_finding(
        self,
        entry: _Entry,
        bulletins: list[dict],
        result: ToolResult,
        *,
        min_cvss: float,
        max_cves: int,
    ) -> None:
        cves = [
            bulletin
            for bulletin in bulletins
            if str(bulletin.get("id", "")).upper().startswith("CVE-")
            and float(bulletin.get("cvss") or 0) >= min_cvss
        ]
        exploits = [bulletin for bulletin in bulletins if bulletin.get("is_exploit")]
        if not cves and not exploits:
            return
        if not cves and min_cvss > 0:
            return

        # `is_exploit` desempata cuando dos referencias tienen el mismo CVSS.
        cves.sort(
            key=lambda item: (
                float(item.get("cvss") or 0),
                1 if item.get("is_exploit") else 0,
            ),
            reverse=True,
        )
        max_cvss = max((float(item.get("cvss") or 0) for item in cves), default=0.0)
        severity = severity_for_cvss(max_cvss)
        if not cves:
            severity = "MEDIO"  # sin CVSS, pero con exploit público referenciado

        cve_ids = [str(item["id"]) for item in cves[:max_cves]]
        shown = ", ".join(
            f"{item['id']} ({float(item.get('cvss') or 0):.1f})" for item in cves[:5]
        )
        parts = [
            f"{entry.ip}:{entry.port.port}/{entry.port.proto} {entry.label} → "
            f"{len(cves)} CVE(s)"
        ]
        if cves:
            parts.append(f"CVSS máx {max_cvss:.1f} ({severity})")
        if exploits:
            parts.append(f"{len(exploits)} exploit(s) público(s) referenciado(s)")
        if shown:
            parts.append(f"Top: {shown}")
        if len(cves) > len(cve_ids):
            parts.append(f"se listan {len(cve_ids)} de {len(cves)} CVE")

        title = f"CVEs conocidas: {entry.label} ({entry.port.port}/{entry.port.proto})"
        if not cves:
            title = f"Exploits públicos referenciados: {entry.label} ({entry.port.port}/{entry.port.proto})"
        item = finding(
            severity,
            title,
            entry.ip,
            ". ".join(parts) + ".",
            "Actualizar al último parche del fabricante y verificar si la build exacta está "
            "afectada; priorizar los CVE con exploit público. La correlación por versión es "
            "orientativa y no confirma explotabilidad.",
            cves=cve_ids,
            tags=["cve", "vulners", "posible", "version"]
            + (["exploit-publico"] if exploits else []),
            source="vulners",
            confidence="media",
        )
        item.frameworks["vulners"] = {
            "cvss": max_cvss,
            "cves_total": len(cves),
            "exploits": len(exploits),
            "query": entry.effective_query or (entry.queries[0].key if entry.queries else ""),
            "is_exploit": bool(exploits),
        }
        result.findings.append(item)

    def _write_evidence(
        self,
        ctx: ToolContext,
        entries: list[_Entry],
        state: _State,
        result: ToolResult,
    ) -> None:
        payload = {
            "services": [
                {
                    "ip": entry.ip,
                    "port": entry.port.port,
                    "proto": entry.port.proto,
                    "label": entry.label,
                    "queries": [query.key for query in entry.queries],
                    "effective_query": entry.effective_query,
                }
                for entry in entries
            ],
            "results": state.results,
            "errors": state.errors,
            "cache_hits": state.cache_hits,
            "api_queries": state.api_queries,
        }
        out = ctx.path("vulners.json")
        try:
            out.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        except OSError as exc:
            ctx.warn(f"vulners: no se pudo escribir la evidencia ({exc})")
            return
        result.raw.append(str(out))
