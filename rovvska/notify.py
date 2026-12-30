#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resumen de escaneos para Telegram, alertas rojas y simulación de informes.

Construye un ``digest`` a partir del informe normalizado de ROVSKA:

- gráfica de severidad en PNG (adjunta como foto);
- conteos crítico/alto/medio/bajo/info y riesgo;
- servicios más vistos y puertos abiertos;
- CVEs conocidas con hosts y hallazgos afectados;
- hosts con más riesgo cuando el objetivo es una red o hay varios hosts;
- resumen MITRE ATT&CK;
- cambios frente al escaneo anterior del mismo objetivo (alerta roja).
"""

from __future__ import annotations

import base64
import copy
import html
import ipaddress
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import attack, chart, compare, db, report, schedules, telegram
from .config import SETTINGS
from .models import SEV_ORDER, normalize_severity


SEV_ICON = {
    "CRÍTICO": "🔴",
    "ALTO": "🟠",
    "MEDIO": "🟡",
    "BAJO": "🔵",
    "INFO": "⚪",
}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_AUTO = object()
TELEGRAM_LIMIT = 4096


def _esc(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=False)


def _is_range(target: str) -> bool:
    text = str(target or "").strip()
    if "," in text:
        return True
    try:
        return ipaddress.ip_network(text, strict=False).num_addresses > 1
    except ValueError:
        return False


def _severity_rank(severity: str) -> int:
    normalized = normalize_severity(severity, "INFO")
    try:
        return SEV_ORDER.index(normalized)
    except ValueError:
        return len(SEV_ORDER)


def _host_name(host: dict) -> str:
    name = str(host.get("name") or "").strip()
    if name:
        return name
    for candidate in host.get("hostnames") or []:
        text = str(candidate or "").strip()
        if text:
            return text
    return ""


def _host_names(hosts: list[dict]) -> dict[str, str]:
    names: dict[str, str] = {}
    for host in hosts:
        ip = str(host.get("ip") or "").strip()
        name = _host_name(host)
        if ip and name:
            names[ip] = name
    return names


def _host_ref(ip: object, names: dict[str, str] | None = None) -> str:
    ip_text = str(ip or "").strip()
    if not ip_text:
        return "—"
    name = str((names or {}).get(ip_text) or "").strip()
    if name and name.lower() != ip_text.lower():
        return f"<b>{_esc(name)}</b> (<code>{_esc(ip_text)}</code>)"
    return f"<code>{_esc(ip_text)}</code>"


def _date_label(scanned_at: object) -> str:
    text = str(scanned_at or "").strip()
    if not text:
        return "sin fecha"
    return text.split(" ", 1)[0]


def _clip_html(text: str, limit: int = TELEGRAM_LIMIT) -> str:
    if len(text) <= limit:
        return text
    cut = text[: limit - 8]
    if "\n" in cut:
        cut = cut.rsplit("\n", 1)[0]
    return cut + "\n…"


def previous_scan_id(scan_id: str) -> str:
    """Escaneo terminado inmediatamente anterior del mismo objetivo."""

    scan = db.query_one("SELECT * FROM scans WHERE id=?", (scan_id,))
    if not scan:
        return ""
    rows = db.query(
        "SELECT rowid AS rid, id, started_at FROM scans "
        "WHERE target=? AND status='done' AND profile != 'import' "
        "ORDER BY started_at ASC, rowid ASC",
        (scan.get("target", ""),),
    )
    for index, row in enumerate(rows):
        if row.get("id") == scan_id:
            return str(rows[index - 1]["id"]) if index > 0 else ""
    return ""


def _finding_cves(finding: dict) -> set[str]:
    cves = {str(item).upper() for item in (finding.get("cves") or []) if item}
    cves.update(
        match.upper()
        for match in CVE_RE.findall(
            f"{finding.get('title', '')} {finding.get('evidence', '')}"
        )
    )
    return cves


def _finding_key(finding: dict) -> tuple[str, str, str]:
    return (
        str(finding.get("host") or ""),
        str(finding.get("source") or ""),
        str(finding.get("title") or "").strip().lower(),
    )


def _new_cves_in_existing_findings(base_id: str, scan_id: str) -> list[dict]:
    """CVEs que aparecen ahora en un hallazgo/servicio que ya existía en la base."""

    try:
        base_rep = report.build(base_id)
        target_rep = report.build(scan_id)
    except Exception:  # noqa: BLE001 - la falta de línea base no rompe el informe
        return []
    base_cves: dict[tuple[str, str, str], set[str]] = {}
    for finding in base_rep.get("findings") or []:
        base_cves.setdefault(_finding_key(finding), set()).update(_finding_cves(finding))
    items: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in target_rep.get("findings") or []:
        key = _finding_key(finding)
        if key not in base_cves:
            continue
        fresh = _finding_cves(finding) - base_cves[key]
        if not fresh:
            continue
        severity = normalize_severity(finding.get("severity"), "INFO")
        host = str(finding.get("host") or "")
        title = str(finding.get("title") or "")
        source = str(finding.get("source") or "")
        for cve in sorted(fresh):
            marker = (cve, host, title)
            if marker in seen:
                continue
            seen.add(marker)
            items.append(
                {
                    "cve": cve,
                    "severity": severity,
                    "host": host,
                    "title": title,
                    "source": source,
                }
            )
    items.sort(
        key=lambda item: (
            _severity_rank(item["severity"]),
            item["cve"],
            item["host"],
            item["title"],
        )
    )
    return items


def _empty_changes() -> dict:
    return {
        "baseline": None,
        "simulated": False,
        "new_findings": [],
        "new_ports": [],
        "changed_ports": [],
        "new_hosts": [],
        "new_cves": [],
        "severity_increases": [],
        "delta": {"risk": 0, "direction": "igual", "headline": "Sin línea base previa"},
        "has_alert": False,
    }


def _changes_from_compare(base_id: str, scan_id: str) -> dict:
    changes = _empty_changes()
    if not base_id or base_id == scan_id:
        return changes
    try:
        diff = compare.compare_scans(base_id, scan_id)
    except Exception:  # noqa: BLE001 - la falta de línea base no rompe el informe
        return changes
    changes["baseline"] = diff.get("base") or None
    changes["new_findings"] = list(diff.get("findings", {}).get("added") or [])
    changes["new_ports"] = list(diff.get("ports", {}).get("added") or [])
    changes["changed_ports"] = list(diff.get("ports", {}).get("changed") or [])
    changes["new_hosts"] = [
        {
            "ip": host.get("ip", ""),
            "name": _host_name(host),
            "os": host.get("os", ""),
            "risk": host.get("risk", 0),
        }
        for host in (diff.get("hosts", {}).get("added") or [])
    ]
    changes["new_cves"] = _new_cves_in_existing_findings(base_id, scan_id)
    changes["severity_increases"] = [
        item
        for item in (diff.get("findings", {}).get("changed") or [])
        if item.get("direction") == "sube"
    ]
    changes["delta"] = diff.get("delta") or changes["delta"]
    changes["has_alert"] = bool(
        changes["new_findings"]
        or changes["new_ports"]
        or changes["changed_ports"]
        or changes["new_hosts"]
        or changes["new_cves"]
        or changes["severity_increases"]
    )
    return changes


def _simulated_changes(changes: dict) -> dict:
    changes = copy.deepcopy(changes)
    changes["simulated"] = True
    changes["new_findings"] = list(changes.get("new_findings") or []) + [
        {
            "severity": "CRÍTICO",
            "title": "Servicio Redis nuevo expuesto sin autenticación (simulación)",
            "host": "10.0.0.42",
            "cves": ["CVE-2022-0543"],
        }
    ]
    changes["new_ports"] = list(changes.get("new_ports") or []) + [
        {
            "ip": "10.0.0.42",
            "port": 6379,
            "proto": "tcp",
            "state": "open",
            "name": "redis",
            "product": "Redis",
            "version": "7.0.0",
        },
        {
            "ip": "10.0.0.42",
            "port": 8080,
            "proto": "tcp",
            "state": "open",
            "name": "http-proxy",
            "product": "",
            "version": "",
        },
    ]
    changes["new_cves"] = list(changes.get("new_cves") or []) + [
        {
            "cve": "CVE-2021-41773",
            "severity": "ALTO",
            "host": "10.0.0.5",
            "title": "Servicio web existente con CVE nueva (simulación)",
            "source": "simulation",
        }
    ]
    existing_hosts = {item.get("ip") for item in changes.get("new_hosts") or []}
    if "10.0.0.42" not in existing_hosts:
        changes["new_hosts"] = list(changes.get("new_hosts") or []) + [
            {"ip": "10.0.0.42", "os": "Linux (simulación)", "risk": 45}
        ]
    if not changes.get("delta") or not changes["delta"].get("risk"):
        changes["delta"] = {
            "risk": 30,
            "direction": "empeora",
            "headline": "Riesgo +30 · 1 hallazgo nuevo · 2 servicios nuevos (simulación)",
        }
    changes["has_alert"] = True
    return changes


def _ports_summary(hosts: list[dict]) -> tuple[list[dict], list[dict], int]:
    service_counter: Counter[str] = Counter()
    port_index: dict[tuple[int, str], dict] = {}
    total = 0
    for host in hosts:
        ip = str(host.get("ip") or "")
        for port in host.get("ports") or []:
            if str(port.get("state") or "open").lower() not in {"open", "open|filtered"}:
                continue
            try:
                number = int(port.get("port"))
            except (TypeError, ValueError):
                continue
            proto = str(port.get("proto") or "tcp")
            name = str(port.get("name") or port.get("service") or "desconocido")
            product = str(port.get("product") or "")
            version = str(port.get("version") or "")
            total += 1
            service_counter[name] += 1
            entry = port_index.setdefault(
                (number, proto),
                {
                    "port": number,
                    "proto": proto,
                    "name": name,
                    "product": product,
                    "version": version,
                    "hosts": [],
                },
            )
            if not entry["product"] and product:
                entry["product"] = product
            if not entry["version"] and version:
                entry["version"] = version
            if ip and ip not in entry["hosts"]:
                entry["hosts"].append(ip)
    ports = sorted(
        port_index.values(),
        key=lambda item: (-len(item["hosts"]), item["port"], item["proto"]),
    )
    for entry in ports:
        entry["count"] = len(entry["hosts"])
    top_services = [
        {"name": name, "count": count}
        for name, count in service_counter.most_common(10)
    ]
    return top_services, ports, total


def _cve_summary(findings: list[dict]) -> tuple[list[dict], list[dict]]:
    cve_index: dict[str, dict] = {}
    affected: list[dict] = []
    for finding in findings:
        severity = normalize_severity(finding.get("severity"), "INFO")
        host = str(finding.get("host") or "")
        title = str(finding.get("title") or "")
        evidence = str(finding.get("evidence") or "")
        affected.append(
            {
                "severity": severity,
                "title": title,
                "host": host,
                "cves": list(finding.get("cves") or []),
            }
        )
        cves = _finding_cves(finding)
        for cve in cves:
            item = cve_index.setdefault(
                cve,
                {
                    "cve": cve,
                    "severity": severity,
                    "hosts": set(),
                    "titles": set(),
                },
            )
            if _severity_rank(severity) < _severity_rank(item["severity"]):
                item["severity"] = severity
            if host:
                item["hosts"].add(host)
            if title:
                item["titles"].add(title)
    cves = []
    for item in cve_index.values():
        cves.append(
            {
                "cve": item["cve"],
                "severity": item["severity"],
                "hosts": sorted(item["hosts"]),
                "titles": sorted(item["titles"]),
            }
        )
    cves.sort(key=lambda item: (_severity_rank(item["severity"]), item["cve"]))
    affected.sort(key=lambda item: (_severity_rank(item["severity"]), item["host"], item["title"]))
    return cves[:50], affected[:12]


def _mitre_summary(rep: dict) -> dict:
    summary = (rep.get("attack") or {}).get("summary") or {}
    tactics = [
        {"name": item.get("name", ""), "count": int(item.get("count", 0) or 0)}
        for item in (summary.get("by_tactic") or [])
        if int(item.get("count", 0) or 0) > 0
    ]
    tactics.sort(key=lambda item: (-item["count"], item["name"]))
    by_technique = summary.get("by_technique") or {}
    techniques = []
    if isinstance(by_technique, dict):
        for ident, count in by_technique.items():
            info = attack.TECHNIQUES.get(ident, {})
            techniques.append(
                {
                    "id": ident,
                    "name": info.get("name", ident),
                    "count": int(count or 0),
                }
            )
    techniques.sort(key=lambda item: (-item["count"], item["id"]))
    return {
        "techniques": int(summary.get("techniques", len(techniques)) or 0),
        "tactics": tactics,
        "top_techniques": techniques[:8],
    }


def _unconsulted_cves(rep: dict) -> int:
    total = 0
    for run in rep.get("tools") or []:
        if run.get("tool") != "vulners":
            continue
        meta = run.get("meta") or {}
        info = meta.get("vulners") if isinstance(meta, dict) else None
        if isinstance(info, dict):
            try:
                total += int(info.get("unconsulted_services", 0) or 0)
            except (TypeError, ValueError):
                pass
    return total


def _top_hosts(hosts: list[dict]) -> list[dict]:
    rows = []
    for host in hosts:
        risk = int(host.get("risk", 0) or 0)
        counts = host.get("severity_counts") or {}
        meta = host.get("risk_meta") or {}
        rows.append(
            {
                "ip": str(host.get("ip") or ""),
                "name": _host_name(host),
                "risk": risk,
                "label": str(meta.get("label") or ""),
                "cls": str(meta.get("cls") or "ok"),
                "os": str(host.get("os") or ""),
                "type": str(host.get("type") or ""),
                "ports": len(host.get("ports") or []),
                "findings": sum(int(counts.get(sev, 0) or 0) for sev in SEV_ORDER),
                "counts": {sev: int(counts.get(sev, 0) or 0) for sev in SEV_ORDER},
            }
        )
    rows.sort(key=lambda item: (-item["risk"], item["ip"]))
    return rows[:10]


def _render_summary_html(digest: dict) -> str:
    target = digest["target"]
    host_names = digest.get("host_names") or {}
    target_html = _host_ref(target, host_names)
    risk = digest["risk"]
    counts = digest["counts"]
    lines: list[str] = []
    if digest.get("simulation"):
        lines.append("🧪 <b>ROVSKA · SIMULACIÓN DE INFORME</b>")
    else:
        lines.append("📊 <b>ROVSKA · INFORME DE ESCANEO</b>")
    if digest.get("action_label"):
        lines.append(
            f"🗓️ <b>Agenda:</b> {_esc(digest['action_label'])} · "
            f"perfil <code>{_esc(digest.get('profile', ''))}</code>"
        )
    lines.append(f"🎯 <b>Objetivo:</b> {target_html}")
    lines.append(
        f"📅 <b>Día:</b> {_esc(_date_label(digest.get('scanned_at')))} · "
        f"🕒 <b>Fecha:</b> {_esc(digest.get('scanned_at', ''))}"
    )
    lines.append(
        f"⚙️ <b>Perfil:</b> <code>{_esc(digest.get('profile', ''))}</code> · "
        f"<b>Riesgo:</b> {int(risk.get('score', 0) or 0)}/100 "
        f"({_esc(risk.get('label', ''))})"
    )
    lines.append("")
    lines.append("🚦 <b>Severidad</b>")
    for severity in SEV_ORDER:
        lines.append(
            f"{SEV_ICON.get(severity, '•')} {_esc(severity)}: "
            f"<b>{int(counts.get(severity, 0) or 0)}</b>"
        )
    lines.append("<i>Gráfica de severidad adjunta como imagen.</i>")
    lines.append("")
    lines.append("🌐 <b>Resumen</b>")
    lines.append(
        f"Hosts: <b>{digest['hosts_count']}</b> · "
        f"Puertos abiertos: <b>{digest['open_ports_count']}</b> · "
        f"Servicios únicos: <b>{digest['unique_services']}</b> · "
        f"Hallazgos: <b>{digest['findings_count']}</b>"
    )
    lines.append("")
    lines.append("🔝 <b>Servicios más vistos</b>")
    services = digest.get("top_services") or []
    if services:
        for item in services[:8]:
            lines.append(f"• {_esc(item['name'])} — <b>{item['count']}</b>")
        if len(services) > 8:
            lines.append(f"… y {len(services) - 8} servicio(s) más")
    else:
        lines.append("Sin servicios detectados.")
    lines.append("")
    lines.append("🔓 <b>Puertos abiertos</b>")
    ports = digest.get("open_ports") or []
    if ports:
        for item in ports[:12]:
            detail = " ".join(part for part in (item.get("product"), item.get("version")) if part)
            detail = f" · {_esc(detail)}" if detail else ""
            port_hosts = list(item.get("hosts") or [])
            hosts_txt = ", ".join(_host_ref(ip, host_names) for ip in port_hosts[:3])
            if len(port_hosts) > 3:
                hosts_txt += f" +{len(port_hosts) - 3}"
            hosts_suffix = f" · {hosts_txt}" if hosts_txt else ""
            lines.append(
                f"• <code>{item['port']}/{_esc(item['proto'])}</code> "
                f"{_esc(item.get('name', ''))}{detail} — {item.get('count', 0)} host(s)"
                f"{hosts_suffix}"
            )
        if len(ports) > 12:
            lines.append(f"… y {len(ports) - 12} puerto(s) más")
    else:
        lines.append("Sin puertos abiertos detectados.")
    lines.append("")
    lines.append("🧩 <b>CVEs conocidas y servicios afectados</b>")
    cves = digest.get("cves") or []
    if cves:
        for item in cves[:10]:
            hosts = ", ".join(
                _host_ref(ip, host_names) for ip in (item.get("hosts") or [])
            ) or "—"
            titles = "; ".join(item.get("titles") or []) or "servicio afectado"
            lines.append(
                f"• <b>{_esc(item['cve'])}</b> · {_esc(item['severity'])} · "
                f"{hosts} — {_esc(titles)}"
            )
        if len(cves) > 10:
            lines.append(f"… y {len(cves) - 10} CVE(s) más")
    else:
        lines.append("Sin CVEs conocidas detectadas.")
    if digest.get("unconsulted_cves"):
        lines.append(
            f"⚠️ CVEs no consultadas en <b>{digest['unconsulted_cves']}</b> servicio(s) "
            "(Vulners 429/403/timeout)."
        )
    affected = digest.get("affected") or []
    if affected:
        lines.append("<b>Hallazgos / servicios afectados:</b>")
        for item in affected[:5]:
            cve_txt = f" ({_esc(', '.join(item.get('cves') or []))})" if item.get("cves") else ""
            lines.append(
                f"• [{_esc(item['severity'])}] {_esc(item['title'])} — "
                f"{_host_ref(item['host'], host_names)}{cve_txt}"
            )
        if len(affected) > 5:
            lines.append(f"… y {len(affected) - 5} hallazgo(s) más")
    if digest.get("show_top_hosts"):
        lines.append("")
        lines.append("🖥️ <b>Hosts con más riesgo</b>")
        hosts = digest.get("top_hosts") or []
        if hosts:
            for item in hosts[:8]:
                counts_txt = " · ".join(
                    f"{counts[sev]} {sev.lower()}"
                    for sev in SEV_ORDER
                    if item.get("counts", {}).get(sev)
                )
                extra = f" · {_esc(counts_txt)}" if counts_txt else ""
                os_txt = f" · {_esc(item['os'])}" if item.get("os") else ""
                name_map = dict(host_names)
                if item.get("name"):
                    name_map[item.get("ip", "")] = item["name"]
                lines.append(
                    f"• {_host_ref(item.get('ip'), name_map)} — riesgo <b>{item['risk']}</b>"
                    f"{extra}{os_txt}"
                )
            if len(hosts) > 8:
                lines.append(f"… y {len(hosts) - 8} host(s) más")
        else:
            lines.append("Sin hosts con riesgo calculado.")
    lines.append("")
    lines.append("🧠 <b>Resumen MITRE ATT&amp;CK</b>")
    mitre = digest.get("mitre") or {}
    lines.append(
        f"Técnicas observadas: <b>{mitre.get('techniques', 0)}</b> · "
        f"Tácticas: <b>{len(mitre.get('tactics') or [])}</b>"
    )
    tactics = mitre.get("tactics") or []
    if tactics:
        lines.append(
            "• " + " · ".join(f"{_esc(item['name'])} ({item['count']})" for item in tactics[:6])
        )
    techniques = mitre.get("top_techniques") or []
    for item in techniques[:6]:
        lines.append(
            f"• <code>{_esc(item['id'])}</code> {_esc(item['name'])} ({item['count']})"
        )
    if not tactics and not techniques:
        lines.append("Sin técnicas ATT&amp;CK asociadas.")
    lines.append("")
    report_name = digest.get("report_name") or ""
    if report_name:
        lines.append(f"📎 <b>Informe adjunto:</b> <code>{_esc(report_name)}</code>")
    lines.append(f"🆔 <code>{_esc(digest.get('scan_id', ''))}</code>")
    if digest.get("simulation"):
        lines.append("<i>Simulación: no se ha ejecutado ningún escaneo nuevo.</i>")
    return _clip_html("\n".join(lines))


def _render_alert_html(digest: dict) -> str:
    changes = digest.get("changes") or {}
    if not changes.get("has_alert"):
        return ""
    host_names = digest.get("host_names") or {}
    lines: list[str] = ["🚨🔴 <b>ALERTA ROJA · CAMBIOS NUEVOS</b> 🔴🚨"]
    if changes.get("simulated"):
        lines.append("🧪 <b>Simulación de alerta</b> (datos de ejemplo)")
    lines.append(
        f"📅 <b>Día:</b> {_esc(_date_label(digest.get('scanned_at')))} · "
        f"🕒 <b>Fecha:</b> {_esc(digest.get('scanned_at', ''))}"
    )
    lines.append(f"🎯 <b>Objetivo:</b> {_host_ref(digest['target'], host_names)}")
    baseline = changes.get("baseline") or {}
    if baseline:
        lines.append(
            f"🕘 <b>Línea base:</b> {_esc(baseline.get('scanned_at', ''))} · "
            f"<code>{_esc(baseline.get('scan_id', ''))}</code>"
        )
    delta = changes.get("delta") or {}
    if delta.get("headline"):
        lines.append(f"📈 <b>Riesgo:</b> {_esc(delta['headline'])}")
    lines.append("")

    new_findings = changes.get("new_findings") or []
    if new_findings:
        lines.append(f"🆕 <b>Hallazgos nuevos ({len(new_findings)})</b>")
        ordered = sorted(new_findings, key=lambda item: _severity_rank(item.get("severity", "INFO")))
        for item in ordered[:8]:
            cves = ", ".join(str(cve) for cve in (item.get("cves") or []))
            suffix = f" ({_esc(cves)})" if cves else ""
            lines.append(
                f"• <b>[{_esc(normalize_severity(item.get('severity')))}]</b> "
                f"{_esc(item.get('title', ''))} — {_host_ref(item.get('host'), host_names)}{suffix}"
            )
        if len(ordered) > 8:
            lines.append(f"… y {len(ordered) - 8} hallazgo(s) nuevo(s) más")
        lines.append("")

    new_ports = changes.get("new_ports") or []
    if new_ports:
        lines.append(f"🆕 <b>Servicios / puertos nuevos ({len(new_ports)})</b>")
        for item in new_ports[:8]:
            detail = " ".join(part for part in (item.get("product"), item.get("version")) if part)
            detail = f" {_esc(detail)}" if detail else ""
            lines.append(
                f"• {_host_ref(item.get('ip'), host_names)} · "
                f"<code>{item.get('port')}/{_esc(item.get('proto', 'tcp'))}</code> "
                f"<b>{_esc(item.get('name', 'desconocido'))}</b>{detail}"
            )
        if len(new_ports) > 8:
            lines.append(f"… y {len(new_ports) - 8} servicio(s) nuevo(s) más")
        lines.append("")

    changed_ports = changes.get("changed_ports") or []
    if changed_ports:
        lines.append(f"♻️ <b>Servicios modificados ({len(changed_ports)})</b>")
        for item in changed_ports[:6]:
            parts = []
            for field, values in (item.get("changes") or {}).items():
                parts.append(
                    f"{field}: {values.get('before', '')} → {values.get('after', '')}"
                )
            lines.append(
                f"• {_host_ref(item.get('ip'), host_names)} · "
                f"<code>{item.get('port')}/{_esc(item.get('proto', 'tcp'))}</code> "
                f"{_esc(item.get('name', ''))} — {_esc('; '.join(parts))}"
            )
        if len(changed_ports) > 6:
            lines.append(f"… y {len(changed_ports) - 6} cambio(s) más")
        lines.append("")

    new_hosts = changes.get("new_hosts") or []
    if new_hosts:
        lines.append(f"🆕 <b>Hosts nuevos ({len(new_hosts)})</b>")
        for item in new_hosts[:8]:
            os_txt = f" · {_esc(item.get('os'))}" if item.get("os") else ""
            name = item.get("name") or host_names.get(item.get("ip", ""), "")
            host_ref = _host_ref(item.get("ip"), {item.get("ip", ""): name} if name else {})
            lines.append(f"• {host_ref}{os_txt}")
        if len(new_hosts) > 8:
            lines.append(f"… y {len(new_hosts) - 8} host(s) nuevo(s) más")
        lines.append("")

    increases = changes.get("severity_increases") or []
    if increases:
        lines.append(f"⚠️ <b>Aumentos de severidad ({len(increases)})</b>")
        for item in increases[:6]:
            lines.append(
                f"• {_host_ref(item.get('host'), host_names)} {_esc(item.get('title', ''))}: "
                f"{_esc(item.get('before', ''))} → {_esc(item.get('after', ''))}"
            )
        lines.append("")

    new_cves = changes.get("new_cves") or []
    if new_cves:
        lines.append(f"🧬 <b>CVEs nuevas en servicios ya existentes ({len(new_cves)})</b>")
        ordered = sorted(
            new_cves,
            key=lambda item: (
                _severity_rank(item.get("severity", "INFO")),
                str(item.get("cve", "")),
            ),
        )
        for item in ordered[:8]:
            lines.append(
                f"• <b>{_esc(item.get('cve', ''))}</b> · "
                f"[{_esc(normalize_severity(item.get('severity')))}] "
                f"{_esc(item.get('title', ''))} — "
                f"{_host_ref(item.get('host'), host_names)}"
            )
        if len(ordered) > 8:
            lines.append(f"… y {len(ordered) - 8} CVE(s) nueva(s) más")
        lines.append("")

    lines.append("📎 Revisa el informe adjunto y el panel de ROVSKA.")
    return _clip_html("\n".join(lines))


def build_digest(
    scan_id: str,
    *,
    baseline_id: object = _AUTO,
    schedule: dict | None = None,
    simulate_alert: bool = False,
) -> dict:
    """Construye el resumen completo de un escaneo para Telegram y el panel."""

    scan = db.query_one("SELECT * FROM scans WHERE id=?", (scan_id,))
    if not scan:
        raise KeyError(f"escaneo no encontrado: {scan_id}")
    rep = report.build(scan_id)
    hosts = list(rep.get("hosts") or [])
    findings = list(rep.get("findings") or [])
    counts = {sev: int((rep.get("counts") or {}).get(sev, 0) or 0) for sev in SEV_ORDER}
    risk = rep.get("risk") or {}
    target = str(rep.get("target") or "")
    is_range = _is_range(target)
    top_services, open_ports, open_ports_count = _ports_summary(hosts)
    cves, affected = _cve_summary(findings)
    unique_services = len({item["name"] for item in open_ports})
    reports = (rep.get("stats") or {}).get("reports") or {}
    html_path = str(reports.get("html") or "")

    if baseline_id is _AUTO:
        effective_baseline = previous_scan_id(scan_id)
    else:
        effective_baseline = str(baseline_id or "")
    changes = (
        _changes_from_compare(effective_baseline, scan_id)
        if effective_baseline
        else _empty_changes()
    )
    if simulate_alert:
        changes = _simulated_changes(changes)
    elif effective_baseline and not changes.get("baseline"):
        changes["baseline"] = None

    action = str((schedule or {}).get("action") or "")
    action_label = str((schedule or {}).get("action_label") or (schedules.action_label(action) if action else ""))
    digest: dict = {
        "scan_id": scan_id,
        "target": target,
        "is_range": is_range,
        "show_top_hosts": bool(is_range or len(hosts) > 1),
        "profile": str(rep.get("profile") or ""),
        "mode": str(rep.get("mode") or ""),
        "action": action,
        "action_label": action_label,
        "schedule_id": str((schedule or {}).get("id") or ""),
        "scanned_at": str(rep.get("scanned_at") or ""),
        "finished_at": str(rep.get("finished_at") or ""),
        "risk": {
            "score": int(risk.get("score", 0) or 0),
            "label": str(risk.get("label") or ""),
            "cls": str(risk.get("cls") or "info"),
        },
        "counts": counts,
        "hosts_count": len(hosts),
        "open_ports_count": open_ports_count,
        "unique_services": unique_services,
        "findings_count": len(findings),
        "top_services": top_services,
        "open_ports": open_ports[:40],
        "cves": cves,
        "affected": affected,
        "host_names": _host_names(hosts),
        "top_hosts": _top_hosts(hosts),
        "mitre": _mitre_summary(rep),
        "unconsulted_cves": _unconsulted_cves(rep),
        "changes": changes,
        "simulation": bool(simulate_alert),
        "reports": {key: str(value) for key, value in reports.items()},
        "report_name": Path(html_path).name if html_path else "",
    }
    digest["messages"] = {
        "summary": _render_summary_html(digest),
        "alert": _render_alert_html(digest),
    }
    digest["alert"] = bool(digest["messages"]["alert"])
    return digest


def _chart_bytes(digest: dict) -> bytes:
    return chart.severity_chart_png(
        digest.get("counts") or {},
        subtitle=f"Riesgo {int(digest.get('risk', {}).get('score', 0) or 0)}/100",
    )


def _chart_caption(digest: dict) -> str:
    counts = digest.get("counts") or {}
    prefix = "🧪 <b>SIMULACIÓN · ROVSKA</b>" if digest.get("simulation") else "📊 <b>ROVSKA · Severidad</b>"
    return _clip_html(
        "\n".join(
            (
                prefix,
                f"📅 Día: <b>{_esc(_date_label(digest.get('scanned_at')))}</b> · "
                f"🕒 {_esc(digest.get('scanned_at', ''))}",
                f"Objetivo: {_host_ref(digest.get('target', ''), digest.get('host_names') or {})}",
                f"Riesgo: <b>{int(digest.get('risk', {}).get('score', 0) or 0)}/100</b> "
                f"({_esc(digest.get('risk', {}).get('label', ''))})",
                " · ".join(f"{sev}: {int(counts.get(sev, 0) or 0)}" for sev in SEV_ORDER),
            )
        ),
        1000,
    )


def _preview_sections_html(digest: dict) -> str:
    counts = digest.get("counts") or {}
    risk = digest.get("risk") or {}
    chips = [
        f"<span class='chip'>día <b>{_esc(_date_label(digest.get('scanned_at')))}</b></span>",
        f"<span class='chip'>objetivo <b>{_esc(digest.get('target', ''))}</b></span>",
        f"<span class='chip'>perfil <b>{_esc(digest.get('profile', ''))}</b></span>",
        f"<span class='chip'>riesgo <b>{int(risk.get('score', 0) or 0)}/100 · {_esc(risk.get('label', ''))}</b></span>",
        f"<span class='chip'>hosts <b>{digest.get('hosts_count', 0)}</b></span>",
        f"<span class='chip'>puertos <b>{digest.get('open_ports_count', 0)}</b></span>",
        f"<span class='chip'>hallazgos <b>{digest.get('findings_count', 0)}</b></span>",
    ]
    if digest.get("action_label"):
        chips.insert(0, f"<span class='chip'>agenda <b>{_esc(digest['action_label'])}</b></span>")

    sev_rows = "".join(
        f"<div class='agenda-sev-row'><span class='badge {_sev_cls(severity)}'>{_esc(severity)}</span>"
        f"<span class='agenda-sev-count'>{int(counts.get(severity, 0) or 0)}</span></div>"
        for severity in SEV_ORDER
    )

    services = digest.get("top_services") or []
    services_html = (
        "<div class='agenda-list'>"
        + "".join(
            f"<div class='agenda-list-row'><span>{_esc(item['name'])}</span><b>{item['count']}</b></div>"
            for item in services[:8]
        )
        + "</div>"
        if services
        else "<div class='muted small'>Sin servicios detectados.</div>"
    )

    ports = digest.get("open_ports") or []
    if ports:
        ports_html = (
            "<div class='table-wrap'><table><thead><tr><th>Puerto</th><th>Servicio</th>"
            "<th>Detalle</th><th class='num'>Hosts</th></tr></thead><tbody>"
            + "".join(
                "<tr>"
                f"<td class='mono'>{item['port']}/{_esc(item['proto'])}</td>"
                f"<td><b>{_esc(item.get('name', ''))}</b></td>"
                f"<td>{_esc(' '.join(part for part in (item.get('product'), item.get('version')) if part) or '—')}</td>"
                f"<td class='num'>{item.get('count', 0)}</td>"
                "</tr>"
                for item in ports[:12]
            )
            + "</tbody></table></div>"
        )
    else:
        ports_html = "<div class='muted small'>Sin puertos abiertos detectados.</div>"

    cves = digest.get("cves") or []
    host_names = digest.get("host_names") or {}
    if cves:
        cves_html = (
            "<div class='table-wrap'><table><thead><tr><th>CVE</th><th>Severidad</th>"
            "<th>Hosts</th><th>Servicio / hallazgo afectado</th></tr></thead><tbody>"
            + "".join(
                "<tr>"
                f"<td class='mono'>{_esc(item['cve'])}</td>"
                f"<td><span class='badge {_sev_cls(item['severity'])}'>{_esc(item['severity'])}</span></td>"
                f"<td>{', '.join(_host_ref(ip, host_names) for ip in (item.get('hosts') or [])) or '—'}</td>"
                f"<td>{_esc('; '.join(item.get('titles') or []) or '—')}</td>"
                "</tr>"
                for item in cves[:10]
            )
            + "</tbody></table></div>"
        )
    else:
        cves_html = "<div class='muted small'>Sin CVEs conocidas detectadas.</div>"
    if digest.get("unconsulted_cves"):
        cves_html += (
            f"<div class='note' style='margin-top:8px'>CVEs no consultadas en "
            f"<b>{digest['unconsulted_cves']}</b> servicio(s) (Vulners 429/403/timeout).</div>"
        )
    affected = digest.get("affected") or []
    if affected:
        cves_html += "<div class='agenda-list' style='margin-top:8px'>" + "".join(
            f"<div class='agenda-list-row'><span><span class='badge {_sev_cls(item['severity'])}'>"
            f"{_esc(item['severity'])}</span> {_esc(item['title'])} "
            f"{_host_ref(item['host'], host_names)}</span></div>"
            for item in affected[:6]
        ) + "</div>"

    top_hosts_html = ""
    if digest.get("show_top_hosts"):
        hosts = digest.get("top_hosts") or []
        if hosts:
            rows = "".join(
                "<tr>"
                f"<td><b>{_esc(item.get('name') or '—')}</b></td>"
                f"<td class='mono'>{_esc(item['ip'])}</td>"
                f"<td><b>{item['risk']}</b> {_esc(item.get('label', ''))}</td>"
                f"<td>{_esc(item.get('os', '') or '—')}</td>"
                f"<td class='num'>{item.get('ports', 0)}</td>"
                "</tr>"
                for item in hosts[:8]
            )
            top_hosts_html = (
                "<div class='chart-card'><div class='chart-title'>Hosts con más riesgo</div>"
                "<div class='table-wrap'><table><thead><tr><th>Nombre</th><th>IP</th><th>Riesgo</th>"
                "<th>SO</th><th class='num'>Puertos</th></tr></thead><tbody>"
                + rows
                + "</tbody></table></div></div>"
            )
        else:
            top_hosts_html = (
                "<div class='chart-card'><div class='chart-title'>Hosts con más riesgo</div>"
                "<div class='muted small'>Sin hosts con riesgo calculado.</div></div>"
            )

    mitre = digest.get("mitre") or {}
    tactics = mitre.get("tactics") or []
    techniques = mitre.get("top_techniques") or []
    mitre_html = (
        f"<div class='muted small' style='margin-bottom:6px'>Técnicas observadas: "
        f"<b>{mitre.get('techniques', 0)}</b> · Tácticas: <b>{len(tactics)}</b></div>"
        + (
            "<div class='hero-tags'>"
            + "".join(
                f"<span class='chip'>{_esc(item['name'])} <b>{item['count']}</b></span>"
                for item in tactics[:8]
            )
            + "</div>"
            if tactics
            else ""
        )
        + (
            "<div class='agenda-list' style='margin-top:8px'>"
            + "".join(
                f"<div class='agenda-list-row'><span><code>{_esc(item['id'])}</code> "
                f"{_esc(item['name'])}</span><b>{item['count']}</b></div>"
                for item in techniques[:8]
            )
            + "</div>"
            if techniques
            else "<div class='muted small'>Sin técnicas ATT&amp;CK asociadas.</div>"
        )
    )

    return (
        f"<div class='hero-tags' style='margin-bottom:10px'>{''.join(chips)}</div>"
        "<div class='agenda-preview-grid'>"
        f"<div class='chart-card'><div class='chart-title'>Gráfica de severidad</div>"
        f"<img class='agenda-chart' src='data:image/png;base64,{digest.get('_chart_b64', '')}' "
        "alt='Gráfica de hallazgos por severidad'></div>"
        f"<div class='chart-card'><div class='chart-title'>Severidad</div>{sev_rows}</div>"
        "</div>"
        f"<div class='chart-card'><div class='chart-title'>Servicios más vistos</div>{services_html}</div>"
        f"<div class='chart-card'><div class='chart-title'>Puertos abiertos</div>{ports_html}</div>"
        f"<div class='chart-card'><div class='chart-title'>CVEs conocidas y servicios afectados</div>{cves_html}</div>"
        f"{top_hosts_html}"
        f"<div class='chart-card'><div class='chart-title'>Resumen MITRE ATT&amp;CK</div>{mitre_html}</div>"
    )


def _sev_cls(severity: str) -> str:
    return {
        "CRÍTICO": "crit",
        "ALTO": "high",
        "MEDIO": "med",
        "BAJO": "low",
        "INFO": "info",
    }.get(normalize_severity(severity), "info")


def render_preview_html(digest: dict, telegram_configured: bool = False) -> str:
    counts = digest.get("counts") or {}
    risk = digest.get("risk") or {}
    summary = (digest.get("messages") or {}).get("summary", "")
    alert = (digest.get("messages") or {}).get("alert", "")
    parts: list[str] = []
    if alert:
        parts.append(
            "<div class='agenda-alert'><div class='agenda-alert-head'>🚨🔴 ALERTA ROJA · "
            "servicios, fallos o CVEs nuevos</div>"
            f"<div class='agenda-tg-bubble alert'>{alert}</div></div>"
        )
    if digest.get("simulation"):
        parts.append(
            "<div class='note' style='margin-bottom:10px'>🧪 <b>Simulación</b> del informe de "
            f"<code>{_esc(digest.get('target', ''))}</code> · riesgo "
            f"<b>{int(risk.get('score', 0) or 0)}/100</b> · "
            f"{int(counts.get('CRÍTICO', 0) or 0)} críticos. "
            "No se ha lanzado ningún escaneo nuevo.</div>"
        )
    parts.append(_preview_sections_html(digest))
    parts.append(
        "<div class='chart-card'><div class='chart-title'>Vista previa de los mensajes de Telegram</div>"
        "<div class='agenda-tg-label'>Mensaje principal</div>"
        f"<div class='agenda-tg-bubble'>{summary}</div>"
    )
    if alert:
        parts.append(
            "<div class='agenda-tg-label'>Alerta roja</div>"
            f"<div class='agenda-tg-bubble alert'>{alert}</div>"
        )
    hint = (
        "Se enviará marcada como SIMULACIÓN, junto con la gráfica PNG y el informe HTML/PDF."
        if telegram_configured
        else "Telegram no configurado: añade el token y el chat ID en .env y reinicia el panel."
    )
    parts.append(
        "<div class='actions'>"
        f"<button class='btn primary' type='button' data-action='agenda-send-simulation'"
        f"{'' if telegram_configured else ' disabled'}>Enviar simulación a Telegram</button>"
        f"<span class='hint'>{_esc(hint)}</span>"
        "</div></div>"
    )
    return "".join(parts)


def preview_payload(
    digest: dict,
    *,
    telegram_status: dict | None = None,
    sent: dict | None = None,
) -> dict:
    status = telegram_status or telegram.config_status()
    png = _chart_bytes(digest)
    chart_b64 = base64.b64encode(png).decode("ascii")
    prepared = dict(digest)
    prepared["_chart_b64"] = chart_b64
    preview_html = render_preview_html(prepared, bool(status.get("configured")))
    public = copy.deepcopy(digest)
    return {
        "ok": True,
        "scan_id": digest.get("scan_id", ""),
        "target": digest.get("target", ""),
        "simulated": bool(digest.get("simulation")),
        "alert": bool(digest.get("alert")),
        "action_label": digest.get("action_label", ""),
        "digest": public,
        "chart_b64": chart_b64,
        "telegram_messages": digest.get("messages") or {},
        "telegram": status,
        "preview_html": preview_html,
        "sent": sent,
    }


def _ensure_pdf(scan_id: str, html_path: str) -> tuple[str, str]:
    """Genera el PDF bajo demanda para el envío programado."""

    if not html_path:
        return "", "sin informe HTML"
    base = Path(html_path).stem
    out = SETTINGS.reports_dir
    pdf_path = out / f"{base}.pdf"
    if pdf_path.is_file() and pdf_path.stat().st_size > 1000:
        return str(pdf_path), ""
    try:
        from .runner import get_runner

        rep = report.build(scan_id)
        result = report.generate_pdf(rep, out, base, runner=get_runner(SETTINGS))
    except Exception as exc:  # noqa: BLE001 - el PDF es opcional
        return "", str(exc)
    if result.get("ok") and result.get("path"):
        return str(result["path"]), ""
    return "", str(result.get("error") or "PDF no disponible")


def send_digest(
    digest: dict,
    *,
    schedule_id: str = "",
    client: telegram.TelegramClient | None = None,
    simulated: bool = False,
) -> dict:
    """Envía el informe por Telegram: mensaje, gráfica, alerta roja y documento."""

    scan_id = str(digest.get("scan_id") or "")
    schedule_id = str(schedule_id or digest.get("schedule_id") or "")
    simulated = bool(simulated or digest.get("simulation"))
    if client is None:
        status = telegram.config_status()
        client = telegram.make_client()
        if client is None:
            reason = status.get("reason") or "Telegram no configurado"
            telegram.record_outbox(
                "report:skipped",
                False,
                scan_id=scan_id,
                schedule_id=schedule_id,
                error=reason,
            )
            return {
                "ok": False,
                "skipped": True,
                "reason": reason,
                "results": [],
                "errors": [],
            }
    results: list[dict] = []
    errors: list[str] = []
    warnings: list[str] = []

    def attempt(kind: str, fn):
        try:
            result = fn()
            message_id = result.get("message_id", "") if isinstance(result, dict) else ""
            telegram.record_outbox(
                kind,
                True,
                scan_id=scan_id,
                schedule_id=schedule_id,
                payload={"message_id": message_id},
            )
            results.append({"kind": kind, "ok": True, "message_id": message_id})
            return True
        except Exception as exc:  # noqa: BLE001
            message = str(exc)
            errors.append(f"{kind}: {message}")
            telegram.record_outbox(
                kind,
                False,
                scan_id=scan_id,
                schedule_id=schedule_id,
                error=message,
            )
            results.append({"kind": kind, "ok": False, "error": message})
            return False

    summary = (digest.get("messages") or {}).get("summary", "")
    alert = (digest.get("messages") or {}).get("alert", "")
    if not attempt("summary", lambda: client.send_message(summary)):
        return {
            "ok": False,
            "skipped": False,
            "results": results,
            "errors": errors,
            "warnings": warnings,
        }
    attempt("chart", lambda: client.send_photo(_chart_bytes(digest), _chart_caption(digest)))
    if alert:
        attempt("alert", lambda: client.send_message(alert))

    reports = digest.get("reports") or {}
    html_path = str(reports.get("html") or "")
    if html_path and Path(html_path).is_file():
        try:
            content = Path(html_path).read_bytes()
            attempt(
                "document_html",
                lambda: client.send_document(
                    content,
                    Path(html_path).name,
                    caption="📄 Informe HTML completo de ROVSKA",
                ),
            )
        except OSError as exc:
            warnings.append(f"HTML no adjuntado: {exc}")
    else:
        warnings.append("Informe HTML no disponible para adjuntar")

    if SETTINGS.telegram_send_pdf and not simulated and scan_id:
        pdf_path, pdf_error = _ensure_pdf(scan_id, html_path)
        if pdf_path:
            try:
                content = Path(pdf_path).read_bytes()
                attempt(
                    "document_pdf",
                    lambda: client.send_document(
                        content,
                        Path(pdf_path).name,
                        caption="📄 Informe PDF completo de ROVSKA",
                    ),
                )
            except OSError as exc:
                warnings.append(f"PDF no adjuntado: {exc}")
        elif pdf_error:
            warnings.append(f"PDF no generado: {pdf_error}")

    return {
        "ok": not errors,
        "skipped": False,
        "results": results,
        "errors": errors,
        "warnings": warnings,
    }


def send_error_notice(
    target: str,
    error: str,
    *,
    schedule_id: str = "",
    client: telegram.TelegramClient | None = None,
) -> dict:
    """Avisa por Telegram si un escaneo programado falla."""

    if client is None:
        client = telegram.make_client()
    if client is None:
        return {"ok": False, "skipped": True, "reason": "Telegram no configurado"}
    text = _clip_html(
        "\n".join(
            (
                "❌ <b>ROVSKA · escaneo programado fallido</b>",
                f"🎯 <b>Objetivo:</b> <code>{_esc(target)}</code>",
                f"⚠️ <b>Error:</b> {_esc(error or 'desconocido')}",
                f"🕒 {_esc(db.utc_now())}",
            )
        )
    )
    try:
        result = client.send_message(text)
    except Exception as exc:  # noqa: BLE001
        telegram.record_outbox(
            "error_notice",
            False,
            schedule_id=schedule_id,
            error=str(exc),
        )
        return {"ok": False, "skipped": False, "error": str(exc)}
    telegram.record_outbox(
        "error_notice",
        True,
        schedule_id=schedule_id,
        payload={"message_id": result.get("message_id", "")},
    )
    return {"ok": True, "skipped": False, "message_id": result.get("message_id", "")}
