#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Paquete de evidencia de ROVSKA.

Un escaneo de ROVSKA puede dejar, además de sus informes habituales, una
carpeta autocontenida y verificable al estilo MIDGARD: XML crudo de nmap,
hosts en JSON/CSV, informe HTML, resumen y un ``manifest.json`` con el SHA-256
de cada artefacto.

La evidencia se genera con el **mismo** escaneo, sin lanzar un segundo nmap.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import SETTINGS

XML_PATTERN = "nmap_*.xml"


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _slug(value: str, limit: int = 60) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", str(value or "")).strip("_")
    return (cleaned or "scan")[:limit]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json(path: Path, data) -> None:
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def _port_label(port: dict) -> str:
    service = str(port.get("name") or port.get("service") or "").strip()
    number = port.get("port", "")
    proto = port.get("proto", "tcp")
    return f"{number}/{proto}" + (f" {service}" if service else "")


def _host_ports(host: dict) -> str:
    ports = [
        _port_label(port)
        for port in host.get("ports") or []
        if str(port.get("state", "open")) in {"open", "open|filtered"}
    ]
    return ", ".join(ports) if ports else "—"


def _summary(report_data: dict, meta: dict) -> str:
    hosts = report_data.get("hosts") or []
    findings = report_data.get("findings") or []
    risk = report_data.get("risk") or {}
    counts = report_data.get("counts") or {}
    lines = [
        f"# ROVSKA · {meta.get('target', '')}",
        "",
        f"- Fecha: {meta.get('created_at', '')}",
        f"- Perfil: {meta.get('profile', '')}",
        f"- Escaneo: {meta.get('scan_id', '')}",
        f"- Hosts: {len(hosts)} · Puertos: {meta.get('counts', {}).get('open_ports', 0)}",
        f"- Hallazgos: {len(findings)} · Riesgo: {risk.get('score', 0)}/100 ({risk.get('label', '')})",
        f"- Severidades: crítico {counts.get('CRÍTICO', 0)}, alto {counts.get('ALTO', 0)}, "
        f"medio {counts.get('MEDIO', 0)}, bajo {counts.get('BAJO', 0)}, info {counts.get('INFO', 0)}",
        "",
        "## Hosts",
        "",
        "| IP | SO | Puertos | Riesgo |",
        "|---|---|---|---:|",
    ]
    for host in hosts:
        os_name = str(host.get("os") or "SO desconocido").replace("|", "\\|")
        lines.append(
            f"| {host.get('ip', '')} | {os_name} | {_host_ports(host).replace('|', '\\|')} | {host.get('risk', 0)} |"
        )
    if not hosts:
        lines.append("| — | — | — | 0 |")
    lines += ["", "## Hallazgos destacados", ""]
    for finding in findings[:40]:
        lines.append(
            f"- **{finding.get('severity', '')}** · {finding.get('title', '')} "
            f"({finding.get('host', '') or 'general'})"
        )
    if not findings:
        lines.append("- Sin hallazgos registrados.")
    lines.append("")
    return "\n".join(lines)


def build(
    scan_id: str,
    target: str,
    profile: str,
    report_data: dict,
    *,
    raw_dir: Path | str | None = None,
    commands: list[tuple[str, list[str]]] | None = None,
    root: Path | str | None = None,
) -> Path:
    """Crea el paquete de evidencia y devuelve su directorio."""

    evidence_root = Path(root) if root else Path(SETTINGS.base_dir) / "evidence"
    evidence_root.mkdir(parents=True, exist_ok=True)
    run_id = f"rovska-{_slug(scan_id)}"
    run_dir = evidence_root / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    hosts = report_data.get("hosts") or []
    findings = report_data.get("findings") or []
    risk = report_data.get("risk") or {}
    open_ports = sum(
        1
        for host in hosts
        for port in host.get("ports") or []
        if str(port.get("state", "open")) in {"open", "open|filtered"}
    )
    created_at = _now_iso()
    meta = {
        "tool": "ROVSKA",
        "engine": "ROVSKA",
        "version": __version__,
        "scan_id": scan_id,
        "run_id": run_id,
        "target": target,
        "profile": profile,
        "created_at": created_at,
        "finished_at": report_data.get("finished_at") or created_at,
        "status": "ok",
        "counts": {"hosts": len(hosts), "open_ports": open_ports, "findings": len(findings)},
        "risk": risk,
        "ai_runtime": False,
        "telemetry": False,
        "external_network": "solo el objetivo autorizado",
    }

    command_lines = [
        "# ROVSKA · evidencia de escaneo",
        f"# target: {target}",
        f"# profile: {profile}",
        f"# scan_id: {scan_id}",
        f"# date: {created_at}",
        "#",
        "# comandos ejecutados:",
    ]
    for tool_name, argv in commands or []:
        command_lines.append(f"[{tool_name}] {' '.join(str(part) for part in argv)}")
    if not commands:
        command_lines.append("(sin comandos registrados)")
    command_lines.append("")
    (run_dir / "command.txt").write_text("\n".join(command_lines), encoding="utf-8")

    copied: list[str] = []
    raw_path = Path(raw_dir) if raw_dir else None
    if raw_path is not None and raw_path.is_dir():
        for path in sorted(raw_path.glob(XML_PATTERN)):
            if path.is_file():
                shutil.copy2(path, run_dir / path.name)
                copied.append(path.name)

    _write_json(run_dir / "hosts.json", {"meta": meta, "hosts": hosts})
    _write_json(run_dir / "findings.json", findings)

    with (run_dir / "hosts.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["ip", "mac", "fabricante", "so", "tipo", "riesgo", "puertos", "servicios", "hallazgos"])
        for host in hosts:
            writer.writerow(
                [
                    host.get("ip", ""),
                    host.get("mac", ""),
                    host.get("vendor", ""),
                    host.get("os", ""),
                    host.get("type", ""),
                    host.get("risk", 0),
                    ",".join(
                        str(port.get("port"))
                        for port in host.get("ports") or []
                        if str(port.get("state", "open")) in {"open", "open|filtered"}
                    ),
                    "; ".join(_port_label(port) for port in host.get("ports") or []),
                    (host.get("severity_counts") or {}).get("total", ""),
                ]
            )

    summary_path = run_dir / "summary.md"
    summary_path.write_text(_summary(report_data, meta), encoding="utf-8")

    try:
        from .report import render_html

        (run_dir / "report.html").write_text(render_html(report_data), encoding="utf-8")
    except Exception:  # noqa: BLE001 - la evidencia no debe romper el escaneo
        (run_dir / "report.html").write_text(
            "<!doctype html><meta charset=\"utf-8\"><title>ROVSKA</title>"
            f"<h1>ROVSKA · {target}</h1><p>Informe HTML no disponible; revisa summary.md.</p>",
            encoding="utf-8",
        )

    artifacts = {}
    for path in sorted(run_dir.iterdir()):
        if path.is_file() and path.name != "manifest.json":
            artifacts[path.name] = {"sha256": _sha256(path), "bytes": path.stat().st_size}
    meta["artifacts"] = artifacts
    meta["raw_xml"] = copied
    _write_json(run_dir / "manifest.json", meta)
    return run_dir
