#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Orquestación de escaneos y operaciones.

Un escaneo ejecuta una cadena de herramientas, fusiona hosts/puertos, analiza
los resultados, los persiste y genera informes. Cada paso se registra como
evento para que el panel pueda seguirlo en vivo.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import analyzer, db, evidence_pack, netprobe, report
from .config import SETTINGS, Settings
from .models import Host, Port, SEV_WEIGHT, counts_by_severity, risk_meta
from .runner import get_runner
from .scope import ScopeDecision, ScopeError, assert_target
from .tools import REGISTRY, get_tool
from .tools.base import ToolContext


PROFILES: dict[str, dict] = {
    "discovery": {
        "label": "Descubrimiento",
        "description": "Hosts activos, MAC/fabricante y nombres. No escanea puertos.",
        "nmap_profile": "discovery",
        "tools": ["arp_scan", "nmap"],
    },
    "quick": {
        "label": "Rápido",
        "description": "Top-1000 + puertos curados, versiones, scripts seguros, CVEs (Vulners) y sonda HTTP.",
        "nmap_profile": "quick",
        "tools": ["arp_scan", "nmap", "vulners", "http_probe"],
    },
    "full": {
        "label": "Completo",
        "description": "Los 65535 puertos TCP (lento) y detección de versiones.",
        "nmap_profile": "full",
        "tools": ["arp_scan", "masscan", "nmap", "http_probe"],
    },
    "web": {
        "label": "Web",
        "description": "WhatWeb, Nikto, Nuclei, testssl.sh y ffuf sobre los servicios web.",
        "nmap_profile": "quick",
        "nmap_ports": "80,443,8000,8006,8080,8081,8082,8443,8888,9000,9080,9090,9443,10000,15672",
        "tools": ["nmap", "http_probe", "whatweb", "nikto", "nuclei", "testssl", "web_fuzz"],
    },
    "infra": {
        "label": "Infraestructura",
        "description": "SSH, SMB (enum4linux-ng y smbmap), LDAP, SNMP, DNS y servicios de gestión.",
        "nmap_profile": "quick",
        "nmap_ports": "22,53,111,135,139,161,389,443,445,636,1433,1883,2049,2379,2380,3306,3389,5432,5900,5985,5986,6379,8291,8728,8729,8883,9200,27017",
        "tools": ["nmap", "http_probe", "ssh_audit", "smb", "smbmap", "ldap", "snmp", "dns"],
    },
    "deep": {
        "label": "Profundo",
        "description": "Cadena completa de auditoría: red, web, infraestructura, CVEs (Vulners) y exploits públicos.",
        "nmap_profile": "quick",
        "tools": [
            "arp_scan", "nmap", "vulners", "http_probe", "whatweb", "nikto", "nuclei",
            "testssl", "web_fuzz", "ssh_audit", "smb", "smbmap", "ldap", "snmp", "dns", "searchsploit",
        ],
    },
    "attack": {
        "label": "Ataque controlado",
        "description": "Reconocimiento + hydra/metasploit en dry-run (ejecución real solo con autorización).",
        "nmap_profile": "quick",
        "tools": ["arp_scan", "nmap", "http_probe", "ssh_audit", "smb", "snmp", "hydra", "metasploit"],
        "requires_attack": True,
    },
}


def _tool_detail(meta: dict) -> str:
    """Resumen legible de los metadatos relevantes de una herramienta."""
    vulners = (meta or {}).get("vulners") if isinstance(meta, dict) else None
    if not isinstance(vulners, dict):
        return ""
    return (
        f"{vulners.get('api_queries', 0)} consulta(s) API · "
        f"{vulners.get('cache_hits', 0)} desde caché · "
        f"{vulners.get('failed_queries', 0)} fallida(s) · "
        f"{vulners.get('unconsulted_services', 0)} servicio(s) sin consultar"
    )


def _apply_snmp_meta(hosts_map: dict[str, Host], meta: dict) -> None:
    """Ajusta el SO con el sysDescr de SNMP (versión exacta si está disponible)."""
    snmp = (meta or {}).get("snmp") or {}
    if not isinstance(snmp, dict):
        return
    for ip, values in snmp.items():
        host = hosts_map.get(ip)
        if host is None or not isinstance(values, dict):
            continue
        os_name = analyzer.os_from_sysdescr(str(values.get("sysDescr", "")))
        if os_name:
            host.os = os_name


TTL_RE = re.compile(r"\bttl[= ](\d+)\b", re.I)


def _ping_ttl(ping: str, ip: str) -> int:
    try:
        result = subprocess.run(  # noqa: S603 - argv sin shell
            [ping, "-c", "1", "-W", "1", "-n", ip],
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.SubprocessError):
        return 0
    match = TTL_RE.search((result.stdout or "") + "\n" + (result.stderr or ""))
    if not match:
        return 0
    try:
        return int(match.group(1))
    except ValueError:
        return 0


def _probe_ttl(hosts: list[Host], log, cancel_event=None) -> int:
    """Sonda ICMP best-effort para desempatar SO cuando `-O` no da nada."""
    ping = shutil.which("ping")
    candidates = [host for host in hosts if host.ip and ":" not in host.ip]
    if not ping or not candidates:
        return 0
    if cancel_event is not None and cancel_event.is_set():
        return 0
    updated = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(candidates))) as pool:
        futures = {pool.submit(_ping_ttl, ping, host.ip): host for host in candidates}
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                ttl = future.result()
            except Exception:  # noqa: BLE001 - sonda best-effort
                ttl = 0
            if ttl:
                host.extra["ttl"] = ttl
                updated += 1
    if updated:
        log(f"TTL obtenido en {updated}/{len(candidates)} hosts para afinar el SO", "info")
    return updated


def _merge_hosts(hosts_map: dict[str, Host], incoming: list[Host]) -> None:
    for host in incoming:
        current = hosts_map.get(host.ip)
        if current is None:
            hosts_map[host.ip] = host
            continue
        for port in host.ports:
            current.add_port(port)
        current.hostscripts.update(host.hostscripts or {})
        current.hostnames = sorted(set(current.hostnames + host.hostnames))
        current.mac = current.mac or host.mac
        current.vendor = current.vendor or host.vendor
        current.os = current.os or host.os
        current.type = current.type or host.type
        current.extra.update(host.extra or {})


def _scope_decision(target: str, authorization: bool) -> ScopeDecision:
    return assert_target(target, SETTINGS, authorization)


def _apply_port_confirmation(
    hosts_map: dict[str, Host],
    meta: dict,
    discovered_ports: dict[str, list[int]],
    log,
) -> None:
    """Descarta puertos que masscan vio abiertos pero nmap ve cerrados.

    Sólo se tocan los puertos que masscan había descubierto y nmap volvió a
    probar en la pasada global; así no se elimina un puerto que nmap nunca
    llegó a validar.
    """
    closed = (meta or {}).get("closed_ports")
    if not isinstance(closed, dict) or not discovered_ports:
        return
    removed_total = 0
    for ip, ports in closed.items():
        host = hosts_map.get(str(ip))
        if host is None:
            continue
        claimed = {
            int(number)
            for number in (discovered_ports.get(str(ip)) or [])
            if str(number).isdigit()
        }
        drop = {int(number) for number in ports} & claimed
        if not drop:
            continue
        before = len(host.ports)
        host.ports = [
            port
            for port in host.ports
            if not (port.proto == "tcp" and port.port in drop)
        ]
        removed = before - len(host.ports)
        if removed:
            removed_total += removed
            previous = host.extra.get("discarded_ports")
            if not isinstance(previous, (list, tuple, set)):
                previous = []
            host.extra["discarded_ports"] = sorted(set(previous) | drop)
    if removed_total:
        log(
            f"nmap: {removed_total} puerto(s) de masscan descartados por estado "
            "closed/filtered",
            "warn",
        )


def run_scan(
    target: str,
    profile: str = "quick",
    options: dict | None = None,
    authorization: bool = False,
    progress=None,
    scan_id: str | None = None,
    cancel_event: threading.Event | None = None,
    settings: Settings | None = None,
) -> dict:
    settings = settings or SETTINGS
    options = dict(options or {})
    if profile not in PROFILES:
        raise ValueError(f"perfil desconocido: {profile}")
    decision = _scope_decision(target, authorization)

    scan_id = scan_id or db.new_id("scan")
    operation_id = db.new_id("op")
    started = db.utc_now()
    config = PROFILES[profile]
    mode = config.get("nmap_profile", "quick")
    if mode == "quick":
        mode = f"top-ports-{int(options.get('top_ports', 1000))}"
    elif mode == "full":
        mode = "full"
    elif mode == "discovery":
        mode = "discovery"

    with db.tx() as conn:
        conn.execute(
            "INSERT INTO scans (id, target, profile, mode, status, started_at, options_json, stats_json) "
            "VALUES (?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET status='running', started_at=excluded.started_at, "
            "target=excluded.target, profile=excluded.profile, mode=excluded.mode, "
            "options_json=excluded.options_json",
            (scan_id, target, profile, mode, "running", started, db.json_dumps(options), "{}"),
        )
        conn.execute(
            "INSERT INTO operations (id, scan_id, kind, tool, target, params_json, status, risk_level, dry_run, started_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                operation_id,
                scan_id,
                "scan",
                profile,
                target,
                db.json_dumps(options),
                "running",
                "safe" if profile != "attack" else "attack",
                1 if profile != "attack" else 0,
                started,
            ),
        )

    def log(message: str, level: str = "info") -> None:
        db.record_event(message, level, operation_id=operation_id, scan_id=scan_id)
        if progress:
            try:
                progress(message, level)
            except Exception:  # noqa: BLE001
                pass

    runner = get_runner(settings)
    workdir = runner.workdir(operation_id)
    hosts_map: dict[str, Host] = {}
    discovered_ports: dict[str, list[int]] = {}
    tool_findings = []
    tool_good: list[str] = []
    tool_summary: list[dict] = []
    commands: list[tuple[str, list[str]]] = []
    proxmox: dict = {
        "cluster": "",
        "nodes_count": "",
        "quorate": "",
        "version": "",
        "source_ip": "",
        "nodes": [],
        "guests": [],
    }

    log(
        f"Escaneo {profile} sobre {target} · runner={runner.name} · {decision.host_count} hosts",
        "start",
    )

    try:
        for tool_name in config["tools"]:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("escaneo cancelado por el usuario")
            tool = get_tool(tool_name)
            if tool is None:
                continue
            tool_options = dict(options)
            tool_options.setdefault("nmap_profile", config.get("nmap_profile", "quick"))
            if config.get("nmap_ports"):
                tool_options.setdefault("nmap_ports", config["nmap_ports"])
            if profile == "full":
                # En `full` masscan descubre puertos y nmap solo valida esos.
                # Si masscan falla o no está, nmap cae a `-p-` sin cambios.
                tool_options.setdefault("use_masscan", True)
                tool_options.setdefault("masscan_rate", 1000)
            if tool_name == "nmap" and discovered_ports:
                tool_options.setdefault(
                    "host_ports",
                    {ip: list(ports) for ip, ports in discovered_ports.items()},
                )
            if profile == "attack":
                tool_options.setdefault("authorization", authorization)

            if not tool.available(runner):
                log(f"{tool_name}: no disponible, se omite", "warn")
                tool_summary.append(
                    {"tool": tool_name, "status": "missing", "duration": 0, "error": "binario no disponible"}
                )
                continue

            if tool.spec.requires_attack and not settings.allow_attack:
                log(
                    f"{tool_name}: operación ofensiva real deshabilitada; se ejecutará en dry-run",
                    "warn",
                )

            ctx = ToolContext(
                runner=runner,
                target=target,
                workdir=workdir,
                options=tool_options,
                log=lambda message, level="info": log(f"{tool_name}: {message}", level),
                scan_id=scan_id,
                operation_id=operation_id,
                timeout=settings.tool_timeout,
                settings=settings,
                hosts=list(hosts_map.values()),
                cancel_event=cancel_event,
            )
            started_tool = time.monotonic()
            run_id = db.new_id("tr")
            try:
                result = tool.run(ctx)
            except Exception as exc:  # noqa: BLE001
                duration = time.monotonic() - started_tool
                log(f"{tool_name}: error inesperado: {exc}", "error")
                tool_summary.append(
                    {"tool": tool_name, "status": "error", "duration": round(duration, 2), "error": str(exc)}
                )
                db.execute(
                    "INSERT INTO tool_runs (id, scan_id, operation_id, tool, argv_json, started_at, finished_at, exit_code, meta_json, error) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        run_id,
                        scan_id,
                        operation_id,
                        tool_name,
                        "[]",
                        db.utc_now(),
                        db.utc_now(),
                        -1,
                        "{}",
                        str(exc),
                    ),
                )
                continue
            duration = time.monotonic() - started_tool

            for argv in [*ctx.commands, *(result.meta.get("commands") or [])]:
                if argv:
                    entry = (tool_name, [str(part) for part in argv])
                    if entry not in commands:
                        commands.append(entry)

            _merge_hosts(hosts_map, result.hosts)
            _apply_snmp_meta(hosts_map, result.meta)
            for host in hosts_map.values():
                analyzer.enrich_ports(host)
            if tool_name == "masscan" and result.ok and not result.skipped:
                discovered_ports = {
                    host.ip: sorted(
                        {
                            port.port
                            for port in host.ports
                            if port.proto == "tcp" and port.state == "open"
                        }
                    )
                    for host in result.hosts
                }
                discovered_ports = {
                    ip: ports for ip, ports in discovered_ports.items() if ports
                }
            if tool_name == "nmap":
                _apply_port_confirmation(
                    hosts_map, result.meta, discovered_ports, log
                )
            # Persistencia incremental: el panel puede ver hosts/puertos
            # mientras el escaneo sigue con las siguientes fases.
            if result.hosts:
                try:
                    _persist_hosts(scan_id, list(hosts_map.values()))
                except Exception as exc:  # noqa: BLE001 - no romper el escaneo
                    log(f"{tool_name}: persistencia parcial fallida: {exc}", "warn")
            tool_findings.extend(result.findings)
            tool_good.extend(result.good)
            for raw_path in result.raw:
                _record_evidence(raw_path, operation_id, scan_id)

            status = "skipped" if result.skipped else ("ok" if result.ok else "error")
            detail = _tool_detail(result.meta)
            tool_summary.append(
                {
                    "tool": tool_name,
                    "status": status,
                    "duration": round(duration, 2),
                    "error": result.error,
                    "detail": detail,
                    "hosts": len(result.hosts),
                    "findings": len(result.findings),
                }
            )
            try:
                meta_json = db.json_dumps(result.meta)
            except (TypeError, ValueError):
                meta_json = "{}"
            db.execute(
                "INSERT INTO tool_runs (id, scan_id, operation_id, tool, argv_json, started_at, finished_at, exit_code, output_path, parsed, meta_json, error) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    scan_id,
                    operation_id,
                    tool_name,
                    db.json_dumps(result.command),
                    db.utc_now(),
                    db.utc_now(),
                    0 if result.ok else 1,
                    "",
                    1,
                    meta_json,
                    result.error,
                ),
            )
            log(
                f"{tool_name}: {status} · {len(result.hosts)} hosts · {len(result.findings)} hallazgos · {duration:.1f}s",
                "ok" if result.ok else "warn",
            )

        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("escaneo cancelado por el usuario")

        if not hosts_map:
            log("No se detectaron hosts activos.", "warn")

        hosts = sorted(hosts_map.values(), key=lambda h: _ip_key(h.ip))
        if profile != "discovery" and not options.get("no_os"):
            _probe_ttl(hosts, log, cancel_event)
        proxmox = _proxmox_probe(hosts, log)
        analysis = analyzer.analyze(hosts, tool_findings, tool_good, proxmox)
        findings = analysis["findings"]
        good = analysis["good_checks"]
        counts = analysis["counts"]
        score = min(100, sum(SEV_WEIGHT.get(f.severity, 0) for f in findings))
        risk = risk_meta(score, counts, len(findings))

        _persist_results(scan_id, hosts, findings, good)
        stats = {
            "counts": counts,
            "risk": risk,
            "proxmox": proxmox,
            "scope": decision.to_dict(),
            "tools": tool_summary,
            "total_hosts": len(hosts),
            "total_ports": sum(len(h.ports) for h in hosts),
            "unique_services": len({p.service for h in hosts for p in h.ports if p.service}),
            "finished_at": db.utc_now(),
        }
        with db.tx() as conn:
            conn.execute(
                "UPDATE scans SET status='done', finished_at=?, stats_json=? WHERE id=?",
                (db.utc_now(), db.json_dumps(stats), scan_id),
            )
            conn.execute(
                "UPDATE operations SET status='done', finished_at=? WHERE id=?",
                (db.utc_now(), operation_id),
            )
        log(
            f"Escaneo completado: {len(hosts)} hosts, {len(findings)} hallazgos, riesgo {risk['score']}",
            "done",
        )
        # El PDF se renderiza bajo demanda desde Informes: alargar el final
        # del escaneo con WeasyPrint no aporta nada al operador.
        paths = report.write_reports(scan_id, include_pdf=False)
        stats["reports"] = paths
        with db.tx() as conn:
            conn.execute("UPDATE scans SET stats_json=? WHERE id=?", (db.json_dumps(stats), scan_id))
        data = report.build(scan_id)
        if options.get("evidence"):
            try:
                pack_dir = evidence_pack.build(
                    scan_id=scan_id,
                    target=target,
                    profile=profile,
                    report_data=data,
                    raw_dir=workdir,
                    commands=commands,
                )
                stats["evidence"] = str(pack_dir)
                with db.tx() as conn:
                    conn.execute("UPDATE scans SET stats_json=? WHERE id=?", (db.json_dumps(stats), scan_id))
                log(f"Evidencia verificable: {pack_dir}", "ok")
            except Exception as exc:  # noqa: BLE001 - no romper el escaneo por la evidencia
                log(f"evidencia no generada: {exc}", "warn")
        return data

    except Exception as exc:  # noqa: BLE001
        cancelled = bool(cancel_event is not None and cancel_event.is_set())
        status = "cancelled" if cancelled else "error"
        log(f"Escaneo {'cancelado' if cancelled else 'fallido'}: {exc}", "warn" if cancelled else "error")
        with db.tx() as conn:
            conn.execute(
                "UPDATE scans SET status=?, finished_at=?, error=? WHERE id=?",
                (status, db.utc_now(), None if cancelled else str(exc), scan_id),
            )
            conn.execute(
                "UPDATE operations SET status=?, finished_at=?, error=? WHERE id=?",
                (status, db.utc_now(), None if cancelled else str(exc), operation_id),
            )
        raise


def _host_port_rows(scan_id: str, hosts: list[Host]) -> tuple[list[tuple], list[tuple]]:
    host_rows = []
    port_rows = []
    for host in hosts:
        extra = dict(host.extra)
        extra["risk"] = host.extra.get("risk", 0)
        host_rows.append(
            (
                scan_id,
                host.ip,
                host.mac,
                host.vendor,
                db.json_dumps(host.hostnames),
                host.os,
                host.type,
                int(host.extra.get("risk", 0)),
                db.json_dumps(extra),
            )
        )
        for port in host.ports:
            port_rows.append(
                (
                    scan_id,
                    host.ip,
                    port.port,
                    port.proto,
                    port.state,
                    port.service,
                    port.product,
                    port.version,
                    port.extrainfo,
                    db.json_dumps(port.scripts),
                )
            )
    return host_rows, port_rows


def _persist_hosts(scan_id: str, hosts: list[Host]) -> None:
    """Guarda hosts/puertos sin tocar hallazgos, para ver avance en vivo."""
    host_rows, port_rows = _host_port_rows(scan_id, hosts)
    with db.tx() as conn:
        conn.executemany(
            "INSERT INTO hosts (scan_id, ip, mac, vendor, hostnames_json, os, type, risk, extra_json) "
            "VALUES (?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(scan_id, ip) DO UPDATE SET "
            "mac=excluded.mac, vendor=excluded.vendor, hostnames_json=excluded.hostnames_json, "
            "os=excluded.os, type=excluded.type, risk=excluded.risk, extra_json=excluded.extra_json",
            host_rows,
        )
        conn.executemany(
            "INSERT INTO ports (scan_id, ip, port, proto, state, service, product, version, extrainfo, scripts_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(scan_id, ip, port, proto) DO UPDATE SET "
            "state=excluded.state, service=excluded.service, product=excluded.product, "
            "version=excluded.version, extrainfo=excluded.extrainfo, scripts_json=excluded.scripts_json",
            port_rows,
        )


def _persist_results(scan_id: str, hosts: list[Host], findings, good: list[str]) -> None:
    host_rows, port_rows = _host_port_rows(scan_id, hosts)
    finding_rows = []
    for finding in findings:
        finding_rows.append(
            (
                db.new_id("f"),
                scan_id,
                finding.host,
                finding.severity,
                finding.title,
                finding.evidence,
                finding.recommendation,
                db.json_dumps(finding.cves),
                db.json_dumps(finding.cwe),
                db.json_dumps(finding.attack),
                db.json_dumps(finding.frameworks),
                finding.source,
                finding.confidence,
                db.json_dumps(finding.tags),
                db.utc_now(),
            )
        )
    with db.tx() as conn:
        conn.execute("DELETE FROM hosts WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM ports WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM good_checks WHERE scan_id=?", (scan_id,))
        conn.executemany(
            "INSERT INTO hosts (scan_id, ip, mac, vendor, hostnames_json, os, type, risk, extra_json) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            host_rows,
        )
        conn.executemany(
            "INSERT INTO ports (scan_id, ip, port, proto, state, service, product, version, extrainfo, scripts_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            port_rows,
        )
        conn.executemany(
            "INSERT INTO findings (id, scan_id, ip, severity, title, evidence, recommendation, cves_json, cwe_json, "
            "attack_json, frameworks_json, source, confidence, tags_json, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            finding_rows,
        )
        conn.executemany(
            "INSERT INTO good_checks (scan_id, text) VALUES (?,?)",
            [(scan_id, text) for text in good],
        )


def _record_evidence(path: str, operation_id: str, scan_id: str) -> None:
    import hashlib

    try:
        data = Path(path).read_bytes()
    except OSError:
        return
    db.execute(
        "INSERT INTO evidence (operation_id, scan_id, kind, path, sha256, created_at) VALUES (?,?,?,?,?,?)",
        (operation_id, scan_id, "tool-output", path, hashlib.sha256(data).hexdigest(), db.utc_now()),
    )


def _proxmox_probe(hosts: list[Host], log) -> dict:
    proxmox = {
        "cluster": "",
        "nodes_count": "",
        "quorate": "",
        "version": "",
        "source_ip": "",
        "nodes": [],
        "guests": [],
    }
    for host in hosts:
        if not any(p.port == 9221 for p in host.ports):
            continue
        url = f"http://{host.ip}:9221/pve?cluster=1"
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                body = response.read(500_000).decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, ValueError):
            continue
        version_match = re.search(r'pve_version_info\{[^}]*version="([^"]+)"', body)
        if version_match:
            proxmox["version"] = version_match.group(1)
        cluster_match = re.search(r"pve_cluster_info\{([^}]+)\}", body)
        if cluster_match:
            attrs = _prom_attrs(cluster_match.group(1))
            proxmox["cluster"] = attrs.get("id", "").replace("cluster/", "")
            proxmox["nodes_count"] = attrs.get("nodes", "")
            proxmox["quorate"] = attrs.get("quorate", "")
            proxmox["source_ip"] = host.ip
        for node_match in re.finditer(r"pve_node_info\{([^}]+)\}", body):
            attrs = _prom_attrs(node_match.group(1))
            if attrs.get("name") and all(n.get("name") != attrs["name"] for n in proxmox["nodes"]):
                proxmox["nodes"].append(attrs)
        for guest_match in re.finditer(r"pve_guest_info\{([^}]+)\}", body):
            attrs = _prom_attrs(guest_match.group(1))
            if attrs.get("id") and all(g.get("id") != attrs["id"] for g in proxmox["guests"]):
                proxmox["guests"].append(attrs)
        if proxmox["cluster"] or proxmox["version"]:
            log(f"Proxmox detectado en {host.ip}: {proxmox['cluster']} {proxmox['version']}", "ok")
            break
    return proxmox


def _prom_attrs(raw: str) -> dict:
    attrs = {}
    for part in raw.split(","):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        attrs[key.strip()] = value.strip().strip('"')
    return attrs


def _ip_key(ip: str):
    import ipaddress

    try:
        value = ipaddress.ip_address(ip)
        return (value.version, int(value))
    except ValueError:
        return (99, ip)


# --- operaciones individuales ---------------------------------------------


def run_operation(
    tool_name: str,
    target: str,
    params: dict | None = None,
    authorization: bool = False,
    dry_run: bool = True,
    scan_id: str | None = None,
    settings: Settings | None = None,
    progress=None,
    cancel_event: threading.Event | None = None,
    operation_id: str | None = None,
) -> dict:
    settings = settings or SETTINGS
    params = dict(params or {})
    decision = _scope_decision(target, authorization)
    tool = get_tool(tool_name)
    if tool is None:
        raise ValueError(f"herramienta desconocida: {tool_name}")
    if tool.spec.requires_attack and not settings.allow_attack:
        dry_run = True
    if dry_run:
        params["execute"] = False
    else:
        params.setdefault("execute", True)
    params.setdefault("authorization", authorization)

    operation_id = operation_id or db.new_id("op")
    started = db.utc_now()
    db.execute(
        "INSERT INTO operations (id, scan_id, kind, tool, target, params_json, status, risk_level, dry_run, started_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET status='running', started_at=excluded.started_at, "
        "target=excluded.target, params_json=excluded.params_json, dry_run=excluded.dry_run",
        (
            operation_id,
            scan_id,
            "tool",
            tool_name,
            target,
            db.json_dumps(params),
            "running",
            "attack" if tool.spec.requires_attack else "safe",
            1 if dry_run else 0,
            started,
        ),
    )

    lines: list[str] = []

    def log(message: str, level: str = "info") -> None:
        lines.append(message)
        db.record_event(message, level, operation_id=operation_id, scan_id=scan_id)
        if progress:
            try:
                progress(message, level)
            except Exception:  # noqa: BLE001
                pass

    runner = get_runner(settings)
    if not tool.available(runner):
        message = f"{tool_name} no está disponible en el runner {runner.name}"
        db.execute(
            "UPDATE operations SET status='error', finished_at=?, error=? WHERE id=?",
            (db.utc_now(), message, operation_id),
        )
        log(message, "error")
        return _load_operation(operation_id)

    if not params.get("hosts") and not params.get("ports"):
        inventory = operation_inventory(target)
        if inventory:
            params["hosts"] = [{"ip": target, "ports": inventory}]
            log(
                f"Puertos considerados en {target}: "
                + ", ".join(str(item["port"]) for item in inventory),
                "info",
            )
        elif not dry_run:
            ports = netprobe.open_ports(target, netprobe.ports_for(tool.spec.category))
            if ports:
                params["ports"] = ports
                log(
                    f"Puertos abiertos en {target}: "
                    + ", ".join(str(port) for port in ports),
                    "info",
                )
            else:
                log(
                    "Sin puertos conocidos para el objetivo; indica 'ports' en los "
                    "parámetros o ejecuta antes un escaneo del host.",
                    "warn",
                )

    hosts = _hosts_from_params(params, target)
    ctx = ToolContext(
        runner=runner,
        target=target,
        workdir=runner.workdir(operation_id),
        options=params,
        log=lambda message, level="info": log(f"{tool_name}: {message}", level),
        scan_id=scan_id or "",
        operation_id=operation_id,
        timeout=settings.tool_timeout,
        settings=settings,
        hosts=hosts,
        cancel_event=cancel_event,
    )

    def stored_text() -> str:
        return "\n".join(lines)[-20000:]

    log(f"Operación {tool_name} sobre {target} (dry_run={dry_run})", "start")
    if cancel_event is not None and cancel_event.is_set():
        log(f"Operación {tool_name} cancelada antes de ejecutar", "warn")
        db.execute(
            "UPDATE operations SET status='cancelled', finished_at=?, log=? WHERE id=?",
            (db.utc_now(), stored_text(), operation_id),
        )
        return _load_operation(operation_id)
    try:
        result = tool.run(ctx)
        if cancel_event is not None and cancel_event.is_set():
            log(f"Operación {tool_name} cancelada por el usuario", "warn")
            db.execute(
                "UPDATE operations SET status='cancelled', finished_at=?, log=? WHERE id=?",
                (db.utc_now(), stored_text(), operation_id),
            )
            return _load_operation(operation_id)
        if result.command:
            rendered = "$ " + " ".join(result.command)
            if not any(rendered in line for line in lines):
                lines.append(rendered)
        if result.error and not any(result.error in line for line in lines):
            lines.append(result.error)
        for finding in result.findings:
            lines.append(f"[{finding.severity}] {finding.title}: {finding.evidence}")
        log(f"Operación {tool_name} terminada", "done" if result.ok else "warn")
        db.execute(
            "UPDATE operations SET status=?, finished_at=?, exit_code=?, log=?, result_json=? WHERE id=?",
            (
                "done" if result.ok else "error",
                db.utc_now(),
                0 if result.ok else 1,
                stored_text(),
                db.json_dumps(result.to_dict()),
                operation_id,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        cancelled = bool(cancel_event is not None and cancel_event.is_set())
        log(
            f"Operación {tool_name} {'cancelada' if cancelled else 'fallida'}: {exc}",
            "warn" if cancelled else "error",
        )
        db.execute(
            "UPDATE operations SET status=?, finished_at=?, error=?, log=? WHERE id=?",
            (
                "cancelled" if cancelled else "error",
                db.utc_now(),
                None if cancelled else str(exc),
                stored_text(),
                operation_id,
            ),
        )
    return _load_operation(operation_id)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _known_open_ports(ip: str) -> list[dict]:
    """Puertos abiertos del escaneo más reciente que vio este host."""
    row = db.query_one(
        "SELECT p.scan_id FROM ports p JOIN scans s ON s.id = p.scan_id "
        "WHERE p.ip=? AND p.state='open' AND p.proto='tcp' "
        "ORDER BY s.started_at DESC LIMIT 1",
        (ip,),
    )
    if not row:
        return []
    rows = db.query(
        "SELECT port, proto, service, product, version FROM ports "
        "WHERE scan_id=? AND ip=? AND state='open' AND proto='tcp' ORDER BY port",
        (row["scan_id"], ip),
    )
    return [
        {
            "port": int(item["port"]),
            "proto": item.get("proto", "tcp"),
            "service": item.get("service", ""),
            "product": item.get("product", ""),
            "version": item.get("version", ""),
        }
        for item in rows
    ][: netprobe.MAX_PORTS]


def operation_inventory(target: str) -> list[dict]:
    """Inventario de puertos conocido para un objetivo de una sola IP."""
    text = str(target or "").strip()
    return _known_open_ports(text) if _is_ip(text) else []


def _hosts_from_params(params: dict, target: str) -> list[Host]:
    raw_hosts = params.get("hosts")
    hosts: list[Host] = []
    if isinstance(raw_hosts, list):
        for item in raw_hosts:
            if isinstance(item, dict) and item.get("ip"):
                host = Host(ip=str(item["ip"]))
                for port in item.get("ports", []) or []:
                    if isinstance(port, dict):
                        host.add_port(
                            Port(
                                port=int(port.get("port", 0)),
                                proto=port.get("proto", "tcp"),
                                service=port.get("name") or port.get("service", ""),
                                product=port.get("product", ""),
                                version=port.get("version", ""),
                            )
                        )
                    elif isinstance(port, int):
                        host.add_port(Port(port=port))
                hosts.append(host)
    if not hosts:
        host = Host(ip=target)
        for port in params.get("ports", []) or []:
            try:
                host.add_port(Port(port=int(port)))
            except (TypeError, ValueError):
                continue
        hosts.append(host)
    return hosts


def _load_operation(operation_id: str) -> dict:
    row = db.query_one("SELECT * FROM operations WHERE id=?", (operation_id,))
    if not row:
        raise KeyError(operation_id)
    row["params"] = db.json_loads(row.pop("params_json", "{}"), {})
    row["result"] = db.json_loads(row.pop("result_json", "{}"), {})
    return row
