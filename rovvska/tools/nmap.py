#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Adaptador de Nmap: descubrimiento, puertos, versiones y scripts NSE."""

from __future__ import annotations

import ipaddress
import os
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from ..models import Host, Port
from .base import Tool, ToolContext, ToolResult, ToolSpec


SAFE_SCRIPTS = [
    "banner",
    "http-title",
    "http-headers",
    "ssl-cert",
    "ssh-hostkey",
    "rpcinfo",
]
INFRA_SCRIPTS = [
    "smb-os-discovery",
    "smb-security-mode",
    "smb2-security-mode",
    "smb2-time",
    "dns-recursion",
    "dns-service-discovery",
]
WEB_SCRIPTS = [
    "http-methods",
    "http-security-headers",
    "http-server-header",
    "http-enum",
]

CURATED_PORTS = (
    "22,23,25,53,80,111,135,139,161,389,443,445,512,513,514,587,631,636,"
    "873,902,993,995,1080,1433,1521,1883,2049,2375,2376,2379,2380,3000,"
    "3128,3306,3389,4008,4369,5000,5432,5601,5672,5900,5985,5986,6379,"
    "6443,7001,8000,8006,8080,8081,8082,8112,8291,8443,8728,8729,8883,"
    "8888,9000,9042,9080,9090,9100,9117,9200,9221,9300,9443,10000,10250,"
    "11211,15672,27017,50000"
)

# Reintentos suaves: solo para hosts a los que masscan les vio puertos pero
# nmap no consiguió versión. Nunca usan -O ni scripts y tienen presupuesto.
RETRY_MAX_HOSTS = 16
RETRY_HOST_TIMEOUT = 90
RETRY_TOTAL_BUDGET = 240
RETRY_MAX_RATE = 200


class NmapTool(Tool):
    spec = ToolSpec(
        name="nmap",
        binary="nmap",
        category="network",
        description="Descubrimiento de hosts, puertos, versiones y scripts NSE seguros.",
        phase="recon",
        essential=True,
        profiles=("discovery", "quick", "full", "web", "infra", "deep", "attack"),
        attack=("T1595", "T1046"),
    )

    def run(self, ctx: ToolContext) -> ToolResult:
        if not self.available(ctx.runner):
            return self.missing(ctx)

        options = ctx.options or {}
        nmap_profile = options.get("nmap_profile", "quick")
        os_detection = bool(options.get("os_detection", True))
        host_ports = self._host_ports(options)
        result = ToolResult(tool=self.name)

        if nmap_profile == "discovery":
            self._discovery(ctx, result)
            self._finalize_port_states(result)
            return result

        # Sin hosts activos no se escanea el rango completo con -Pn: eso
        # marcaría las 256 direcciones como "up" y agotaría el tiempo.
        if not self._scan_targets(ctx):
            result.skipped = True
            result.meta["reason"] = "sin hosts activos"
            ctx.warn("nmap: el descubrimiento no encontró hosts activos; se omite el escaneo de puertos")
            return result

        explicit_ports = str(options.get("nmap_ports", "")).strip()
        top_ports = int(options.get("top_ports", 1000))
        scripts = list(SAFE_SCRIPTS)
        if nmap_profile in {"infra", "deep", "attack"}:
            scripts += INFRA_SCRIPTS
        if nmap_profile in {"web", "deep"}:
            scripts += WEB_SCRIPTS
        if options.get("no_scripts"):
            scripts = []

        if explicit_ports:
            self._scan(ctx, result, ["-p", explicit_ports], "ports", scripts, os_detection=os_detection)
        elif nmap_profile == "full" and host_ports:
            # masscan ya ha descubierto los puertos abiertos: nmap solo hace
            # versiones/scripts sobre esa unión y reintenta por host lo que
            # falte. Evita repetir el barrido completo con `-p-`.
            self._full_from_masscan(ctx, result, host_ports, scripts, os_detection=os_detection)
        elif nmap_profile == "full":
            self._scan(ctx, result, ["-p-"], "full", scripts, os_detection=os_detection)
        else:
            # La pasada top-1000 excluye los puertos curados para no repetir
            # sondeos; la pasada curada los cubre completos.
            self._scan(
                ctx,
                result,
                ["--top-ports", str(top_ports)],
                "top",
                scripts,
                os_detection=os_detection,
                exclude_ports=CURATED_PORTS,
            )
            # Los puertos de gestión/LAN no suelen estar en el top-1000.
            # La detección de SO ya se hizo en la pasada anterior.
            self._scan(
                ctx,
                result,
                ["-p", CURATED_PORTS],
                "curated",
                scripts,
                os_detection=False,
            )

        # Sondeo UDP/161 opcional para obtener sysDescr (p. ej. versión RouterOS).
        if options.get("snmp_udp"):
            self._scan(
                ctx,
                result,
                ["-p", "161"],
                "snmp",
                [],
                os_detection=False,
                udp=True,
            )

        self._finalize_port_states(result)
        return result

    # -- pasadas -------------------------------------------------------

    def _scan_targets(self, ctx: ToolContext, *, discover: bool = True) -> list[str]:
        """Limita nmap a los hosts activos del objetivo.

        Sin esto, un perfil sobre ``192.168.1.0/24`` con ``-Pn`` marca los 256
        hosts como activos y lanza detección de versión/SO contra todos, lo que
        agota el timeout y deja el XML sin escribir. ``arp_scan`` ya ha
        descubierto los hosts reales en la LAN local; reutilizamos su lista.

        Si ``arp_scan`` no encontró nada (objetivo enrutado o fuera de la LAN
        local) se hace un descubrimiento con ``nmap -sn`` y se escanean solo
        los hosts que responden. Así una subred enrutada no produce hosts
        fantasma ni pierde puertos/CVE por timeout. La lista se calcula una
        sola vez por ejecución y se cachea en el contexto.
        """
        cached = getattr(ctx, "_nmap_scan_targets", None)
        if cached is not None:
            return list(cached)

        target = str(ctx.target or "").strip()
        discovered: list[str] = []
        for host in ctx.hosts or []:
            ip = str(getattr(host, "ip", "") or "").strip()
            if ip and ip not in discovered:
                discovered.append(ip)
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            network = None

        if discovered:
            inside: list[str] = []
            for ip in discovered:
                try:
                    if network is not None and ipaddress.ip_address(ip) in network:
                        inside.append(ip)
                except ValueError:
                    continue
            targets = inside or ([target] if target else [])
        elif network is not None and discover and network.num_addresses > 1:
            targets = self._ping_sweep(ctx, network)
        else:
            targets = [target] if target else []

        setattr(ctx, "_nmap_scan_targets", targets)
        return list(targets)

    def _ping_sweep(self, ctx: ToolContext, network) -> list[str]:
        """Descubre hosts vivos con nmap -sn cuando ARP no puede (subred enrutada)."""
        out = ctx.path("nmap_ping.xml")
        argv = [
            "nmap",
            "-sn",
            "-n",
            "-PE",
            "-PS22,80,443,445,8006,8080,8443,3000",
            "-PA80,443,8006",
            "-T4",
            "--max-retries",
            "2",
            "--host-timeout",
            "90s",
            "-oX",
            out.name,
            str(network),
        ]
        cmd = ctx.run(argv, timeout=min(ctx.timeout, 600))
        if not out.exists():
            # Si el descubrimiento no se pudo ejecutar, se conserva el
            # comportamiento anterior en vez de quedarse sin escaneo.
            return [str(network)] if cmd.returncode != 0 else []
        try:
            root = ET.parse(out).getroot()
        except ET.ParseError:
            return [str(network)]
        live: list[str] = []
        for host_el in root.findall("host"):
            status = host_el.find("status")
            if status is not None and status.get("state") != "up":
                continue
            for address in host_el.findall("address"):
                if address.get("addrtype") in {"ipv4", "ipv6"}:
                    ip = address.get("addr", "")
                    if ip:
                        live.append(ip)
                    break
        ctx.info(f"nmap: descubrimiento en {network} → {len(live)} hosts activos")
        return live

    def _discovery(self, ctx: ToolContext, result: ToolResult) -> None:
        out = ctx.path("nmap_discovery.xml")
        argv = [
            "nmap",
            "-sn",
            "-n",
            "-PE",
            "-PS22,80,443,445",
            "-PA80,443",
            "-T4",
            "--max-retries",
            "2",
            "--host-timeout",
            "90s",
            "-oX",
            out.name,
            *self._scan_targets(ctx, discover=False),
        ]
        cmd = ctx.run(argv, timeout=min(ctx.timeout, 600))
        self._parse(ctx, out, result, cmd.returncode, cmd.output)

    def _scan(
        self,
        ctx: ToolContext,
        result: ToolResult,
        port_args: list[str],
        label: str,
        scripts: list[str],
        *,
        os_detection: bool = True,
        udp: bool = False,
        exclude_ports: str = "",
        targets: list[str] | None = None,
        retry: bool = False,
        timeout: int | None = None,
    ) -> None:
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label) or "scan"
        out = ctx.path(f"nmap_{safe_label}.xml")
        if udp:
            scan_type = "-sU"
        else:
            scan_type = "-sS" if ctx.runner.name == "docker" else "-sT"
        if retry:
            # Reintento por host: pocas concesiones, sin scripts y con un
            # presupuesto explícito para no alargar el escaneo.
            host_timeout = max(10, int(timeout or RETRY_HOST_TIMEOUT) - 10)
            argv = [
                "nmap",
                scan_type,
                "-Pn",
                "-n",
                "-T4",
                "--max-retries",
                "1",
                "--host-timeout",
                f"{host_timeout}s",
                "--max-rate",
                str(RETRY_MAX_RATE),
            ]
        else:
            argv = [
                "nmap",
                scan_type,
                "-Pn",
                "-n",
                "-T4",
                "--max-retries",
                "2",
                "--host-timeout",
                "10m",
            ]
            if not udp:
                argv += ["--min-rate", "100", "--max-rate", "1000"]
        argv += [
            *port_args,
            "-sV",
            "--version-light",
            "--version-intensity",
            "2" if (udp or retry) else "5",
        ]
        if exclude_ports and not udp and not retry:
            argv += ["--exclude-ports", exclude_ports]
        if scripts and not udp and not retry:
            argv += ["--script", ",".join(scripts), "--script-timeout", "45s"]
        # `-O` necesita root dentro del contenedor (o root local). En local sin
        # privilegios se omite para no romper el escaneo. Nunca se usa en los
        # reintentos ni en hosts sin puertos abiertos (se pasan como targets).
        privileged = ctx.runner.name == "docker" or getattr(os, "geteuid", lambda: -1)() == 0
        if os_detection and not udp and not retry and privileged:
            argv += ["-O", "--osscan-guess"]
        scan_targets = list(targets) if targets is not None else self._scan_targets(ctx)
        if not scan_targets:
            return
        argv += ["-oX", out.name, *scan_targets]
        cmd = ctx.run(argv, timeout=timeout or ctx.timeout)
        self._parse(ctx, out, result, cmd.returncode, cmd.output)

    def _host_ports(self, options: dict) -> dict[str, list[int]]:
        """Normaliza el mapa IP → puertos abiertos descubiertos por masscan."""
        raw = options.get("host_ports")
        if not isinstance(raw, dict):
            return {}
        normalized: dict[str, list[int]] = {}
        for ip, ports in raw.items():
            if not isinstance(ports, (list, tuple, set)):
                continue
            values: set[int] = set()
            for number in ports:
                try:
                    value = int(number)
                except (TypeError, ValueError):
                    continue
                if 0 < value < 65536:
                    values.add(value)
            if values:
                normalized[str(ip)] = sorted(values)
        return normalized

    def _full_from_masscan(
        self,
        ctx: ToolContext,
        result: ToolResult,
        host_ports: dict[str, list[int]],
        scripts: list[str],
        *,
        os_detection: bool,
    ) -> None:
        """Pasada global sobre la unión de puertos de masscan + reintentos."""
        targets = self._scan_targets(ctx)
        known = [ip for ip in targets if host_ports.get(ip)]
        unknown = [ip for ip in targets if not host_ports.get(ip)]
        union = sorted({number for ip in known for number in host_ports.get(ip, [])})
        if not union:
            ctx.warn("nmap: masscan no devolvió puertos; se usa el barrido completo -p-")
            self._scan(ctx, result, ["-p-"], "full", scripts, os_detection=os_detection)
            return

        ports_arg = ",".join(str(number) for number in union)
        ctx.info(
            f"nmap: {len(union)} puerto(s) abiertos por masscan en {len(known)} host(s); "
            "pasada global de versiones sin repetir -p-"
        )
        self._scan(
            ctx,
            result,
            ["-p", ports_arg],
            "masscan",
            scripts,
            os_detection=os_detection,
            targets=known,
        )
        if unknown:
            # Hosts que masscan no vio con puertos: se comprueban solo contra
            # la unión (barata) y sin -O para no gastar detección de SO.
            self._scan(
                ctx,
                result,
                ["-p", ports_arg],
                "masscan_rest",
                [],
                os_detection=False,
                targets=unknown,
            )
        self._retry_missing(ctx, result, host_ports)

    def _retry_missing(
        self,
        ctx: ToolContext,
        result: ToolResult,
        host_ports: dict[str, list[int]],
    ) -> None:
        """Reintenta por host los puertos que quedaron sin versión."""
        options = ctx.options or {}
        try:
            max_hosts = max(0, int(options.get("nmap_retry_hosts", RETRY_MAX_HOSTS)))
            host_timeout = max(20, int(options.get("nmap_retry_timeout", RETRY_HOST_TIMEOUT)))
            budget = max(0, int(options.get("nmap_retry_budget", RETRY_TOTAL_BUDGET)))
        except (TypeError, ValueError):
            max_hosts, host_timeout, budget = RETRY_MAX_HOSTS, RETRY_HOST_TIMEOUT, RETRY_TOTAL_BUDGET
        if not max_hosts or not budget:
            return

        parsed = {host.ip: host for host in result.hosts}
        closed_buckets = result.meta.get("_closed_ports")
        if not isinstance(closed_buckets, dict):
            closed_buckets = {}
        pending: list[tuple[str, list[int]]] = []
        for ip, ports in host_ports.items():
            host = parsed.get(ip)
            # Un puerto que nmap ya vio cerrado/filtrado no gana nada con un
            # reintento de versiones: el presupuesto se reserva para los que
            # quedaron sin banner por timeout.
            closed = {int(number) for number in (closed_buckets.get(ip) or ())}
            missing: list[int] = []
            for number in ports:
                if number in closed:
                    continue
                port = next(
                    (
                        item
                        for item in (host.ports if host else [])
                        if item.port == number and item.proto == "tcp"
                    ),
                    None,
                )
                if port is None or not (port.product or port.version):
                    missing.append(number)
            if missing:
                pending.append((ip, missing))
        if not pending:
            return
        if len(pending) > max_hosts:
            ctx.warn(
                f"nmap: {len(pending)} host(s) con datos incompletos; "
                f"se reintentarán {max_hosts} por presupuesto"
            )
            pending = pending[:max_hosts]

        spent = 0.0
        retried = 0
        for ip, ports in pending:
            remaining = int(budget - spent)
            if remaining < 15:
                # Menos de 15 s no permiten un intento útil: no lo iniciamos.
                ctx.warn("nmap: presupuesto de reintentos agotado")
                break
            timeout = min(host_timeout, remaining)
            started = time.monotonic()
            self._scan(
                ctx,
                result,
                ["-p", ",".join(str(number) for number in ports)],
                f"retry_{ip}",
                [],
                os_detection=False,
                targets=[ip],
                retry=True,
                timeout=timeout,
            )
            spent += time.monotonic() - started
            retried += 1
        if retried:
            ctx.info(
                f"nmap: reintento suave en {retried} host(s) · "
                f"{spent:.1f}s de {budget}s de presupuesto"
            )

    # -- parser --------------------------------------------------------

    @staticmethod
    def _remember_port(
        result: ToolResult, ip: str, number: int, proto: str, *, open_: bool
    ) -> None:
        """Acumula estados entre pasadas para confirmar/descartar puertos."""
        if proto != "tcp" or number <= 0:
            return
        key = "_open_ports" if open_ else "_closed_ports"
        bucket = result.meta.setdefault(key, {})
        if not isinstance(bucket, dict):
            bucket = {}
            result.meta[key] = bucket
        values = bucket.setdefault(ip, set())
        if not isinstance(values, set):
            values = set(values or ())
            bucket[ip] = values
        values.add(number)

    @staticmethod
    def _finalize_port_states(result: ToolResult) -> None:
        """Publica sólo los puertos que nmap vio cerrados/filtrados y no abiertos.

        Masscan puede dar falsos positivos por pérdida de paquetes o por un
        servicio que cambia de estado. Nmap, que valida la unión de puertos,
        manda: si dice closed/filtered en todas las pasadas, el puerto no se
        presenta como abierto.
        """
        opened = result.meta.pop("_open_ports", {})
        closed = result.meta.pop("_closed_ports", {})
        if not isinstance(opened, dict) or not isinstance(closed, dict):
            return
        confirmed: dict[str, list[int]] = {}
        for ip, ports in closed.items():
            seen_open = set(opened.get(ip, ()) or ())
            remaining = sorted(int(p) for p in ports if int(p) not in seen_open)
            if remaining:
                confirmed[str(ip)] = remaining
        if confirmed:
            result.meta["closed_ports"] = confirmed

    def _parse(
        self,
        ctx: ToolContext,
        xml_path: Path,
        result: ToolResult,
        returncode: int,
        output: str,
    ) -> None:
        if not xml_path.exists():
            if returncode != 0:
                result.ok = False
                result.error = (output or "nmap no generó XML")[-2000:]
            return
        try:
            root = ET.parse(xml_path).getroot()
        except ET.ParseError as exc:
            result.ok = False
            result.error = f"XML de nmap inválido: {exc}"
            return

        for host_el in root.findall("host"):
            status = host_el.find("status")
            if status is not None and status.get("state") != "up":
                continue
            host = Host(ip="")
            for address in host_el.findall("address"):
                addrtype = address.get("addrtype", "")
                if addrtype in {"ipv4", "ipv6"} and not host.ip:
                    host.ip = address.get("addr", "")
                elif addrtype == "mac":
                    host.mac = address.get("addr", "")
                    host.vendor = address.get("vendor", "")
            if not host.ip:
                continue

            hostnames_el = host_el.find("hostnames")
            if hostnames_el is not None:
                host.hostnames = [
                    hn.get("name", "")
                    for hn in hostnames_el.findall("hostname")
                    if hn.get("name")
                ]

            os_el = host_el.find("os")
            if os_el is not None:
                best = None
                best_acc = -1
                for match in os_el.findall("osmatch"):
                    try:
                        accuracy = int(match.get("accuracy", "0"))
                    except ValueError:
                        accuracy = 0
                    if accuracy > best_acc:
                        best, best_acc = match, accuracy
                if best is not None:
                    host.os = best.get("name", "")

            for port_el in host_el.findall("ports/port"):
                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""
                proto = port_el.get("protocol", "tcp")
                try:
                    number = int(port_el.get("portid", "0"))
                except ValueError:
                    continue
                if state in {"open", "open|filtered"}:
                    self._remember_port(result, host.ip, number, proto, open_=True)
                elif state in {"closed", "filtered"}:
                    self._remember_port(result, host.ip, number, proto, open_=False)
                    continue
                else:
                    continue
                service_el = port_el.find("service")
                port = Port(port=number, proto=port_el.get("protocol", "tcp"), state="open")
                if service_el is not None:
                    port.service = service_el.get("name", "")
                    port.product = service_el.get("product", "")
                    port.version = service_el.get("version", "")
                    port.extrainfo = service_el.get("extrainfo", "")
                    port.cpe = [
                        cpe.text.strip()
                        for cpe in service_el.findall("cpe")
                        if cpe.text and cpe.text.strip()
                    ]
                for script_el in port_el.findall("script"):
                    script_id = script_el.get("id", "")
                    if script_id:
                        port.scripts[script_id] = script_el.get("output", "")
                host.add_port(port)

            hostscripts = host_el.find("hostscript")
            if hostscripts is not None:
                for script_el in hostscripts.findall("script"):
                    script_id = script_el.get("id", "")
                    if script_id:
                        host.hostscripts[script_id] = script_el.get("output", "")

            result.hosts.append(host)

        # Fusiona hosts repetidos entre pasadas (top + curated).
        merged: dict[str, Host] = {}
        for host in result.hosts:
            if host.ip in merged:
                target = merged[host.ip]
                for port in host.ports:
                    target.add_port(port)
                target.hostscripts.update(host.hostscripts)
                target.hostnames = sorted(set(target.hostnames + host.hostnames))
                target.os = target.os or host.os
                target.mac = target.mac or host.mac
                target.vendor = target.vendor or host.vendor
            else:
                merged[host.ip] = host
        result.hosts = list(merged.values())
