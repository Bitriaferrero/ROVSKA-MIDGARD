#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de adaptadores con salidas simuladas de las herramientas."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rovvska import hibp
from rovvska.config import Settings
from rovvska.models import Host, Port
from rovvska.runner import CommandResult
from rovvska.tools.base import ToolContext
from rovvska.tools.hydra import HydraTool
from rovvska.tools.http_probe import HttpProbeTool
from rovvska.tools.ldap import LdapTool
from rovvska.tools.metasploit import MetasploitTool
from rovvska.tools.masscan import MasscanTool
from rovvska.tools.nmap import NmapTool
from rovvska.tools.nikto import NiktoTool
from rovvska.tools.smb import SmbTool
from rovvska.tools.smbmap import SmbMapTool, parse_shares
from rovvska.tools.snmp import SnmpTool
from rovvska.tools.testssl import TestSslTool


class FakeRunner:
    """Runner de prueba: devuelve una salida fija y escribe ficheros si hace falta."""

    name = "fake"

    def __init__(self, stdout: str = "", files: dict[str, str] | None = None, name: str = "fake"):
        self.stdout = stdout
        self.files = files or {}
        self.name = name
        self.calls: list[list[str]] = []

    def available(self, binary: str) -> bool:  # noqa: ARG002
        return True

    def workdir(self, operation_id: str) -> Path:
        raise NotImplementedError

    def map_cwd(self, host_cwd: Path) -> str:
        return str(host_cwd)

    def run(self, argv, timeout=None, cwd=None, env=None, input_text=None, cancel_event=None) -> CommandResult:  # noqa: ARG002
        self.calls.append(list(argv))
        if cwd and self.files:
            for name, content in self.files.items():
                (Path(cwd) / name).write_text(content, encoding="utf-8")
        return CommandResult(argv=list(argv), returncode=0, stdout=self.stdout)


def _ctx(runner: FakeRunner, hosts: list[Host], options: dict | None = None, target: str | None = None) -> ToolContext:
    tmp = tempfile.mkdtemp(prefix="rovska-tool-")
    return ToolContext(
        runner=runner,
        target=target or (hosts[0].ip if hosts else "10.0.0.0/24"),
        workdir=Path(tmp),
        options=options or {},
        settings=Settings(),
        hosts=hosts,
    )


class SmbTests(unittest.TestCase):
    def test_enum4linux_ng_nested_json(self) -> None:
        payload = {
            "sessions": {"sessions": [{"session": "null", "auth": True}], "errors": []},
            "shares": {"shares": [{"name": "datos", "access": "READ,WRITE"}], "errors": []},
            "users": {"users": {"Administrador": {}, "guest": {}}, "errors": []},
            "smb_signing": {"required": False},
        }
        runner = FakeRunner(files={"enum4linux_10.0.0.5.json": json.dumps(payload)})
        host = Host(ip="10.0.0.5", ports=[Port(port=445, service="microsoft-ds")])
        result = SmbTool().run(_ctx(runner, [host]))

        titles = {finding.title for finding in result.findings}
        self.assertIn("SMB permite sesión nula o anónima", titles)
        self.assertIn("Recursos SMB accesibles", titles)
        self.assertIn("Enumeración de usuarios SMB", titles)
        self.assertIn("SMB sin firma obligatoria", titles)


class NiktoTests(unittest.TestCase):
    """La salida real de Nikto es una lista de hosts con `vulnerabilities`."""

    def test_json_list_of_hosts_is_flattened(self) -> None:
        payload = [
            {
                "host": "10.0.0.108",
                "ip": "10.0.0.108",
                "port": 80,
                "server_banner": None,
                "vulnerabilities": [
                    {
                        "id": "013587",
                        "method": "GET",
                        "msg": "Suggested security header missing: content-security-policy.",
                        "url": "/",
                    },
                    {
                        "id": "999986",
                        "method": "GET",
                        "msg": "Server outdated and vulnerable to CVE-2021-44228.",
                        "url": "/app",
                    },
                ],
            }
        ]
        runner = FakeRunner(files={"nikto_http___10.0.0.108_80.json": json.dumps(payload)})
        host = Host(ip="10.0.0.108", ports=[Port(port=80, service="http")])

        result = NiktoTool().run(_ctx(runner, [host]))

        self.assertEqual(len(result.findings), 2)
        titles = {item.title for item in result.findings}
        self.assertTrue(any("security header" in title for title in titles))
        cves = {cve for item in result.findings for cve in item.cves}
        self.assertIn("CVE-2021-44228", cves)


class SnmpTests(unittest.TestCase):
    def test_numeric_oids_without_mibs(self) -> None:
        stdout = (
            "iso.3.6.1.2.1.1.1.0 = STRING: Linux router 5.10\n"
            "iso.3.6.1.2.1.1.5.0 = STRING: router.interno\n"
        )
        runner = FakeRunner(stdout=stdout)
        host = Host(ip="10.0.0.6", ports=[Port(port=161, proto="udp", service="snmp")])
        result = SnmpTool().run(_ctx(runner, [host]))

        titles = {finding.title for finding in result.findings}
        self.assertIn("SNMP con comunidad pública", titles)
        values = result.meta["snmp"]["10.0.0.6"]
        self.assertEqual(values["sysDescr"], "Linux router 5.10")
        self.assertEqual(values["sysName"], "router.interno")


class NmapTests(unittest.TestCase):
    XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1">
          <cpe>cpe:/a:openbsd:openssh:8.2p1</cpe>
        </service>
      </port>
    </ports>
    <os><osmatch name="Linux 5.0 - 5.4" accuracy="95"/></os>
  </host>
</nmaprun>
"""

    def _scan(self, options: dict) -> FakeRunner:
        runner = FakeRunner(files={"nmap_ports.xml": self.XML}, name="docker")
        result = NmapTool().run(_ctx(runner, [Host(ip="10.0.0.5")], options))
        self.assertTrue(result.ok)
        return runner

    def test_docker_scan_requests_os_detection(self) -> None:
        runner = self._scan({"nmap_ports": "22,80"})
        self.assertEqual(len(runner.calls), 1)
        argv = runner.calls[0]
        self.assertIn("-O", argv)
        self.assertIn("--osscan-guess", argv)

    def test_service_cpe_is_preserved(self) -> None:
        runner = FakeRunner(files={"nmap_ports.xml": self.XML}, name="docker")
        result = NmapTool().run(_ctx(runner, [Host(ip="10.0.0.5")], {"nmap_ports": "22"}))
        self.assertTrue(result.ok)
        port = result.hosts[0].ports[0]
        self.assertEqual(port.cpe, ["cpe:/a:openbsd:openssh:8.2p1"])

    def test_os_detection_can_be_disabled(self) -> None:
        runner = self._scan({"nmap_ports": "22,80", "os_detection": False})
        argv = runner.calls[0]
        self.assertNotIn("-O", argv)
        self.assertNotIn("--osscan-guess", argv)

    def test_scan_limited_to_discovered_hosts(self) -> None:
        """Con un /24 y hosts ya descubiertos no se escanean los 256 con -Pn."""
        runner = FakeRunner(files={"nmap_ports.xml": self.XML}, name="docker")
        ctx = _ctx(
            runner,
            [Host(ip="10.0.0.5"), Host(ip="10.0.0.9"), Host(ip="10.0.1.5")],
            {"nmap_ports": "22,80"},
            target="10.0.0.0/24",
        )
        result = NmapTool().run(ctx)
        self.assertTrue(result.ok)
        argv = runner.calls[0]
        self.assertIn("10.0.0.5", argv)
        self.assertIn("10.0.0.9", argv)
        self.assertNotIn("10.0.1.5", argv)
        self.assertNotIn("10.0.0.0/24", argv)

    PING_XML = """<?xml version="1.0"?>
<nmaprun>
  <host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/></host>
  <host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/></host>
  <host><status state="down"/><address addr="10.0.0.10" addrtype="ipv4"/></host>
</nmaprun>
"""

    def test_scan_discovers_live_hosts_without_arp(self) -> None:
        """En una subred enrutada ARP no ve nada: se descubre con nmap -sn."""
        runner = FakeRunner(
            files={"nmap_ping.xml": self.PING_XML, "nmap_ports.xml": self.XML},
            name="docker",
        )
        ctx = _ctx(runner, [], {"nmap_ports": "22,80"}, target="10.0.0.0/24")
        result = NmapTool().run(ctx)
        self.assertTrue(result.ok)
        self.assertIn("-sn", runner.calls[0])
        self.assertEqual(runner.calls[0][-1], "10.0.0.0/24")
        port_argv = runner.calls[1]
        self.assertIn("10.0.0.5", port_argv)
        self.assertIn("10.0.0.9", port_argv)
        self.assertNotIn("10.0.0.10", port_argv)
        self.assertNotIn("10.0.0.0/24", port_argv)

    def test_scan_skips_when_discovery_finds_nothing(self) -> None:
        """Sin hosts vivos no se escanea el /24 con -Pn (evita 256 fantasmas)."""
        runner = FakeRunner(
            files={"nmap_ping.xml": '<?xml version="1.0"?><nmaprun></nmaprun>'},
            name="docker",
        )
        ctx = _ctx(runner, [], {"nmap_ports": "22,80"}, target="10.0.0.0/24")
        result = NmapTool().run(ctx)
        self.assertTrue(result.ok)
        self.assertTrue(result.skipped)
        self.assertEqual(len(runner.calls), 1)
        self.assertIn("-sn", runner.calls[0])

    def test_optional_snmp_probe_is_udp_161(self) -> None:
        runner = FakeRunner(
            files={"nmap_ports.xml": self.XML, "nmap_snmp.xml": self.XML},
            name="docker",
        )
        NmapTool().run(
            _ctx(runner, [Host(ip="10.0.0.5")], {"nmap_ports": "22", "snmp_udp": True})
        )
        snmp_argv = runner.calls[-1]
        self.assertIn("-sU", snmp_argv)
        self.assertEqual(snmp_argv[snmp_argv.index("-p") + 1], "161")
        self.assertNotIn("-O", snmp_argv)

    def test_full_uses_masscan_union_without_duplicating_full_sweep(self) -> None:
        runner = FakeRunner(files={"nmap_masscan.xml": self.XML}, name="docker")
        hosts = [Host(ip="10.0.0.5"), Host(ip="10.0.0.9")]
        NmapTool().run(
            _ctx(
                runner,
                hosts,
                {
                    "nmap_profile": "full",
                    "host_ports": {"10.0.0.5": [22, 80], "10.0.0.9": [443]},
                    "nmap_retry_hosts": 0,
                },
                target="10.0.0.0/24",
            )
        )
        self.assertEqual(len(runner.calls), 1)
        argv = runner.calls[0]
        self.assertNotIn("-p-", argv)
        self.assertEqual(argv[argv.index("-p") + 1], "22,80,443")
        self.assertIn("-O", argv)
        self.assertIn("10.0.0.5", argv)
        self.assertIn("10.0.0.9", argv)

    def test_full_retries_missing_ports_softly_without_os_detection(self) -> None:
        # La unión incluye 80 y 443, pero el XML solo trae 22 abierto: ambos
        # hosts quedan incompletos y se reintentan por separado.
        runner = FakeRunner(files={"nmap_masscan.xml": self.XML}, name="docker")
        hosts = [Host(ip="10.0.0.5"), Host(ip="10.0.0.9")]
        NmapTool().run(
            _ctx(
                runner,
                hosts,
                {
                    "nmap_profile": "full",
                    "host_ports": {"10.0.0.5": [22, 80], "10.0.0.9": [443]},
                    "nmap_retry_hosts": 1,
                },
                target="10.0.0.0/24",
            )
        )
        retries = [argv for argv in runner.calls[1:] if "--max-retries" in argv and "1" in argv]
        self.assertEqual(len(retries), 1)
        retry = retries[0]
        self.assertNotIn("-O", retry)
        self.assertIn("--max-rate", retry)
        self.assertIn("200", retry)
        self.assertNotIn("--script", retry)
        # El host elegido para el reintento es el que tiene el puerto 80.
        self.assertEqual(retry[retry.index("-p") + 1], "80")
        self.assertIn("10.0.0.5", retry)

    def test_full_falls_back_to_full_sweep_without_masscan_ports(self) -> None:
        runner = FakeRunner(files={"nmap_full.xml": self.XML}, name="docker")
        NmapTool().run(
            _ctx(runner, [Host(ip="10.0.0.5")], {"nmap_profile": "full"})
        )
        self.assertEqual(len(runner.calls), 1)
        self.assertIn("-p-", runner.calls[0])

    def test_quick_top_pass_excludes_curated_ports(self) -> None:
        from rovvska.tools.nmap import CURATED_PORTS

        runner = FakeRunner(files={"nmap_top.xml": self.XML}, name="docker")
        NmapTool().run(
            _ctx(runner, [Host(ip="10.0.0.5")], {"nmap_profile": "quick"})
        )
        top_argv = runner.calls[0]
        curated_argv = runner.calls[1]
        self.assertIn("--top-ports", top_argv)
        self.assertIn("--exclude-ports", top_argv)
        self.assertEqual(top_argv[top_argv.index("--exclude-ports") + 1], CURATED_PORTS)
        self.assertEqual(curated_argv[curated_argv.index("-p") + 1], CURATED_PORTS)

    def test_closed_and_filtered_ports_are_reported_for_confirmation(self) -> None:
        xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port>
      <port protocol="tcp" portid="443"><state state="filtered"/></port>
    </ports>
  </host>
</nmaprun>
"""
        runner = FakeRunner(files={"nmap_masscan.xml": xml}, name="docker")
        result = NmapTool().run(
            _ctx(
                runner,
                [Host(ip="10.0.0.5")],
                {
                    "nmap_profile": "full",
                    "host_ports": {"10.0.0.5": [22, 80, 443]},
                    "nmap_retry_hosts": 0,
                },
                target="10.0.0.5",
            )
        )
        self.assertEqual(result.meta["closed_ports"], {"10.0.0.5": [80, 443]})

    def test_open_state_wins_over_closed_between_passes(self) -> None:
        from rovvska.models import ToolResult

        result = ToolResult(tool="nmap")
        NmapTool._remember_port(result, "10.0.0.5", 80, "tcp", open_=True)
        NmapTool._remember_port(result, "10.0.0.5", 80, "tcp", open_=False)
        NmapTool._remember_port(result, "10.0.0.5", 443, "tcp", open_=False)
        NmapTool._finalize_port_states(result)
        self.assertEqual(result.meta["closed_ports"], {"10.0.0.5": [443]})

    def test_retry_skips_ports_nmap_already_saw_closed(self) -> None:
        from rovvska.models import ToolResult

        result = ToolResult(tool="nmap")
        NmapTool._remember_port(result, "10.0.0.5", 80, "tcp", open_=False)
        runner = FakeRunner(name="docker")
        ctx = _ctx(
            runner,
            [Host(ip="10.0.0.5")],
            {"nmap_retry_hosts": 4, "nmap_retry_budget": 60},
            target="10.0.0.5",
        )
        with patch.object(NmapTool, "_scan") as mocked:
            NmapTool()._retry_missing(ctx, result, {"10.0.0.5": [22, 80]})
        mocked.assert_called_once()
        ports = mocked.call_args.args[2]
        self.assertEqual(ports, ["-p", "22"])


class HttpProbeTests(unittest.TestCase):
    def test_http_to_https_fallback_updates_service(self) -> None:
        host = Host(ip="10.0.0.5", ports=[Port(port=80, service="http")])
        ctx = _ctx(FakeRunner(), [host])
        payload = {
            "url": "https://10.0.0.5:80",
            "status": 200,
            "headers": {},
            "headers_text": "",
            "server": "nginx",
            "title": "",
            "body": "",
        }
        with patch.object(
            HttpProbeTool, "_probe", side_effect=[None, payload]
        ) as mocked:
            result = HttpProbeTool().run(ctx)
        self.assertTrue(result.ok)
        self.assertEqual(host.ports[0].service, "https")
        self.assertEqual(
            mocked.call_args_list[1][0][0], "https://10.0.0.5:80"
        )


class SmbMapTests(unittest.TestCase):
    OUTPUT = """
[+] IP: 10.0.0.5:445\tName: dc01.local
\tDisk\tPermissions\tComment
\t----\t-----------\t-------
\tIPC$\tREAD ONLY\tRemote IPC
\tdatos\tREAD, WRITE\tDatos compartidos
\tpublico\tREAD ONLY\tDocumentos
"""

    def test_writable_anonymous_share_is_high(self) -> None:
        runner = FakeRunner(stdout=self.OUTPUT)
        host = Host(ip="10.0.0.5", ports=[Port(port=445)])
        result = SmbMapTool().run(_ctx(runner, [host]))
        titles = {item.title for item in result.findings}
        self.assertIn("Recurso SMB con escritura anónima", titles)
        self.assertEqual(result.meta["smbmap"]["10.0.0.5"]["write"], 1)

    def test_parse_shares_ignores_headers_and_counts_permissions(self) -> None:
        shares = parse_shares(self.OUTPUT)
        self.assertEqual([item["name"] for item in shares], ["IPC$", "datos", "publico"])
        self.assertEqual(shares[1]["permissions"], "READ, WRITE")


class LdapTests(unittest.TestCase):
    def test_anonymous_bind_is_reported(self) -> None:
        stdout = "dn: DC=example,DC=com\nresult: 0 Success\n\n"
        runner = FakeRunner(stdout=stdout)
        host = Host(ip="10.0.0.5", ports=[Port(port=389, service="ldap")])
        result = LdapTool().run(
            _ctx(runner, [host], {"ldap_base": "DC=example,DC=com"})
        )
        titles = {item.title for item in result.findings}
        self.assertIn("LDAP permite bind anónimo", titles)
        self.assertTrue(result.meta["ldap"]["10.0.0.5"]["anonymous"])

    def test_rejected_bind_is_a_good_check(self) -> None:
        stdout = (
            "ldap_bind: Strong(er) authentication required (8)\n"
            "additional info: anonymous bind disallowed\n"
        )
        runner = FakeRunner(stdout=stdout)
        host = Host(ip="10.0.0.5", ports=[Port(port=389, service="ldap")])
        result = LdapTool().run(
            _ctx(runner, [host], {"ldap_base": "DC=example,DC=com"})
        )
        self.assertFalse(result.findings)
        self.assertTrue(result.good)


class MasscanTests(unittest.TestCase):
    def test_empty_output_is_not_an_error(self) -> None:
        runner = FakeRunner(files={"masscan.json": ""})
        result = MasscanTool().run(
            _ctx(runner, [Host(ip="192.168.88.252")], {"use_masscan": True})
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.hosts, [])


class TestSslTests(unittest.TestCase):
    def test_filters_cipher_noise_and_keeps_actionable_rows(self) -> None:
        payload = [
            {"id": "cipher-tls1_2_xc028", "severity": "LOW", "finding": "TLSv1.2 xc028 ..."},
            {"id": "cipherlist_OBSOLETED", "severity": "LOW", "finding": "offered"},
            {"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "failed (self signed)."},
            {"id": "cert_subjectAltName", "severity": "HIGH", "finding": "No SAN, browsers are complaining"},
            {"id": "HSTS", "severity": "LOW", "finding": "not offered"},
            {"id": "security_headers", "severity": "MEDIUM", "finding": "--"},
            {"id": "overall_grade", "severity": "CRITICAL", "finding": "T"},
        ]
        runner = FakeRunner(
            files={"testssl_https___127_0_0_1_8443.json": json.dumps(payload)}
        )
        host = Host(ip="127.0.0.1", ports=[Port(port=8443, service="https")])
        result = TestSslTool().run(_ctx(runner, [host]))

        titles = [finding.title for finding in result.findings]
        self.assertIn("Certificado TLS no confiable", titles)
        self.assertIn("Certificado TLS sin SAN", titles)
        self.assertIn("HSTS no configurado", titles)
        self.assertIn("Calificación TLS global: T", titles)
        self.assertIn("Cifrados TLS obsoletos ofrecidos", titles)
        self.assertFalse(any("xc028" in title for title in titles))
        self.assertFalse(any("security_headers" in title for title in titles))


class MetasploitTests(unittest.TestCase):
    def test_auxiliary_check_uses_run(self) -> None:
        host = Host(ip="10.0.0.7")
        result = MetasploitTool().run(
            _ctx(
                FakeRunner(),
                [host],
                {"module": "auxiliary/scanner/ssh/ssh_version", "action": "check"},
            )
        )
        script = result.meta["planned"]["script"]
        self.assertIn("run", script.splitlines())
        self.assertNotIn("check", script.splitlines())

    def test_exploit_module_uses_check(self) -> None:
        host = Host(ip="10.0.0.8")
        result = MetasploitTool().run(
            _ctx(
                FakeRunner(),
                [host],
                {"module": "exploit/linux/http/example", "action": "check"},
            )
        )
        script = result.meta["planned"]["script"]
        self.assertIn("check", script.splitlines())


class RunnerCancellationTests(unittest.TestCase):
    def test_local_runner_stops_a_cancelled_command(self) -> None:
        import sys
        import threading
        import time

        from rovvska.runner import LocalRunner

        runner = LocalRunner(Settings())
        cancel = threading.Event()
        threading.Timer(0.3, cancel.set).start()
        started = time.monotonic()
        result = runner.run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=30,
            cancel_event=cancel,
        )
        self.assertTrue(result.cancelled)
        self.assertEqual(result.returncode, 130)
        self.assertIn("cancelado", result.stderr)
        self.assertLess(time.monotonic() - started, 10)

    def test_tool_context_raises_cancelled(self) -> None:
        import threading

        from rovvska.runner import Cancelled

        class CancelledRunner(FakeRunner):
            def run(self, argv, timeout=None, cwd=None, env=None, input_text=None, cancel_event=None):  # noqa: ARG002
                return CommandResult(
                    argv=list(argv), returncode=130, stderr="cancelado", cancelled=True
                )

        ctx = _ctx(CancelledRunner(), [Host(ip="10.0.0.9")])
        ctx.cancel_event = threading.Event()
        with self.assertRaises(Cancelled):
            ctx.run(["true"])


class HydraTests(unittest.TestCase):
    def _hydra_ctx(self, options: dict, *, settings: Settings | None = None):
        runner = FakeRunner(files={}, name="docker")
        ctx = _ctx(runner, [], options, target="10.0.0.5")
        if settings is not None:
            ctx.settings = settings
        return runner, ctx

    def test_requires_explicit_lists(self) -> None:
        runner, ctx = self._hydra_ctx({})
        result = HydraTool().run(ctx)
        self.assertTrue(result.skipped)
        self.assertIn("users", result.error)
        self.assertEqual(runner.calls, [])

    def test_dry_run_with_json_lists(self) -> None:
        runner, ctx = self._hydra_ctx({"users": "ana,luis", "passwords": ["uno", "dos"]})
        result = HydraTool().run(ctx)
        self.assertTrue(result.ok)
        self.assertTrue(result.meta["dry_run"])
        self.assertEqual(result.meta["planned"]["users"], 2)
        self.assertEqual(result.meta["planned"]["passwords"], 2)
        self.assertEqual(runner.calls, [])

    def test_uploaded_files_override_json(self) -> None:
        runner, ctx = self._hydra_ctx(
            {
                "users": "json1,json2,json3",
                "passwords": ["json"],
                "users_file": "u.txt",
                "passwords_file": "p.txt",
            }
        )
        ctx.path("u.txt").write_text("ana\nluis\n", encoding="utf-8")
        ctx.path("p.txt").write_text("uno\ndos\n", encoding="utf-8")
        result = HydraTool().run(ctx)
        self.assertEqual(result.meta["planned"]["users"], 2)
        self.assertEqual(result.meta["planned"]["passwords"], 2)
        self.assertEqual(result.meta["planned"]["source"], "file")

    def test_combo_file_uses_dash_c(self) -> None:
        settings = Settings(allow_attack=True, hibp_enabled=False)
        runner, ctx = self._hydra_ctx(
            {
                "combo_file": "c.txt",
                "execute": True,
                "authorization": True,
            },
            settings=settings,
        )
        ctx.path("c.txt").write_text("ana:uno\nluis:dos\n", encoding="utf-8")
        runner.files = {"hydra_result.txt": ""}
        result = HydraTool().run(ctx)
        self.assertTrue(result.ok)
        self.assertIn("-C", runner.calls[0])
        self.assertNotIn("-L", runner.calls[0])
        self.assertEqual(result.meta["attempts"], "2")

    def test_combo_dry_run_counts_pairs(self) -> None:
        _, ctx = self._hydra_ctx({"combo_file": "c.txt"})
        ctx.path("c.txt").write_text("ana:uno\nluis:dos\nsin_formato\n", encoding="utf-8")
        result = HydraTool().run(ctx)
        self.assertEqual(result.meta["planned"]["combos"], 2)

    def test_breach_check_enriches_finding(self) -> None:
        settings = Settings(allow_attack=True, hibp_enabled=True)
        runner, ctx = self._hydra_ctx(
            {
                "users": ["ana"],
                "passwords": ["secreto"],
                "execute": True,
                "authorization": True,
                "check_breaches": True,
            },
            settings=settings,
        )
        runner.files = {
            "hydra_result.txt": "[22][ssh] host: 10.0.0.5   login: ana   password: secreto\n"
        }
        breach = hibp.BreachResult(checked=True, found=True, count=42)
        with patch("rovvska.hibp.check_password", return_value=breach):
            result = HydraTool().run(ctx)
        self.assertEqual(result.findings[0].severity, "CRÍTICO")
        self.assertIn("42", result.findings[0].evidence)
        self.assertIn("breached", result.findings[0].tags)
        self.assertEqual(result.meta["hibp"][0]["count"], 42)

    def test_missing_file_is_reported(self) -> None:
        _, ctx = self._hydra_ctx({"users_file": "no-existe.txt", "passwords": ["x"]})
        result = HydraTool().run(ctx)
        self.assertTrue(result.skipped)
        self.assertIn("no se pudo leer", result.error)


class HibpTests(unittest.TestCase):
    class _Response:
        def __init__(self, body: str):
            self.body = body.encode("ascii")

        def read(self) -> bytes:
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *exc):  # noqa: ANN002
            return False

    def test_found_password_sends_only_prefix(self) -> None:
        import hashlib

        password = "secreto"
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        with patch(
            "rovvska.hibp.urlopen", return_value=self._Response(f"{digest[5:]}:7\n")
        ) as mocked:
            result = hibp.check_password(password, timeout=1)
        self.assertTrue(result.checked)
        self.assertTrue(result.found)
        self.assertEqual(result.count, 7)
        request = mocked.call_args[0][0]
        self.assertTrue(request.full_url.endswith(digest[:5]))

    def test_password_not_found(self) -> None:
        with patch("rovvska.hibp.urlopen", return_value=self._Response("AAAA:1\n")):
            result = hibp.check_password("otra", timeout=1)
        self.assertTrue(result.checked)
        self.assertFalse(result.found)
        self.assertEqual(result.count, 0)

    def test_network_error_is_not_fatal(self) -> None:
        with patch("rovvska.hibp.urlopen", side_effect=OSError("sin red")):
            result = hibp.check_password("otra", timeout=1)
        self.assertFalse(result.checked)
        self.assertIn("sin red", result.error)


if __name__ == "__main__":
    unittest.main()
