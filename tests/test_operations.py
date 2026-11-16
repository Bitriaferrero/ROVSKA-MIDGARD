#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de puertos para operaciones sueltas y del modo dry-run.

Cubre el fallo que dejaba a nikto, nuclei o web_fuzz sin resultados: una
operación lanzada solo con la IP no tenía puertos y las herramientas web no
encontraban ninguna URL. Ahora se reutiliza el inventario del último escaneo o
se sondean los puertos habituales.
"""

from __future__ import annotations

import atexit
import os
import shutil
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "ROVSKA_DATA_DIR" not in os.environ:
    _TEST_DATA = tempfile.mkdtemp(prefix="rovska-operation-ports-")
    os.environ["ROVSKA_DATA_DIR"] = _TEST_DATA
    atexit.register(shutil.rmtree, _TEST_DATA, ignore_errors=True)
    from rovvska import config

    config.reset_settings()

from rovvska import db, netprobe, scanner
from rovvska.models import ToolResult
from rovvska.tools.base import ToolContext
from rovvska.runner import CommandResult


def _reset() -> None:
    db.init_db()
    with db.tx() as conn:
        for table in ("events", "ports", "hosts", "operations", "scans"):
            conn.execute(f"DELETE FROM {table}")


def _add_scan(scan_id: str, started_at: str, target: str = "10.0.0.0/24") -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO scans (id, target, profile, mode, status, started_at, finished_at, options_json, stats_json) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (scan_id, target, "full", "full", "done", started_at, started_at, "{}", "{}"),
        )


def _add_host(scan_id: str, ip: str) -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO hosts (scan_id, ip, mac, vendor, hostnames_json, os, type, risk, extra_json) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (scan_id, ip, "", "", "[]", "Ubuntu", "servidor", 0, "{}"),
        )


def _add_port(scan_id: str, ip: str, port: int, service: str = "") -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO ports (scan_id, ip, port, proto, state, service, product, version, extrainfo, scripts_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_id, ip, port, "tcp", "open", service, "", "", "", "{}"),
        )


class NetprobeTests(unittest.TestCase):
    def test_single_host_rejects_ranges_and_lists(self) -> None:
        self.assertTrue(netprobe.single_host("192.168.1.108"))
        self.assertTrue(netprobe.single_host("router.interno"))
        self.assertFalse(netprobe.single_host("192.168.1.0/24"))
        self.assertFalse(netprobe.single_host("192.168.1.1-20"))
        self.assertFalse(netprobe.single_host("10.0.0.1,10.0.0.2"))

    def test_open_ports_finds_a_listening_socket(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            self.assertEqual(netprobe.open_ports("127.0.0.1", [port], timeout=1.0), [port])
        finally:
            server.close()

    def test_web_category_uses_web_ports(self) -> None:
        ports = netprobe.ports_for("web")
        self.assertIn(80, ports)
        self.assertIn(443, ports)
        self.assertNotIn(22, ports)
        self.assertIn(22, netprobe.ports_for("network"))


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        _reset()

    def test_inventory_uses_latest_scan_and_keeps_service(self) -> None:
        _add_scan("scan_old", "2026-01-01 10:00:00")
        _add_host("scan_old", "10.0.0.108")
        _add_port("scan_old", "10.0.0.108", 80, "http")
        _add_scan("scan_new", "2026-01-02 10:00:00")
        _add_host("scan_new", "10.0.0.108")
        _add_port("scan_new", "10.0.0.108", 22, "ssh")
        _add_port("scan_new", "10.0.0.108", 9117, "http")

        inventory = scanner.operation_inventory("10.0.0.108")

        self.assertEqual([item["port"] for item in inventory], [22, 9117])
        self.assertEqual(inventory[1]["service"], "http")

    def test_inventory_is_empty_for_names_and_unknown_hosts(self) -> None:
        self.assertEqual(scanner.operation_inventory("router.interno"), [])
        self.assertEqual(scanner.operation_inventory("10.0.0.200"), [])


class _FakeRunner:
    name = "fake"

    def workdir(self, operation_id: str) -> Path:  # noqa: ARG002
        return Path(tempfile.mkdtemp(prefix="rovska-op-"))

    def available(self, binary: str) -> bool:  # noqa: ARG002
        return True

    def run(self, *args, **kwargs) -> CommandResult:  # noqa: ARG002
        raise AssertionError("el runner no debe ejecutarse en dry-run")


class _FakeSpec:
    category = "web"
    requires_attack = False


class _FakeTool:
    name = "nikto"
    spec = _FakeSpec()

    def __init__(self) -> None:
        self.ctx: ToolContext | None = None

    def available(self, runner) -> bool:  # noqa: ARG002
        return True

    def run(self, ctx: ToolContext) -> ToolResult:
        self.ctx = ctx
        return ToolResult(tool=self.name)


class OperationPortTests(unittest.TestCase):
    def setUp(self) -> None:
        _reset()
        self.tool = _FakeTool()
        self.runner = _FakeRunner()
        self.patches = [
            mock.patch.object(scanner, "get_tool", return_value=self.tool),
            mock.patch.object(scanner, "get_runner", return_value=self.runner),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_operation_without_ports_uses_scan_inventory(self) -> None:
        _add_scan("scan_ok", "2026-01-01 10:00:00")
        _add_host("scan_ok", "10.0.0.108")
        _add_port("scan_ok", "10.0.0.108", 80, "http")
        _add_port("scan_ok", "10.0.0.108", 9117, "http")

        result = scanner.run_operation("nikto", "10.0.0.108", dry_run=False)

        self.assertIsNotNone(self.tool.ctx)
        ports = [(port.port, port.service) for port in self.tool.ctx.hosts[0].ports]
        self.assertEqual(ports, [(80, "http"), (9117, "http")])
        self.assertIn("Puertos considerados en 10.0.0.108: 80, 9117", result["log"])
        self.assertIn("Operación nikto sobre 10.0.0.108", result["log"])
        self.assertIn("Operación nikto terminada", result["log"])
        self.assertTrue(result["params"]["execute"])

    def test_operation_without_inventory_probes_common_ports(self) -> None:
        with mock.patch.object(scanner.netprobe, "open_ports", return_value=[8080]) as probe:
            scanner.run_operation("nikto", "10.0.0.108", dry_run=False)

        probe.assert_called_once()
        self.assertEqual([port.port for port in self.tool.ctx.hosts[0].ports], [8080])

    def test_dry_run_does_not_probe_and_does_not_execute(self) -> None:
        ctx = ToolContext(
            runner=self.runner,
            target="10.0.0.108",
            workdir=Path(tempfile.mkdtemp(prefix="rovska-dry-")),
            options={"execute": False},
            hosts=[],
        )
        logs: list[str] = []
        ctx.log = lambda message, level="info": logs.append(message)

        result = ctx.run(["nikto", "-h", "http://10.0.0.108"])

        self.assertEqual(result.returncode, 0)
        self.assertIn("dry-run", result.stderr)
        self.assertTrue(any("comando no ejecutado" in line for line in logs))


if __name__ == "__main__":
    unittest.main()
