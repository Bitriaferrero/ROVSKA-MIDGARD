#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de la cadena masscan → nmap y de la persistencia incremental."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rovvska import db, scanner
from rovvska.config import Settings
from rovvska.models import Host, Port, ToolResult
from rovvska.tools.base import ToolSpec


class FakeRunner:
    name = "docker"

    def __init__(self, workdir: Path):
        self._workdir = workdir

    def workdir(self, operation_id: str) -> Path:  # noqa: ARG002
        return self._workdir

    def available(self, binary: str) -> bool:  # noqa: ARG002
        return True


class FakeTool:
    def __init__(self, name: str, handler, requires_attack: bool = False):
        self.spec = ToolSpec(
            name=name,
            binary=name,
            category="network",
            description="",
            requires_attack=requires_attack,
        )
        self._handler = handler

    def available(self, runner) -> bool:  # noqa: ARG002
        return True

    def run(self, ctx):
        return self._handler(ctx)


class ScannerPerformanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rovska-scan-perf-"))
        self.settings = Settings(
            data_dir=self.tmp,
            db_path=self.tmp / "rovska.db",
            reports_dir=self.tmp / "reports",
            evidence_dir=self.tmp / "evidence",
            work_dir=self.tmp / "work",
        )
        self.settings.ensure_dirs()
        self.patch_settings = mock.patch.object(db, "SETTINGS", self.settings)
        self.patch_settings.start()
        db.init_db()
        self.runner = FakeRunner(self.tmp / "work")

    def tearDown(self) -> None:
        self.patch_settings.stop()

    def _run_full(self, tools: dict[str, FakeTool], options: dict | None = None) -> dict:
        def get_tool(name: str):
            return tools.get(name)

        with (
            mock.patch.object(scanner, "get_tool", get_tool),
            mock.patch.object(scanner, "get_runner", lambda settings: self.runner),
            mock.patch.object(scanner, "_proxmox_probe", lambda hosts, log: {}),
            mock.patch.object(scanner, "_probe_ttl", lambda hosts, log, cancel: 0),
            mock.patch.object(scanner.report, "write_reports", lambda *a, **k: {}),
            mock.patch.object(scanner.report, "build", lambda scan_id: {"scan_id": scan_id}),
        ):
            return scanner.run_scan(
                "10.0.0.0/24",
                profile="full",
                options=options or {},
                settings=self.settings,
            )

    def test_full_enables_masscan_and_nmap_receives_only_open_ports(self) -> None:
        captured: dict = {}

        def arp(ctx):
            return ToolResult(tool="arp_scan", hosts=[Host(ip="10.0.0.5")])

        def masscan(ctx):
            captured["use_masscan"] = ctx.options.get("use_masscan")
            captured["masscan_rate"] = ctx.options.get("masscan_rate")
            captured["hosts_after_arp"] = [
                row["ip"] for row in db.query("SELECT ip FROM hosts WHERE scan_id=?", (ctx.scan_id,))
            ]
            return ToolResult(
                tool="masscan",
                hosts=[
                    Host(
                        ip="10.0.0.5",
                        ports=[
                            Port(port=443, state="open"),
                            Port(port=80, state="open"),
                        ],
                    )
                ],
            )

        def nmap(ctx):
            captured["host_ports"] = ctx.options.get("host_ports")
            captured["nmap_ports"] = ctx.options.get("nmap_ports")
            captured["ports_after_masscan"] = [
                (row["ip"], row["port"])
                for row in db.query(
                    "SELECT ip, port FROM ports WHERE scan_id=? ORDER BY port",
                    (ctx.scan_id,),
                )
            ]
            return ToolResult(tool="nmap", hosts=ctx.hosts)

        tools = {
            "arp_scan": FakeTool("arp_scan", arp),
            "masscan": FakeTool("masscan", masscan),
            "nmap": FakeTool("nmap", nmap),
            "http_probe": FakeTool("http_probe", lambda ctx: ToolResult(tool="http_probe")),
        }
        self._run_full(tools)

        self.assertTrue(captured["use_masscan"])
        self.assertEqual(captured["masscan_rate"], 1000)
        self.assertEqual(captured["hosts_after_arp"], ["10.0.0.5"])
        self.assertEqual(captured["host_ports"], {"10.0.0.5": [80, 443]})
        self.assertIsNone(captured["nmap_ports"])
        self.assertEqual(
            captured["ports_after_masscan"],
            [("10.0.0.5", 80), ("10.0.0.5", 443)],
        )

        scan = db.query_one("SELECT * FROM scans WHERE target=?", ("10.0.0.0/24",))
        self.assertIsNotNone(scan)
        self.assertEqual(scan["status"], "done")

    def test_quick_does_not_enable_masscan(self) -> None:
        captured: dict = {}

        def nmap(ctx):
            captured["use_masscan"] = ctx.options.get("use_masscan")
            return ToolResult(tool="nmap", hosts=[])

        tools = {
            "arp_scan": FakeTool("arp_scan", lambda ctx: ToolResult(tool="arp_scan")),
            "nmap": FakeTool("nmap", nmap),
            "vulners": FakeTool("vulners", lambda ctx: ToolResult(tool="vulners", skipped=True)),
            "http_probe": FakeTool("http_probe", lambda ctx: ToolResult(tool="http_probe")),
        }

        def get_tool(name: str):
            return tools.get(name)

        with (
            mock.patch.object(scanner, "get_tool", get_tool),
            mock.patch.object(scanner, "get_runner", lambda settings: self.runner),
            mock.patch.object(scanner, "_proxmox_probe", lambda hosts, log: {}),
            mock.patch.object(scanner, "_probe_ttl", lambda hosts, log, cancel: 0),
            mock.patch.object(scanner.report, "write_reports", lambda *a, **k: {}),
            mock.patch.object(scanner.report, "build", lambda scan_id: {"scan_id": scan_id}),
        ):
            scanner.run_scan(
                "10.0.0.0/24",
                profile="quick",
                options={},
                settings=self.settings,
            )

        self.assertIsNone(captured["use_masscan"])


if __name__ == "__main__":
    unittest.main()
