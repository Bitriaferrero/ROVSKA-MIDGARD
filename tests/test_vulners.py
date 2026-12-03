#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests del adaptador de Vulners: caché, deduplicación y estado honesto."""

from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from rovvska import db, frameworks
from rovvska.config import Settings
from rovvska.models import Finding, Host, Port
from rovvska.tools.base import ToolContext
from rovvska.tools.vulners import (
    VulnersTool,
    parse_cpe_version,
    severity_for_cvss,
)


def _bulletins(*items: dict) -> str:
    return json.dumps(
        {"result": "OK", "data": {"search": [{"_source": item} for item in items]}}
    )


def _cve(cve_id: str, score: float) -> dict:
    return {
        "id": cve_id,
        "bulletinFamily": "cve",
        "type": "cve",
        "cvss": {"score": score, "severity": "HIGH"},
    }


def _exploit(exploit_id: str = "EDB-12345") -> dict:
    return {
        "id": exploit_id,
        "bulletinFamily": "exploit",
        "type": "exploitdb",
        "cvss": {"score": 0},
    }


class _Runner:
    name = "docker"


class VulnersTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rovska-vulners-"))
        settings = Settings(
            data_dir=self.tmp,
            db_path=self.tmp / "rovska.db",
            reports_dir=self.tmp / "reports",
            evidence_dir=self.tmp / "evidence",
            work_dir=self.tmp / "work",
        )
        self.settings_patch = mock.patch.object(db, "SETTINGS", settings)
        self.settings_patch.start()
        db.init_db()
        with db.tx() as conn:
            conn.execute("DELETE FROM vulners_cache")

    def tearDown(self) -> None:
        self.settings_patch.stop()

    def _ctx(self, hosts: list[Host], options: dict | None = None):
        logs: list[tuple[str, str]] = []
        ctx = ToolContext(
            runner=_Runner(),
            target="10.0.0.0/24",
            workdir=Path(tempfile.mkdtemp(prefix="rovska-vulners-work-")),
            options=options or {},
            log=lambda message, level="info": logs.append((level, message)),
            hosts=hosts,
        )
        return ctx, logs

    def _host(self, ip: str = "10.0.0.5", *, cpe: str = "", product: str = "OpenSSH", version: str = "9.6"):
        return Host(
            ip=ip,
            ports=[
                Port(
                    port=22,
                    service="ssh",
                    product=product,
                    version=version,
                    cpe=[cpe] if cpe else [],
                )
            ],
        )

    def test_init_db_migrates_old_tool_runs(self) -> None:
        with db.tx() as conn:
            conn.execute("DROP TABLE tool_runs")
            conn.execute(
                """
                CREATE TABLE tool_runs (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    operation_id TEXT,
                    tool TEXT NOT NULL,
                    argv_json TEXT NOT NULL DEFAULT '[]',
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    exit_code INTEGER,
                    output_path TEXT NOT NULL DEFAULT '',
                    parsed INTEGER NOT NULL DEFAULT 0,
                    error TEXT
                )
                """
            )
        db.init_db()
        columns = {row["name"] for row in db.query("PRAGMA table_info(tool_runs)")}
        self.assertIn("meta_json", columns)

    def test_frameworks_enrichment_keeps_vulners_metadata(self) -> None:
        item = Finding(
            severity="ALTO",
            title="CVEs conocidas: OpenSSH 9.6 (22/tcp)",
            host="10.0.0.5",
            cves=["CVE-2024-6387"],
            source="vulners",
            frameworks={"vulners": {"cvss": 8.1, "is_exploit": True}},
        )
        data = frameworks.enrich(item)
        self.assertEqual(data["vulners"]["cvss"], 8.1)
        for key in ("ptes", "osstmm", "owasp", "cwe"):
            self.assertIn(key, data)
        # El resumen de marcos no debe romperse con metadatos extra.
        summary = frameworks.summary([item])
        self.assertIn("ptes", summary)

    def test_severity_from_cvss(self) -> None:
        self.assertEqual(severity_for_cvss(9.8), "CRÍTICO")
        self.assertEqual(severity_for_cvss(9.0), "CRÍTICO")
        self.assertEqual(severity_for_cvss(8.9), "ALTO")
        self.assertEqual(severity_for_cvss(7.0), "ALTO")
        self.assertEqual(severity_for_cvss(6.9), "MEDIO")
        self.assertEqual(severity_for_cvss(4.0), "MEDIO")
        self.assertEqual(severity_for_cvss(3.9), "BAJO")
        self.assertEqual(severity_for_cvss(0.0), "INFO")

    def test_parse_cpe_version(self) -> None:
        self.assertEqual(parse_cpe_version("cpe:/a:openbsd:openssh:9.6"), "9.6")
        self.assertEqual(
            parse_cpe_version("cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"),
            "9.6",
        )
        self.assertEqual(parse_cpe_version("cpe:/a:openbsd:openssh"), "")

    def test_dedup_by_cpe_across_hosts_and_cache(self) -> None:
        calls: list[str] = []

        def fake_request(url: str, timeout: int):  # noqa: ARG001
            calls.append(url)
            return 200, _bulletins(_cve("CVE-2024-6387", 9.8), _exploit())

        tool = VulnersTool()
        tool._request = fake_request  # type: ignore[method-assign]
        hosts = [
            self._host("10.0.0.5", cpe="cpe:/a:openbsd:openssh:9.6"),
            self._host("10.0.0.6", cpe="cpe:/a:openbsd:openssh:9.6"),
        ]
        ctx, _ = self._ctx(hosts)
        result = tool.run(ctx)

        self.assertTrue(result.ok)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result.meta["vulners"]["api_queries"], 1)
        self.assertEqual(result.meta["vulners"]["services"], 2)
        self.assertEqual(len(result.findings), 2)
        finding = result.findings[0]
        self.assertEqual(finding.severity, "CRÍTICO")
        self.assertEqual(finding.confidence, "media")
        self.assertIn("CVE-2024-6387", finding.cves)
        self.assertIn("posible", finding.tags)
        self.assertIn("exploit-publico", finding.tags)
        self.assertTrue(finding.frameworks["vulners"]["is_exploit"])
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(calls[0]).query)
        self.assertEqual(query["type"], ["cpe"])

        # Segunda ejecución: todo debe salir de caché, sin tocar la API.
        ctx2, _ = self._ctx(hosts)
        result2 = tool.run(ctx2)
        self.assertTrue(result2.ok)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result2.meta["vulners"]["api_queries"], 0)
        self.assertEqual(result2.meta["vulners"]["cache_hits"], 1)
        self.assertEqual(len(result2.findings), 2)

    def test_falls_back_to_software_when_cpe_has_no_results(self) -> None:
        calls: list[str] = []

        def fake_request(url: str, timeout: int):  # noqa: ARG001
            calls.append(url)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            if query["type"] == ["cpe"]:
                return 200, _bulletins()
            return 200, _bulletins(_cve("CVE-2023-38408", 9.8))

        tool = VulnersTool()
        tool._request = fake_request  # type: ignore[method-assign]
        ctx, _ = self._ctx([self._host(cpe="cpe:/a:openbsd:openssh:9.6")])
        result = tool.run(ctx)

        self.assertTrue(result.ok)
        self.assertEqual(len(calls), 2)
        self.assertEqual(result.meta["vulners"]["api_queries"], 2)
        self.assertEqual(result.findings[0].severity, "CRÍTICO")
        self.assertIn("CVE-2023-38408", result.findings[0].cves)

    def test_warning_401_means_no_matches_not_failure(self) -> None:
        payload = json.dumps(
            {
                "result": "warning",
                "data": {
                    "warning": "Nothing found for the given cpe",
                    "errorCode": 401,
                },
            }
        )
        tool = VulnersTool()
        tool._request = lambda url, timeout: (200, payload)  # type: ignore[method-assign]
        ctx, _ = self._ctx([self._host(product="Producto", version="1.0")])
        result = tool.run(ctx)

        self.assertTrue(result.ok)
        self.assertEqual(result.findings, [])
        self.assertFalse(result.error)
        self.assertEqual(result.meta["vulners"]["status"], "ok")
        self.assertEqual(result.meta["vulners"]["consulted_services"], 1)

    def test_mikrotik_product_alias_uses_routeros(self) -> None:
        calls: list[str] = []

        def fake_request(url: str, timeout: int):  # noqa: ARG001
            calls.append(url)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            if query["software"] == ["MikroTik router ftpd"]:
                return 200, json.dumps(
                    {
                        "result": "warning",
                        "data": {
                            "warning": "Nothing found for the given cpe",
                            "errorCode": 401,
                        },
                    }
                )
            return 200, _bulletins(_cve("CVE-2023-32154", 9.8))

        tool = VulnersTool()
        tool._request = fake_request  # type: ignore[method-assign]
        ctx, _ = self._ctx([self._host(product="MikroTik router ftpd", version="6.49.23")])
        result = tool.run(ctx)

        self.assertTrue(result.ok)
        self.assertEqual(len(calls), 2)
        self.assertIn("RouterOS", calls[1])
        self.assertEqual(len(result.findings), 1)
        self.assertIn("CVE-2023-32154", result.findings[0].cves)
        self.assertEqual(
            result.findings[0].frameworks["vulners"]["query"],
            "sw:routeros|6.49.23",
        )

    def test_empty_cpe_plus_failed_fallback_is_unconsulted(self) -> None:
        def fake_request(url: str, timeout: int):  # noqa: ARG001
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            if query["type"] == ["cpe"]:
                return 200, _bulletins()
            return 429, "rate limited"

        tool = VulnersTool()
        tool._request = fake_request  # type: ignore[method-assign]
        ctx, _ = self._ctx([self._host(cpe="cpe:/a:openbsd:openssh:9.6")])
        result = tool.run(ctx)

        self.assertFalse(result.ok)
        self.assertEqual(result.meta["vulners"]["status"], "unconsulted")
        self.assertIn("CVEs no consultadas", result.error)

    def test_rate_limit_is_reported_as_unconsulted(self) -> None:
        tool = VulnersTool()
        tool._request = lambda url, timeout: (429, "rate limited")  # type: ignore[method-assign]
        ctx, logs = self._ctx([self._host(product="Producto", version="1.0")])
        result = tool.run(ctx)

        self.assertFalse(result.ok)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.meta["vulners"]["status"], "unconsulted")
        self.assertEqual(result.meta["vulners"]["unconsulted_services"], 1)
        self.assertIn("CVEs no consultadas", result.error)
        self.assertIn("HTTP 429", result.error)
        self.assertTrue(any("CVEs no consultadas" in message for _, message in logs))

    def test_forbidden_is_reported_as_unconsulted(self) -> None:
        tool = VulnersTool()
        tool._request = lambda url, timeout: (403, "cloudflare")  # type: ignore[method-assign]
        ctx, _ = self._ctx([self._host(product="Producto", version="1.0")])
        result = tool.run(ctx)

        self.assertFalse(result.ok)
        self.assertIn("CVEs no consultadas", result.error)
        self.assertIn("HTTP 403", result.error)

    def test_partial_failure_keeps_findings_and_warns(self) -> None:
        calls: list[str] = []

        def fake_request(url: str, timeout: int):  # noqa: ARG001
            calls.append(url)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            if query["software"] == ["ProductoA"]:
                return 200, _bulletins(_cve("CVE-2020-0001", 7.5))
            return 429, "rate limited"

        tool = VulnersTool()
        tool._request = fake_request  # type: ignore[method-assign]
        hosts = [
            self._host("10.0.0.5", product="ProductoA", version="1.0"),
            self._host("10.0.0.6", product="ProductoB", version="2.0"),
        ]
        ctx, logs = self._ctx(hosts)
        result = tool.run(ctx)

        self.assertTrue(result.ok)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.meta["vulners"]["status"], "partial")
        self.assertEqual(result.meta["vulners"]["consulted_services"], 1)
        self.assertEqual(result.meta["vulners"]["unconsulted_services"], 1)
        self.assertIn("CVEs no consultadas", result.error)
        self.assertTrue(any("CVEs no consultadas" in message for _, message in logs))

    def test_timeout_is_reported_as_unconsulted(self) -> None:
        tool = VulnersTool()
        ctx, _ = self._ctx([self._host(product="Producto", version="1.0")])
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=urllib.error.URLError("timed out"),
        ):
            result = tool.run(ctx)

        self.assertFalse(result.ok)
        self.assertIn("CVEs no consultadas", result.error)
        self.assertIn("timeout", result.error)

    def test_can_be_disabled_without_http(self) -> None:
        tool = VulnersTool()
        called = False

        def fake_request(url: str, timeout: int):  # noqa: ARG001
            nonlocal called
            called = True
            return 200, _bulletins()

        tool._request = fake_request  # type: ignore[method-assign]
        ctx, _ = self._ctx([self._host(product="Producto", version="1.0")], {"vulners_enabled": False})
        result = tool.run(ctx)

        self.assertTrue(result.ok)
        self.assertTrue(result.skipped)
        self.assertFalse(called)
        self.assertIn("desactivado", result.meta["reason"])

    def test_without_services_skips_without_http(self) -> None:
        tool = VulnersTool()
        called = False

        def fake_request(url: str, timeout: int):  # noqa: ARG001
            nonlocal called
            called = True
            return 200, _bulletins()

        tool._request = fake_request  # type: ignore[method-assign]
        ctx, _ = self._ctx([Host(ip="10.0.0.5", ports=[Port(port=80, service="http")])])
        result = tool.run(ctx)

        self.assertTrue(result.ok)
        self.assertTrue(result.skipped)
        self.assertFalse(called)
        self.assertEqual(result.meta["reason"], "sin servicios con CPE o producto+versión")

    def test_evidence_file_is_written(self) -> None:
        tool = VulnersTool()
        tool._request = lambda url, timeout: (  # type: ignore[method-assign]
            200,
            _bulletins(_cve("CVE-2024-6387", 9.8)),
        )
        ctx, _ = self._ctx([self._host(product="Producto", version="1.0")])
        result = tool.run(ctx)

        self.assertEqual(len(result.raw), 1)
        evidence = Path(result.raw[0])
        self.assertTrue(evidence.exists())
        payload = json.loads(evidence.read_text(encoding="utf-8"))
        self.assertEqual(payload["api_queries"], 1)
        self.assertIn("sw:producto|1.0", payload["results"])
