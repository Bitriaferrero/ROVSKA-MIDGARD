#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests del paquete de evidencia de ROVSKA."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from rovvska import evidence_pack


def _report() -> dict:
    return {
        "schema_version": "2.0",
        "generator": "ROVSKA",
        "scan_id": "scan_test_pack",
        "target": "10.0.0.0/24",
        "profile": "quick",
        "scanned_at": "2026-01-01T10:00:00+00:00",
        "finished_at": "2026-01-01T10:02:00+00:00",
        "counts": {"CRÍTICO": 1, "ALTO": 0, "MEDIO": 1, "BAJO": 0, "INFO": 0, "total": 2},
        "risk": {"score": 36, "label": "ALTO", "color": "high"},
        "hosts": [
            {
                "ip": "10.0.0.5",
                "mac": "aa:bb:cc:dd:ee:ff",
                "vendor": "Ejemplo",
                "os": "Linux 5.x",
                "type": "servidor",
                "risk": 36,
                "severity_counts": {"CRÍTICO": 1, "ALTO": 0, "MEDIO": 1, "BAJO": 0, "INFO": 0, "total": 2},
                "ports": [
                    {"port": 22, "proto": "tcp", "state": "open", "name": "ssh"},
                    {"port": 3389, "proto": "tcp", "state": "open", "name": "ms-wbt-server"},
                    {"port": 9, "proto": "tcp", "state": "closed", "name": "discard"},
                ],
            }
        ],
        "findings": [
            {"severity": "CRÍTICO", "title": "RDP expuesto", "host": "10.0.0.5"},
            {"severity": "MEDIO", "title": "SSH con contraseña", "host": "10.0.0.5"},
        ],
    }


class EvidencePackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="rovska-pack-")
        self.root = Path(self.tmp.name)
        self.raw = self.root / "work"
        self.raw.mkdir()
        (self.raw / "nmap_top.xml").write_text("<nmaprun/>", encoding="utf-8")
        (self.raw / "nmap_curated.xml").write_text("<nmaprun/>", encoding="utf-8")
        (self.raw / "otro.txt").write_text("no se copia", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _build(self, **kwargs) -> Path:
        options = {
            "scan_id": "scan_test_pack",
            "target": "10.0.0.0/24",
            "profile": "quick",
            "report_data": _report(),
            "raw_dir": self.raw,
            "root": self.root,
        }
        options.update(kwargs)
        return evidence_pack.build(**options)

    def test_creates_expected_artifacts(self) -> None:
        run_dir = self._build()
        self.assertEqual(run_dir.name, "rovska-scan_test_pack")
        for name in (
            "command.txt",
            "hosts.json",
            "hosts.csv",
            "findings.json",
            "report.html",
            "summary.md",
            "manifest.json",
        ):
            self.assertTrue((run_dir / name).is_file(), name)
        self.assertTrue((run_dir / "nmap_top.xml").is_file())
        self.assertTrue((run_dir / "nmap_curated.xml").is_file())
        self.assertFalse((run_dir / "otro.txt").exists())

    def test_manifest_hashes_match_files(self) -> None:
        run_dir = self._build()
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["tool"], "ROVSKA")
        self.assertFalse(manifest["ai_runtime"])
        self.assertFalse(manifest["telemetry"])
        self.assertEqual(manifest["target"], "10.0.0.0/24")
        self.assertEqual(manifest["counts"]["hosts"], 1)
        self.assertEqual(manifest["counts"]["findings"], 2)
        self.assertEqual(manifest["counts"]["open_ports"], 2)
        self.assertEqual(manifest["raw_xml"], ["nmap_curated.xml", "nmap_top.xml"])
        self.assertNotIn("manifest.json", manifest["artifacts"])
        for name, info in manifest["artifacts"].items():
            data = (run_dir / name).read_bytes()
            self.assertEqual(info["sha256"], hashlib.sha256(data).hexdigest(), name)
            self.assertEqual(info["bytes"], len(data), name)

    def test_command_file_lists_commands(self) -> None:
        run_dir = self._build(
            commands=[("nmap", ["nmap", "-sV", "10.0.0.0/24"])],
        )
        text = (run_dir / "command.txt").read_text(encoding="utf-8")
        self.assertIn("[nmap] nmap -sV 10.0.0.0/24", text)
        self.assertIn("# scan_id: scan_test_pack", text)

    def test_hosts_json_is_compatible_with_evidence_viewer(self) -> None:
        run_dir = self._build()
        payload = json.loads((run_dir / "hosts.json").read_text(encoding="utf-8"))
        self.assertIn("meta", payload)
        self.assertIn("hosts", payload)
        self.assertEqual(payload["meta"]["tool"], "ROVSKA")
        self.assertEqual(payload["hosts"][0]["ip"], "10.0.0.5")

    def test_summary_and_csv_include_open_ports(self) -> None:
        run_dir = self._build()
        summary = (run_dir / "summary.md").read_text(encoding="utf-8")
        self.assertIn("22/tcp ssh", summary)
        self.assertIn("RDP expuesto", summary)
        self.assertNotIn("9/tcp discard", summary)
        csv_text = (run_dir / "hosts.csv").read_text(encoding="utf-8")
        self.assertIn("10.0.0.5", csv_text)
        self.assertIn("22,3389", csv_text)

    def test_rebuild_reuses_directory_and_rehashes(self) -> None:
        first = self._build()
        manifest_first = json.loads((first / "manifest.json").read_text(encoding="utf-8"))
        second = self._build()
        self.assertEqual(first, second)
        manifest_second = json.loads((second / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(
            sorted(manifest_first["artifacts"]),
            sorted(manifest_second["artifacts"]),
        )
        self.assertEqual(
            manifest_first["artifacts"]["hosts.json"],
            manifest_second["artifacts"]["hosts.json"],
        )


if __name__ == "__main__":
    unittest.main()
