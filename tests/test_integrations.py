#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de trabajos persistidos (NETMAP) y del visor de evidencias.

Cuando el panel se reinicia mientras un proceso sigue vivo, el lector de la
tubería desaparece y el JSON del trabajo puede quedarse en ``running``. Estos
tests comprueban que el estado final se recupera del log y que un proceso
realmente desaparecido se marca como interrumpido. También cubren la lectura
en solo lectura de los paquetes de ``evidence/``.
"""

from __future__ import annotations

import atexit
import json
import os
import shutil
import tempfile
import unittest
from collections import deque
from pathlib import Path
from unittest import mock

# Nunca tocar data/ del usuario.
if "ROVSKA_DATA_DIR" not in os.environ:
    _TEST_DATA = tempfile.mkdtemp(prefix="rovska-integrations-")
    os.environ["ROVSKA_DATA_DIR"] = _TEST_DATA
    atexit.register(shutil.rmtree, _TEST_DATA, ignore_errors=True)
    from rovvska import config

    config.reset_settings()

from rovvska import integrations


class AdoptPersistedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="rovska-work-"))
        self.evidence = Path(tempfile.mkdtemp(prefix="rovska-evidence-"))
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.evidence, ignore_errors=True)
        patcher_work = mock.patch.object(integrations, "WORK_DIR", self.work)
        patcher_evidence = mock.patch.object(integrations, "EVIDENCE_DIR", self.evidence)
        patcher_work.start()
        patcher_evidence.start()
        self.addCleanup(patcher_work.stop)
        self.addCleanup(patcher_evidence.stop)

    def _job(self, **overrides) -> dict:
        data = {
            "id": "netmap-20261108-050000-abcdef",
            "kind": "netmap",
            "target": "wlan0",
            "status": "running",
            "started_at": "2026-11-08 05:00:00",
            "finished_at": "",
            "exit_code": None,
            "pid": 0,
        }
        data.update(overrides)
        return data

    def _write_log(self, job_id: str, lines: list[str]) -> None:
        (self.work / f"{job_id}.log").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_log_marks_a_netmap_job_ok(self) -> None:
        job = self._job()
        self._write_log(
            job["id"],
            [
                "[+] 5 dispositivos por ARP",
                "OK: 5 hosts -> /home/rorshach/ROVSKA-MIDGARD/netmap/map/index.html",
            ],
        )

        data = integrations._adopt_persisted(job)
        self.assertFalse(data["live"])
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["exit_code"], 0)
        self.assertTrue(data["finished_at"])

    def test_missing_process_without_trace_is_interrupted(self) -> None:
        job = self._job()
        data = integrations._adopt_persisted(job)
        self.assertEqual(data["status"], "interrupted")
        self.assertFalse(data["live"])
        self.assertTrue(data["error"])

    def test_live_process_is_kept_running(self) -> None:
        job = self._job(pid=os.getpid())
        with mock.patch.object(integrations, "_pid_alive", return_value=True):
            data = integrations._adopt_persisted(job)
        self.assertTrue(data["live"])
        self.assertEqual(data["status"], "running")

    def test_runs_list_exposes_package_origin(self) -> None:
        for name, tool in (
            ("rovska-scan_abc", "ROVSKA"),
            ("20261108-050000-full-192_168_88_0_24", "MIDGARD"),
        ):
            run = self.evidence / name
            run.mkdir(parents=True)
            (run / "manifest.json").write_text(
                json.dumps(
                    {
                        "tool": tool,
                        "target": "192.168.88.0/24",
                        "profile": "full",
                        "status": "ok",
                        "counts": {"hosts": 3},
                    }
                ),
                encoding="utf-8",
            )

        rows = {row["run_id"]: row for row in integrations.evidence_runs()}

        self.assertEqual(rows["rovska-scan_abc"]["tool"], "ROVSKA")
        self.assertEqual(rows["20261108-050000-full-192_168_88_0_24"]["tool"], "MIDGARD")
        self.assertEqual(rows["rovska-scan_abc"]["hosts"], 3)

    def test_manifest_without_tool_has_unknown_origin(self) -> None:
        run = self.evidence / "paquete-antiguo"
        run.mkdir(parents=True)
        (run / "manifest.json").write_text(
            json.dumps({"target": "192.168.88.0/24", "status": "ok"}),
            encoding="utf-8",
        )
        rows = integrations.evidence_runs()
        self.assertEqual(rows[0]["tool"], "DESCONOCIDO")

    def test_evidence_viewer_reads_a_rovska_package(self) -> None:
        from rovvska import evidence_pack

        report_data = {
            "counts": {"total": 1},
            "risk": {"score": 15, "label": "ALTO"},
            "hosts": [
                {
                    "ip": "10.0.0.5",
                    "os": "Linux",
                    "type": "servidor",
                    "risk": 15,
                    "ports": [{"port": 22, "proto": "tcp", "state": "open", "name": "ssh"}],
                }
            ],
            "findings": [{"severity": "ALTO", "title": "SSH expuesto", "host": "10.0.0.5"}],
        }
        run = evidence_pack.build(
            scan_id="scan_viewer",
            target="10.0.0.0/24",
            profile="quick",
            report_data=report_data,
            root=self.evidence,
        )

        data = integrations.evidence_run(run.name)

        self.assertEqual(data["manifest"]["tool"], "ROVSKA")
        self.assertEqual(data["manifest"]["counts"]["hosts"], 1)
        self.assertEqual(data["hosts"][0]["ip"], "10.0.0.5")
        self.assertIn("report.html", [item["name"] for item in data["artifacts"]])
        self.assertIn("# ROVSKA", data["report"])

    def test_evidence_viewer_reads_legacy_packages(self) -> None:
        run = self.evidence / "20261108-050000-full-192_168_88_0_24"
        run.mkdir(parents=True)
        (run / "manifest.json").write_text(
            json.dumps(
                {
                    "tool": "MIDGARD",
                    "target": "192.168.88.0/24",
                    "profile": "full",
                    "status": "ok",
                }
            ),
            encoding="utf-8",
        )
        (run / "hosts.json").write_text(
            json.dumps(
                {
                    "hosts": [
                        {
                            "ip": "192.168.88.40",
                            "os": {"name": "Ubuntu", "version": "22.04"},
                            "ports": [{"port": 22, "proto": "tcp", "state": "open"}],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        (run / "command.txt").write_text("# evidencia antigua\n", encoding="utf-8")

        data = integrations.evidence_run(run.name)

        self.assertEqual(data["manifest"]["tool"], "MIDGARD")
        self.assertEqual(data["hosts"][0]["ip"], "192.168.88.40")
        self.assertIn("command.txt", [item["name"] for item in data["artifacts"]])


class CancelJobTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="rovska-cancel-"))
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        patcher_work = mock.patch.object(integrations, "WORK_DIR", self.work)
        patcher_work.start()
        self.addCleanup(patcher_work.stop)
        self._saved_jobs = dict(integrations._JOBS)
        with integrations._LOCK:
            integrations._JOBS.clear()
        self.addCleanup(self._restore_jobs)

    def _restore_jobs(self) -> None:
        with integrations._LOCK:
            integrations._JOBS.clear()
            integrations._JOBS.update(self._saved_jobs)

    def _add_running(self, job_id: str = "netmap-live") -> dict:
        job = {
            "id": job_id,
            "kind": "netmap",
            "label": "barrido · wlan0",
            "target": "wlan0",
            "status": "running",
            "started_at": "2026-11-09 10:00:00",
            "finished_at": "",
            "exit_code": None,
            "pid": 12345,
            "log": deque(["NETMAP", "barriendo wlan0…"], maxlen=2000),
        }
        with integrations._LOCK:
            integrations._JOBS[job_id] = job
        return job

    def test_cancel_running_job_marks_it_cancelled(self) -> None:
        self._add_running()
        with mock.patch.object(integrations, "_terminate") as terminate:
            data = integrations.cancel_job("netmap-live")

        terminate.assert_called_once()
        self.assertEqual(data["status"], "cancelled")
        self.assertTrue(data["cancelled"])
        self.assertEqual(data["exit_code"], 130)
        self.assertTrue(data["finished_at"])
        self.assertFalse(data["live"])

    def test_cancel_finished_job_changes_nothing(self) -> None:
        job = self._add_running()
        with integrations._LOCK:
            job["status"] = "ok"
            job["finished_at"] = "2026-11-09 10:30:00"
            job["exit_code"] = 0

        with mock.patch.object(integrations, "_terminate") as terminate:
            data = integrations.cancel_job("netmap-live")

        terminate.assert_not_called()
        self.assertEqual(data["status"], "ok")
        self.assertFalse(data["cancelled"])

    def test_cancel_unknown_job_returns_none(self) -> None:
        self.assertIsNone(integrations.cancel_job("netmap-no-existe"))


if __name__ == "__main__":
    unittest.main()
