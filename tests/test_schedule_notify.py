#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de agenda, resumen Telegram, gráfica PNG y alerta roja."""

from __future__ import annotations

import base64
import sqlite3
import struct
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from rovvska import chart, db, notify, schedules, scheduler, telegram


TABLES = (
    "schedule_runs",
    "schedules",
    "telegram_outbox",
    "findings",
    "good_checks",
    "ports",
    "hosts",
    "tool_runs",
    "operations",
    "scans",
    "events",
)


def _reset() -> None:
    db.init_db()
    with db.tx() as conn:
        for table in TABLES:
            conn.execute(f"DELETE FROM {table}")


def _next_run(row: dict, now: datetime | None = None) -> datetime:
    when = schedules.next_occurrence(row, now or datetime.now())
    if when is None:
        raise AssertionError("la fila no tiene próxima ejecución")
    return when


def _add_scan(
    scan_id: str,
    target: str,
    started_at: str,
    *,
    profile: str = "quick",
    stats: dict | None = None,
) -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO scans (id, target, profile, mode, status, started_at, finished_at, "
            "options_json, stats_json) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                scan_id,
                target,
                profile,
                profile,
                "done",
                started_at,
                started_at,
                "{}",
                db.json_dumps(stats or {}),
            ),
        )


def _add_host(
    scan_id: str,
    ip: str,
    *,
    os_name: str = "Linux",
    risk: int = 30,
    severity_counts: dict | None = None,
    hostnames: list[str] | None = None,
) -> None:
    extra = {
        "risk": risk,
        "risk_meta": {"label": "Alto" if risk >= 60 else "Medio", "cls": "high" if risk >= 60 else "med"},
        "severity_counts": severity_counts or {},
    }
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO hosts (scan_id, ip, mac, vendor, hostnames_json, os, type, risk, extra_json) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                scan_id,
                ip,
                "",
                "",
                db.json_dumps(hostnames or []),
                os_name,
                "Servidor",
                risk,
                db.json_dumps(extra),
            ),
        )


def _add_port(
    scan_id: str,
    ip: str,
    port: int,
    service: str,
    *,
    product: str = "",
    version: str = "",
    state: str = "open",
) -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO ports (scan_id, ip, port, proto, state, service, product, version, extrainfo, scripts_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_id, ip, port, "tcp", state, service, product, version, "", "{}"),
        )


def _add_finding(
    finding_id: str,
    scan_id: str,
    ip: str,
    severity: str,
    title: str,
    *,
    cves: list[str] | None = None,
    attack: list[str] | None = None,
) -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO findings (id, scan_id, ip, severity, title, evidence, recommendation, "
            "cves_json, cwe_json, attack_json, frameworks_json, source, confidence, tags_json, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                finding_id,
                scan_id,
                ip,
                severity,
                title,
                "",
                "",
                db.json_dumps(cves or []),
                "[]",
                db.json_dumps(attack or []),
                "{}",
                "heuristic",
                "media",
                "[]",
                "2026-12-29 10:00:00",
            ),
        )


class ScheduleCrudTests(unittest.TestCase):
    def setUp(self) -> None:
        _reset()

    def test_actions_weekdays_and_validation(self) -> None:
        labels = [item["label"] for item in schedules.ACTIONS]
        self.assertEqual(
            labels,
            ["Rápido", "Completo", "Web", "Infraestructura", "Profundo"],
        )
        self.assertEqual(
            [item["id"] for item in schedules.ACTIONS],
            ["quick", "full", "web", "infra", "deep"],
        )
        self.assertEqual(
            [item["id"] for item in schedules.RECURRENCES],
            ["once", "weekly"],
        )
        self.assertEqual(
            [item["label"] for item in schedules.RECURRENCES],
            ["Una vez", "Semanal"],
        )
        self.assertEqual([item["id"] for item in schedules.WEEKDAYS], list(range(1, 8)))
        self.assertEqual(
            [item["letter"] for item in schedules.WEEKDAYS],
            ["L", "M", "X", "J", "V", "S", "D"],
        )
        self.assertFalse(hasattr(schedules, "DAY_MAX"))
        row = {
            "target": "192.168.1.0/24",
            "hour": 10,
            "minute": 30,
            "action": "quick",
            "recurrence": "once",
            "telegram": True,
        }
        saved = schedules.save_schedules([row], authorization=True)
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["profile"], "quick")
        self.assertEqual(saved[0]["action_label"], "Rápido")
        self.assertEqual(saved[0]["recurrence"], "once")
        self.assertEqual(saved[0]["recurrence_label"], "Una vez")
        self.assertEqual(saved[0]["weekdays"], [])
        self.assertTrue(saved[0]["next_run_at"])
        self.assertTrue(saved[0]["authorization"])
        self.assertEqual(
            [item["id"] for item in schedules.payload()["recurrences"]],
            ["once", "weekly"],
        )

        weekly = dict(
            row,
            target="192.168.1.1",
            recurrence="weekly",
            weekdays=[1, 3, 5],
        )
        saved_weekly = schedules.save_schedules(
            [dict(row, id=saved[0]["id"]), weekly], authorization=True
        )
        self.assertEqual(len(saved_weekly), 2)
        weekly_row = next(item for item in saved_weekly if item["target"] == "192.168.1.1")
        self.assertEqual(weekly_row["recurrence"], "weekly")
        self.assertEqual(weekly_row["recurrence_label"], "Semanal")
        self.assertEqual(weekly_row["weekdays"], [1, 3, 5])
        self.assertEqual(weekly_row["weekdays_label"], "Lun, Mié, Vie")
        self.assertTrue(weekly_row["next_run_at"])

        with self.assertRaises(ValueError):
            schedules.save_schedules([dict(row, action="desconocida")], authorization=True)
        for legacy in ("daily", "monthly", "anual"):
            with self.assertRaises(ValueError):
                schedules.save_schedules([dict(row, recurrence=legacy)], authorization=True)
        with self.assertRaises(ValueError):
            schedules.save_schedules(
                [dict(weekly, weekdays=[])], authorization=True
            )
        with self.assertRaises(ValueError):
            schedules.save_schedules(
                [dict(weekly, weekdays=[0])], authorization=True
            )
        with self.assertRaises(ValueError):
            schedules.save_schedules(
                [dict(weekly, weekdays="1,8")], authorization=True
            )
        with self.assertRaises(ValueError):
            schedules.save_schedules(
                [dict(row, target="10.0.0.1")] * 7, authorization=True
            )
        # Un error de validación deja intacta la agenda.
        self.assertEqual(len(schedules.list_schedules()), 2)

    def test_delete_by_empty_target_and_validate_profile(self) -> None:
        saved = schedules.save_schedules(
            [
                {
                    "target": "10.0.0.10",
                    "hour": 10,
                    "minute": 0,
                    "action": "web",
                },
                {
                    "target": "10.0.0.0/24",
                    "hour": 10,
                    "minute": 0,
                    "action": "full",
                },
            ]
        )
        self.assertEqual({row["profile"] for row in saved}, {"web", "full"})
        first, second = saved
        remaining = schedules.save_schedules(
            [
                {"id": first["id"], "target": ""},
                {
                    "id": second["id"],
                    "target": second["target"],
                    "hour": second["hour"],
                    "minute": second["minute"],
                    "action": second["action"],
                    "recurrence": second["recurrence"],
                },
            ]
        )
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["target"], "10.0.0.0/24")

    def test_core_edit_resets_last_run_and_keeps_when_toggling_telegram(self) -> None:
        saved = schedules.save_schedules(
            [{
                "target": "10.0.0.10",
                "hour": 10,
                "minute": 0,
                "action": "quick",
                "recurrence": "once",
            }]
        )[0]
        with db.tx() as conn:
            conn.execute(
                "UPDATE schedules SET last_status='done', last_slot='2026-01-01T10:00', "
                "last_run_at='2026-01-01 10:00:00', created_at='2026-01-01 09:00:00' WHERE id=?",
                (saved["id"],),
            )
        same = schedules.save_schedules(
            [{
                "id": saved["id"],
                "target": "10.0.0.10",
                "hour": 10,
                "minute": 0,
                "action": "quick",
                "recurrence": "once",
                "telegram": False,
            }]
        )[0]
        self.assertEqual(same["last_status"], "done")
        self.assertEqual(same["created_at"], "2026-01-01 09:00:00")
        self.assertFalse(same["telegram"])
        changed = schedules.save_schedules(
            [{
                "id": saved["id"],
                "target": "10.0.0.10",
                "hour": 11,
                "minute": 0,
                "action": "quick",
                "recurrence": "once",
            }]
        )[0]
        self.assertEqual(changed["last_status"], "")
        self.assertNotEqual(changed["created_at"], "2026-01-01 09:00:00")


class RecurrenceTests(unittest.TestCase):
    def test_parse_weekdays(self) -> None:
        self.assertEqual(schedules.parse_weekdays("5, 1, 3,3"), [1, 3, 5])
        self.assertEqual(schedules.parse_weekdays([7, 2]), [2, 7])
        self.assertEqual(schedules.parse_weekdays(""), [])
        for bad in ("0", "8", "1,abc", "lunes", True):
            with self.assertRaises(ValueError):
                schedules.parse_weekdays(bad)

    def test_once_runs_daily_from_anchor(self) -> None:
        once = {
            "hour": 9, "minute": 0, "recurrence": "once",
            "created_at": "2026-01-10 08:00:00",
        }
        # Hoy aún no ha llegado la hora: no hay ocurrencia pasada válida.
        self.assertIsNone(
            schedules.latest_occurrence(once, datetime(2026, 1, 10, 8, 59))
        )
        self.assertEqual(
            schedules.next_occurrence(once, datetime(2026, 1, 10, 8, 59)),
            datetime(2026, 1, 10, 9, 0),
        )
        self.assertEqual(
            schedules.latest_occurrence(once, datetime(2026, 1, 10, 9, 1)),
            datetime(2026, 1, 10, 9, 0),
        )
        # Se repite cada día a la misma hora mientras siga guardada.
        self.assertEqual(
            schedules.latest_occurrence(once, datetime(2026, 1, 12, 10, 0)),
            datetime(2026, 1, 12, 9, 0),
        )
        self.assertEqual(
            schedules.next_occurrence(once, datetime(2026, 1, 12, 9, 0)),
            datetime(2026, 1, 13, 9, 0),
        )
        # Si se crea después de la hora elegida, la primera es al día siguiente.
        late = dict(once, created_at="2026-01-10 09:30:00")
        self.assertIsNone(
            schedules.latest_occurrence(late, datetime(2026, 1, 10, 10, 0))
        )
        self.assertEqual(
            schedules.next_occurrence(late, datetime(2026, 1, 10, 10, 0)),
            datetime(2026, 1, 11, 9, 0),
        )

    def test_weekly_only_selected_weekdays(self) -> None:
        # 5 de enero de 2026 es lunes; se marcan lunes, miércoles y viernes.
        weekly = {
            "hour": 8, "minute": 0, "recurrence": "weekly",
            "weekdays": "1,3,5", "created_at": "2026-01-01 00:00:00",
        }
        self.assertIsNone(
            schedules.latest_occurrence(weekly, datetime(2025, 12, 31, 10, 0))
        )
        # Jueves 8: la última fue el miércoles 7; la próxima es el viernes 9.
        self.assertEqual(
            schedules.latest_occurrence(weekly, datetime(2026, 1, 8, 10, 0)),
            datetime(2026, 1, 7, 8, 0),
        )
        self.assertEqual(
            schedules.next_occurrence(weekly, datetime(2026, 1, 8, 10, 0)),
            datetime(2026, 1, 9, 8, 0),
        )
        self.assertEqual(
            schedules.next_occurrence(weekly, datetime(2026, 1, 9, 7, 0)),
            datetime(2026, 1, 9, 8, 0),
        )
        self.assertEqual(
            schedules.latest_occurrence(weekly, datetime(2026, 1, 9, 9, 0)),
            datetime(2026, 1, 9, 8, 0),
        )
        self.assertEqual(
            schedules.next_occurrence(weekly, datetime(2026, 1, 9, 9, 0)),
            datetime(2026, 1, 12, 8, 0),
        )
        row = dict(weekly, enabled=1, last_status="", last_slot="")
        self.assertEqual(
            schedules.due_state(row, datetime(2026, 1, 9, 8, 5)), "due"
        )
        self.assertEqual(
            schedules.due_state(row, datetime(2026, 1, 9, 9, 0)), "missed"
        )
        done = dict(row, last_slot=schedules.slot_key(datetime(2026, 1, 9, 8, 0)))
        self.assertEqual(
            schedules.due_state(done, datetime(2026, 1, 10, 9, 0)), "done"
        )
        no_days = dict(weekly, weekdays="")
        self.assertIsNone(
            schedules.latest_occurrence(no_days, datetime(2026, 1, 9, 9, 0))
        )
        self.assertIsNone(
            schedules.next_occurrence(no_days, datetime(2026, 1, 9, 9, 0))
        )

    def test_once_schedule_runs_each_day(self) -> None:
        _reset()
        saved = schedules.save_schedules(
            [
                {
                    "target": "10.0.0.10",
                    "hour": 10,
                    "minute": 0,
                    "action": "quick",
                    "recurrence": "once",
                }
            ]
        )[0]
        first_when = _next_run(schedules.raw_schedules()[0])
        queued = []
        early = scheduler.tick(now=first_when - timedelta(minutes=1), submit=queued.append)
        self.assertEqual(early["queued"], [])
        first = scheduler.tick(now=first_when + timedelta(minutes=1), submit=queued.append)
        self.assertEqual(len(first["queued"]), 1)
        self.assertEqual(len(queued), 1)
        with db.tx() as conn:
            conn.execute(
                "UPDATE schedules SET last_status='done' WHERE id=?", (saved["id"],)
            )
        second = scheduler.tick(
            now=first_when + timedelta(days=1, minutes=1), submit=queued.append
        )
        self.assertEqual(len(second["queued"]), 1)
        self.assertEqual(len(queued), 2)
        stored = schedules.get_raw(saved["id"])
        self.assertEqual(
            stored["last_slot"],
            schedules.slot_key(first_when + timedelta(days=1)),
        )

    def test_weekly_schedule_only_runs_selected_days(self) -> None:
        _reset()
        saved = schedules.save_schedules(
            [
                {
                    "target": "10.0.0.10",
                    "hour": 10,
                    "minute": 0,
                    "action": "quick",
                    "recurrence": "weekly",
                    "weekdays": [3],  # solo miércoles
                }
            ]
        )[0]
        when = _next_run(schedules.raw_schedules()[0])
        self.assertEqual(when.isoweekday(), 3)
        queued = []
        scheduler.tick(now=when + timedelta(minutes=1), submit=queued.append)
        self.assertEqual(len(queued), 1)
        with db.tx() as conn:
            conn.execute(
                "UPDATE schedules SET last_status='done' WHERE id=?", (saved["id"],)
            )
        # El jueves no está marcado: se omite el escaneo.
        omitted = scheduler.tick(
            now=when + timedelta(days=1, minutes=1), submit=queued.append
        )
        self.assertEqual(omitted["queued"], [])
        self.assertEqual(len(queued), 1)
        # A la semana siguiente vuelve a lanzarse el miércoles.
        next_week = scheduler.tick(
            now=when + timedelta(days=7, minutes=1), submit=queued.append
        )
        self.assertEqual(len(next_week["queued"]), 1)
        self.assertEqual(len(queued), 2)
        stored = schedules.get_raw(saved["id"])
        self.assertEqual(
            stored["last_slot"],
            schedules.slot_key(when + timedelta(days=7)),
        )


class MigrationTests(unittest.TestCase):
    def test_migrate_legacy_schedules(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.executescript(
            """
            CREATE TABLE tool_runs (id TEXT PRIMARY KEY, meta_json TEXT NOT NULL DEFAULT '{}');
            CREATE TABLE schedules (
                id TEXT PRIMARY KEY,
                day INTEGER NOT NULL,
                month INTEGER NOT NULL,
                year INTEGER NOT NULL,
                recurrence TEXT NOT NULL DEFAULT 'once',
                created_at TEXT NOT NULL
            );
            """
        )
        rows = [
            ("legacy-weekly", 30, 12, 2026, "weekly", "2026-12-29 10:00:00"),
            ("legacy-daily", 2, 1, 2026, "daily", "2026-01-01 10:00:00"),
            ("legacy-monthly", 15, 1, 2026, "monthly", "2026-01-01 10:00:00"),
            ("legacy-weekly-baddate", 31, 2, 2026, "weekly", "2026-01-05 08:00:00"),
        ]
        conn.executemany(
            "INSERT INTO schedules (id, day, month, year, recurrence, created_at) "
            "VALUES (?,?,?,?,?,?)",
            rows,
        )
        db._migrate(conn)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(schedules)")}
        self.assertIn("weekdays", columns)
        migrated = {
            row["id"]: row for row in conn.execute("SELECT * FROM schedules")
        }
        self.assertEqual(migrated["legacy-weekly"]["recurrence"], "weekly")
        self.assertEqual(migrated["legacy-weekly"]["weekdays"], "3")
        self.assertEqual(migrated["legacy-weekly-baddate"]["weekdays"], "1")
        self.assertEqual(migrated["legacy-daily"]["recurrence"], "once")
        self.assertEqual(migrated["legacy-daily"]["weekdays"], "")
        self.assertEqual(migrated["legacy-monthly"]["recurrence"], "once")
        self.assertEqual(migrated["legacy-monthly"]["weekdays"], "")


class SchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        _reset()

    def _save_row(self, target: str = "10.0.0.0/24", **overrides) -> dict:
        row = {
            "target": target,
            "hour": 10,
            "minute": 0,
            "action": "full",
            "recurrence": "once",
            "telegram": True,
        }
        row.update(overrides)
        return schedules.save_schedules([row])[0]

    def test_due_state_and_tick_claim_once(self) -> None:
        row = self._save_row()
        when = _next_run(schedules.raw_schedules()[0])
        self.assertEqual(schedules.due_state(schedules.raw_schedules()[0], when - timedelta(minutes=1)), "not_due")

        queued = []
        result = scheduler.tick(now=when + timedelta(minutes=2), submit=queued.append)
        self.assertEqual(len(result["queued"]), 1)
        self.assertEqual(len(queued), 1)
        job = queued[0]
        self.assertEqual(job["target"], "10.0.0.0/24")
        self.assertEqual(job["profile"], "full")
        self.assertEqual(job["schedule_id"], row["id"])
        scan = db.query_one("SELECT * FROM scans WHERE id=?", (job["scan_id"],))
        self.assertEqual(scan["created_by"], "schedule")
        self.assertEqual(scan["status"], "queued")
        stored = schedules.get_raw(row["id"])
        self.assertEqual(stored["last_status"], "queued")
        self.assertEqual(stored["last_scan_id"], job["scan_id"])

        # Un segundo tick no repite el mismo slot.
        again = scheduler.tick(now=when + timedelta(minutes=3), submit=queued.append)
        self.assertEqual(again["queued"], [])
        self.assertEqual(len(queued), 1)

    def test_missed_window_is_not_launched(self) -> None:
        row = self._save_row()
        when = _next_run(schedules.raw_schedules()[0])
        queued = []
        result = scheduler.tick(now=when + timedelta(hours=2), submit=queued.append)
        self.assertEqual(queued, [])
        self.assertEqual(result["missed"], [row["id"]])
        stored = schedules.get_raw(row["id"])
        self.assertEqual(stored["last_status"], "missed")
        self.assertIn("Ventana vencida", stored["last_error"])
        runs = db.query("SELECT * FROM schedule_runs WHERE schedule_id=?", (row["id"],))
        self.assertEqual(runs[0]["status"], "missed")

    def test_execute_scheduled_sends_and_finalizes(self) -> None:
        row = self._save_row(target="10.0.0.0/24")
        when = _next_run(schedules.raw_schedules()[0])
        queued = []
        scheduler.tick(now=when + timedelta(minutes=1), submit=queued.append)
        job = queued[0]

        sent = {}

        def fake_scan(target, profile, options, authorization, **kwargs):
            scan_id = kwargs["scan_id"]
            with db.tx() as conn:
                conn.execute("UPDATE scans SET status='done', finished_at=? WHERE id=?", (db.utc_now(), scan_id))
            _add_host(scan_id, "10.0.0.5", risk=75, severity_counts={"CRÍTICO": 1})
            _add_port(scan_id, "10.0.0.5", 6379, "redis", product="Redis", version="7.0.0")
            _add_finding("f1", scan_id, "10.0.0.5", "CRÍTICO", "Redis expuesto", cves=["CVE-2022-0543"])
            return {"scan_id": scan_id}

        def fake_send(digest, schedule_id=""):
            sent["digest"] = digest
            sent["schedule_id"] = schedule_id
            return {"ok": True, "skipped": False, "results": [{"kind": "summary", "ok": True}], "errors": []}

        scheduler.execute_scheduled(job, scan_fn=fake_scan, send_fn=fake_send)
        self.assertEqual(sent["schedule_id"], row["id"])
        self.assertEqual(sent["digest"]["action_label"], "Completo")
        self.assertEqual(sent["digest"]["counts"]["CRÍTICO"], 1)
        stored = schedules.get_raw(row["id"])
        self.assertEqual(stored["last_status"], "done")
        self.assertTrue(db.json_loads(stored["last_telegram_json"], {})["ok"])
        run = db.query_one("SELECT * FROM schedule_runs WHERE schedule_id=?", (row["id"],))
        self.assertEqual(run["status"], "done")
        self.assertEqual(run["scan_id"], job["scan_id"])
        summary = db.json_loads(run["summary_json"], {})
        self.assertEqual(summary["risk"]["score"], 30)
        self.assertEqual(summary["findings"], 1)


class NotifyDigestTests(unittest.TestCase):
    def setUp(self) -> None:
        _reset()
        _add_scan("scan_base", "10.0.0.0/24", "2026-12-28 10:00:00")
        _add_host("scan_base", "10.0.0.5", risk=20)
        _add_port("scan_base", "10.0.0.5", 22, "ssh", product="OpenSSH", version="9.0")
        _add_finding("fb1", "scan_base", "10.0.0.5", "BAJO", "Cabecera ausente")

        html_path = Path(tempfile.mkdtemp(prefix="rovska-notify-")) / "informe_prueba.html"
        html_path.write_text("<html><body>informe</body></html>", encoding="utf-8")
        self.addCleanup(lambda: html_path.unlink(missing_ok=True))
        self.html_path = html_path
        _add_scan(
            "scan_new",
            "10.0.0.0/24",
            "2026-12-29 10:00:00",
            stats={"reports": {"html": str(html_path)}},
        )
        _add_host(
            "scan_new", "10.0.0.5", risk=85,
            severity_counts={"CRÍTICO": 1, "BAJO": 1}, hostnames=["web-01.local"],
        )
        _add_host("scan_new", "10.0.0.42", risk=45, hostnames=["nas-01.local"])
        _add_port("scan_new", "10.0.0.5", 22, "ssh", product="OpenSSH", version="9.0")
        _add_port("scan_new", "10.0.0.5", 6379, "redis", product="Redis", version="7.0.0")
        _add_port("scan_new", "10.0.0.42", 8080, "http-proxy")
        _add_finding("fn1", "scan_new", "10.0.0.5", "CRÍTICO", "Redis expuesto sin autenticación", cves=["CVE-2022-0543"], attack=["T1595"])
        _add_finding("fn2", "scan_new", "10.0.0.5", "BAJO", "Cabecera ausente", attack=["T1595"])
        with db.tx() as conn:
            conn.execute(
                "INSERT INTO tool_runs (id, scan_id, tool, started_at, meta_json) VALUES (?,?,?,?,?)",
                (
                    "tr1",
                    "scan_new",
                    "vulners",
                    "2026-12-29 10:00:00",
                    db.json_dumps({"vulners": {"unconsulted_services": 2}}),
                ),
            )

    def test_digest_includes_all_sections_and_red_alert(self) -> None:
        digest = notify.build_digest("scan_new")
        self.assertEqual(digest["counts"]["CRÍTICO"], 1)
        self.assertEqual(digest["counts"]["BAJO"], 1)
        self.assertTrue(digest["is_range"])
        self.assertTrue(digest["show_top_hosts"])
        self.assertEqual(digest["top_hosts"][0]["ip"], "10.0.0.5")
        self.assertEqual(digest["top_hosts"][0]["name"], "web-01.local")
        self.assertEqual(digest["host_names"]["10.0.0.5"], "web-01.local")
        self.assertEqual(digest["host_names"]["10.0.0.42"], "nas-01.local")
        self.assertEqual(digest["open_ports_count"], 3)
        self.assertEqual(digest["unique_services"], 3)
        top_names = [item["name"] for item in digest["top_services"]]
        self.assertIn("ssh", top_names)
        self.assertIn("redis", top_names)
        self.assertEqual(digest["cves"][0]["cve"], "CVE-2022-0543")
        self.assertIn("10.0.0.5", digest["cves"][0]["hosts"])
        self.assertIn("Redis expuesto sin autenticación", digest["cves"][0]["titles"][0])
        self.assertEqual(digest["unconsulted_cves"], 2)
        self.assertGreaterEqual(digest["mitre"]["techniques"], 1)
        changes = digest["changes"]
        self.assertTrue(changes["has_alert"])
        self.assertIn(6379, [item["port"] for item in changes["new_ports"]])
        self.assertIn("Redis expuesto sin autenticación", [item["title"] for item in changes["new_findings"]])
        alert = digest["messages"]["alert"]
        self.assertIn("ALERTA ROJA", alert)
        self.assertIn("Día:</b> 2026-12-29", alert)
        self.assertIn("web-01.local", alert)
        self.assertIn("10.0.0.5", alert)
        self.assertIn("nas-01.local", alert)
        self.assertIn("6379", alert)
        self.assertIn("Redis expuesto sin autenticación", alert)
        summary = digest["messages"]["summary"]
        self.assertIn("Servicios más vistos", summary)
        self.assertIn("Puertos abiertos", summary)
        self.assertIn("Día:</b> 2026-12-29", summary)
        self.assertIn("web-01.local", summary)
        self.assertIn("10.0.0.5", summary)
        self.assertIn("nas-01.local", summary)
        self.assertIn("CVE-2022-0543", summary)
        self.assertIn("Hosts con más riesgo", summary)
        self.assertIn("MITRE ATT&amp;CK", summary)

    def test_simulation_without_baseline_always_flags_alert(self) -> None:
        digest = notify.build_digest("scan_base", baseline_id="", simulate_alert=True)
        self.assertTrue(digest["simulation"])
        self.assertTrue(digest["alert"])
        self.assertIn("SIMULACIÓN DE INFORME", digest["messages"]["summary"])
        self.assertIn("Simulación de alerta", digest["messages"]["alert"])
        self.assertTrue(any("simulación" in item["title"] for item in digest["changes"]["new_findings"]))
        self.assertTrue(any("simulación" in item["title"] for item in digest["changes"]["new_cves"]))
        self.assertIn("CVE-2021-41773", digest["messages"]["alert"])

    def test_preview_payload_contains_valid_png_and_html(self) -> None:
        digest = notify.build_digest("scan_new", simulate_alert=True)
        preview = notify.preview_payload(digest)
        png = base64.b64decode(preview["chart_b64"])
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        width, height = struct.unpack(">II", png[16:24])
        self.assertEqual((width, height), (880, 440))
        self.assertIn("data:image/png;base64,", preview["preview_html"])
        self.assertIn("Enviar simulación a Telegram", preview["preview_html"])
        self.assertIn("ALERTA ROJA", preview["preview_html"])

    def test_send_digest_order_with_fake_client(self) -> None:
        class FakeClient:
            def __init__(self) -> None:
                self.calls: list[tuple] = []

            def send_message(self, text, **kwargs):
                self.calls.append(("message", text))
                return {"message_id": len(self.calls)}

            def send_photo(self, png, caption="", **kwargs):
                self.calls.append(("photo", png[:8], caption))
                return {"message_id": len(self.calls)}

            def send_document(self, content, filename, caption="", **kwargs):
                self.calls.append(("document", filename, len(content)))
                return {"message_id": len(self.calls)}

        digest = notify.build_digest("scan_new", simulate_alert=True)
        client = FakeClient()
        result = notify.send_digest(digest, client=client, simulated=True)
        self.assertTrue(result["ok"])
        kinds = [call[0] for call in client.calls]
        self.assertEqual(kinds, ["message", "photo", "message", "document"])
        self.assertEqual(client.calls[1][1], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(client.calls[3][1], "informe_prueba.html")
        outbox = db.query("SELECT * FROM telegram_outbox ORDER BY id")
        self.assertEqual([row["kind"] for row in outbox], ["summary", "chart", "alert", "document_html"])
        self.assertTrue(all(row["ok"] for row in outbox))

    def test_new_cve_in_existing_finding_triggers_red_alert(self) -> None:
        _reset()
        _add_scan("base_cve", "10.0.0.0/24", "2026-12-28 10:00:00")
        _add_host("base_cve", "10.0.0.5", risk=30)
        _add_port("base_cve", "10.0.0.5", 443, "https", product="Apache httpd", version="2.4.49")
        _add_finding(
            "bc1", "base_cve", "10.0.0.5", "ALTO", "Apache httpd vulnerable",
            cves=["CVE-2024-0001"],
        )
        _add_scan("new_cve", "10.0.0.0/24", "2026-12-29 10:00:00")
        _add_host("new_cve", "10.0.0.5", risk=30)
        _add_port("new_cve", "10.0.0.5", 443, "https", product="Apache httpd", version="2.4.49")
        _add_finding(
            "nc1", "new_cve", "10.0.0.5", "ALTO", "Apache httpd vulnerable",
            cves=["CVE-2024-0001", "CVE-2024-9999"],
        )
        digest = notify.build_digest("new_cve")
        changes = digest["changes"]
        self.assertEqual(changes["new_findings"], [])
        self.assertEqual(changes["new_ports"], [])
        self.assertEqual([item["cve"] for item in changes["new_cves"]], ["CVE-2024-9999"])
        self.assertEqual(changes["new_cves"][0]["host"], "10.0.0.5")
        self.assertEqual(changes["new_cves"][0]["title"], "Apache httpd vulnerable")
        self.assertTrue(changes["has_alert"])
        self.assertTrue(digest["alert"])
        alert = digest["messages"]["alert"]
        self.assertIn("ALERTA ROJA", alert)
        self.assertIn("CVEs nuevas en servicios ya existentes", alert)
        self.assertIn("CVE-2024-9999", alert)
        self.assertIn("Apache httpd vulnerable", alert)

    def test_chart_handles_zero_counts(self) -> None:
        png = chart.severity_chart_png({}, subtitle="Riesgo 0/100")
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        handler = telegram.TelegramClient.__new__(telegram.TelegramClient)
        handler.token = "123:SecretToken"
        self.assertNotIn("SecretToken", handler._safe("error con 123:SecretToken"))


if __name__ == "__main__":
    unittest.main()
