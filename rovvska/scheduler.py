#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Planificador de escaneos programados y envío de informes por Telegram.

Un único hilo demonio revisa la agenda cada ``ROVSKA_SCHEDULE_POLL_SECONDS``.
Cuando una fila vence:

1. reclama el slot de forma atómica en SQLite (``last_slot``) para no repetirlo
   aunque el panel se reinicie o haya dos ticks solapados;
2. crea el escaneo en cola y lo entrega a ``JOBS``;
3. al terminar, construye el resumen, compara con el escaneo anterior del
   mismo objetivo y envía por Telegram el informe y, si hay servicios o fallos
   nuevos, la alerta roja.

Las funciones puras (``due_state``, ``tick``) se pueden probar sin arrancar el
hilo ni lanzar escaneos reales.
"""

from __future__ import annotations

import threading
import traceback
from datetime import datetime

from . import db, notify, report, scanner, schedules, telegram
from .config import SETTINGS, Settings
from .jobs import JOBS


_POLL_STOP = threading.Event()
_WAKE = threading.Event()
_THREAD: threading.Thread | None = None
_LOCK = threading.RLock()
_STATE: dict = {
    "running": False,
    "last_tick": "",
    "last_error": "",
    "started_at": "",
    "ticks": 0,
}


def _now_text() -> str:
    return db.utc_now()


def _scan_mode(profile: str, options: dict) -> str:
    config = scanner.PROFILES.get(profile, {})
    mode = config.get("nmap_profile", "quick")
    if mode == "quick":
        return f"top-ports-{int(options.get('top_ports', 1000))}"
    return str(mode)


def _claim_and_queue(row: dict, when: datetime, settings: Settings) -> dict | None:
    """Reclama el slot y crea el escaneo en una sola transacción.

    Devuelve ``None`` si otra ejecución ya lo reclamó o si la fila dejó de ser
    válida (deshabilitada, modificada, etc.).
    """

    slot = schedules.slot_key(when)
    now_text = _now_text()
    scan_id = db.new_id("scan")
    run_id = db.new_id("srun")
    options: dict = {}
    with db.tx() as conn:
        current = conn.execute(
            "SELECT * FROM schedules WHERE id=?", (row["id"],)
        ).fetchone()
        if current is None or not int(current["enabled"] or 0):
            return None
        if str(current["last_slot"] or "") == slot:
            return None
        if str(current["last_status"] or "") in {"queued", "running"}:
            return None
        conn.execute(
            "UPDATE schedules SET last_slot=?, last_run_at=?, last_status='queued', "
            "last_scan_id=?, last_error='', last_telegram_json='{}' WHERE id=?",
            (slot, now_text, scan_id, row["id"]),
        )
        conn.execute(
            "INSERT INTO schedule_runs (id, schedule_id, slot, scan_id, status, started_at) "
            "VALUES (?,?,?,?,?,?)",
            (run_id, row["id"], slot, scan_id, "queued", now_text),
        )
        conn.execute(
            "INSERT INTO scans (id, target, profile, mode, status, started_at, options_json, stats_json, created_by) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                scan_id,
                current["target"],
                current["profile"],
                _scan_mode(current["profile"], options),
                "queued",
                now_text,
                db.json_dumps(options),
                "{}",
                "schedule",
            ),
        )
    db.record_event(
        f"Agenda: lanzado escaneo {current['profile']} sobre {current['target']} "
        f"({schedules.action_label(current['action'])})",
        "start",
        scan_id=scan_id,
    )
    return {
        "scan_id": scan_id,
        "run_id": run_id,
        "schedule_id": str(row["id"]),
        "target": str(current["target"]),
        "profile": str(current["profile"]),
        "authorization": bool(current["authorization"]),
        "action": str(current["action"]),
        "telegram": bool(current["telegram"]),
    }


def _summarize_telegram(result: dict) -> dict:
    results = result.get("results") or []
    return {
        "ok": bool(result.get("ok")),
        "skipped": bool(result.get("skipped")),
        "reason": str(result.get("reason") or ""),
        "sent": sum(1 for item in results if item.get("ok")),
        "errors": list(result.get("errors") or [])[:8],
        "warnings": list(result.get("warnings") or [])[:8],
        "at": _now_text(),
    }


def _finalize_success(job: dict, digest: dict, send_result: dict, settings: Settings) -> None:
    telegram_info = _summarize_telegram(send_result)
    counts = digest.get("counts") or {}
    risk = digest.get("risk") or {}
    summary = {
        "scan_id": job["scan_id"],
        "target": digest.get("target", ""),
        "action_label": digest.get("action_label", ""),
        "risk": risk,
        "counts": counts,
        "hosts": digest.get("hosts_count", 0),
        "open_ports": digest.get("open_ports_count", 0),
        "findings": digest.get("findings_count", 0),
        "alert": bool(digest.get("alert")),
        "changes": {
            "new_findings": len((digest.get("changes") or {}).get("new_findings") or []),
            "new_ports": len((digest.get("changes") or {}).get("new_ports") or []),
            "new_hosts": len((digest.get("changes") or {}).get("new_hosts") or []),
            "changed_ports": len((digest.get("changes") or {}).get("changed_ports") or []),
            "new_cves": len((digest.get("changes") or {}).get("new_cves") or []),
        },
        "telegram": telegram_info,
    }
    now_text = _now_text()
    with db.tx() as conn:
        conn.execute(
            "UPDATE schedules SET last_status='done', last_scan_id=?, last_error='', "
            "last_telegram_json=? WHERE id=?",
            (job["scan_id"], db.json_dumps(telegram_info), job["schedule_id"]),
        )
        conn.execute(
            "UPDATE schedule_runs SET status='done', finished_at=?, summary_json=? WHERE id=?",
            (now_text, db.json_dumps(summary), job["run_id"]),
        )
    db.record_event(
        f"Agenda: informe de {digest.get('target', '')} listo · riesgo {risk.get('score', 0)}/100"
        + (" · ALERTA ROJA por cambios/CVEs nuevos" if digest.get("alert") else "")
        + (
            f" · Telegram {'enviado' if telegram_info.get('ok') else 'fallido/omitido'}"
            if job.get("telegram")
            else " · aviso Telegram desactivado"
        ),
        "warn" if digest.get("alert") else "done",
        scan_id=job["scan_id"],
    )


def _finalize_failure(job: dict, error: str, status: str = "error") -> None:
    now_text = _now_text()
    telegram_info: dict = {"ok": False, "skipped": True, "reason": "sin aviso"}
    if job.get("telegram") and status != "cancelled":
        try:
            notice = notify.send_error_notice(job["target"], error, schedule_id=job["schedule_id"])
            telegram_info = {
                "ok": bool(notice.get("ok")),
                "skipped": bool(notice.get("skipped")),
                "reason": str(notice.get("reason") or notice.get("error") or ""),
                "at": now_text,
            }
        except Exception as exc:  # noqa: BLE001 - nunca romper la finalización
            telegram_info = {"ok": False, "skipped": False, "reason": str(exc), "at": now_text}
    with db.tx() as conn:
        conn.execute(
            "UPDATE schedules SET last_status=?, last_error=?, last_telegram_json=? WHERE id=?",
            (status, error[:1000], db.json_dumps(telegram_info), job["schedule_id"]),
        )
        conn.execute(
            "UPDATE schedule_runs SET status=?, finished_at=?, error=?, summary_json=? WHERE id=?",
            (
                status,
                now_text,
                error[:1000],
                db.json_dumps({"telegram": telegram_info}),
                job["run_id"],
            ),
        )
    db.record_event(
        f"Agenda: escaneo {status} sobre {job['target']}: {error}",
        "warn" if status == "cancelled" else "error",
        scan_id=job["scan_id"],
    )


def execute_scheduled(
    job: dict,
    *,
    cancel_event: threading.Event | None = None,
    settings: Settings | None = None,
    scan_fn=None,
    send_fn=None,
) -> dict:
    """Ejecuta un escaneo programado y envía su informe.

    ``scan_fn`` y ``send_fn`` permiten inyectar dobles en los tests. El scan
    puede devolver el informe ya construido; si no, se vuelve a cargar con
    ``report.build``.
    """

    settings = settings or SETTINGS
    scan_fn = scan_fn or scanner.run_scan
    send_fn = send_fn or notify.send_digest
    try:
        data = scan_fn(
            job["target"],
            job["profile"],
            {},
            job["authorization"],
            scan_id=job["scan_id"],
            cancel_event=cancel_event,
            settings=settings,
        )
        if not isinstance(data, dict) or not data.get("scan_id"):
            scan = db.query_one("SELECT status, error FROM scans WHERE id=?", (job["scan_id"],))
            if scan and scan.get("status") != "done":
                raise RuntimeError(str((scan or {}).get("error") or "el escaneo no terminó correctamente"))
        schedule_info = {
            "id": job["schedule_id"],
            "action": job["action"],
            "action_label": schedules.action_label(job["action"]),
        }
        digest = notify.build_digest(job["scan_id"], schedule=schedule_info)
        if job.get("telegram"):
            send_result = send_fn(digest, schedule_id=job["schedule_id"])
        else:
            send_result = {"ok": True, "skipped": True, "reason": "aviso Telegram desactivado en la fila"}
        _finalize_success(job, digest, send_result, settings)
        return digest
    except Exception as exc:  # noqa: BLE001
        cancelled = bool(cancel_event is not None and cancel_event.is_set())
        _finalize_failure(job, str(exc), "cancelled" if cancelled else "error")
        raise


def _submit_job(job: dict, settings: Settings) -> None:
    JOBS.submit(
        job["scan_id"],
        "scan",
        execute_scheduled,
        job,
        target=job["target"],
        settings=settings,
    )


def _mark_missed(row: dict, when: datetime) -> None:
    slot = schedules.slot_key(when)
    now_text = _now_text()
    message = (
        f"Ventana vencida: estaba programada para {when:%d/%m/%Y %H:%M} y el panel "
        "no estaba activo o estaba ocupado."
    )
    with db.tx() as conn:
        conn.execute(
            "UPDATE schedules SET last_slot=?, last_status='missed', last_error=? WHERE id=?",
            (slot, message[:1000], row["id"]),
        )
        conn.execute(
            "INSERT INTO schedule_runs (id, schedule_id, slot, status, started_at, finished_at, error) "
            "VALUES (?,?,?,?,?,?,?)",
            (db.new_id("srun"), row["id"], slot, "missed", now_text, now_text, message[:1000]),
        )
    db.record_event(
        f"Agenda: {row.get('target', '')} omitida ({message})",
        "warn",
    )


def tick(
    now: datetime | None = None,
    *,
    submit=None,
    settings: Settings | None = None,
) -> dict:
    """Revisa la agenda una vez. Devuelve el resumen de lo ocurrido."""

    settings = settings or SETTINGS
    now = now or datetime.now()
    submit = submit or (lambda job: _submit_job(job, settings))
    result = {"at": now.strftime("%Y-%m-%d %H:%M:%S"), "queued": [], "missed": [], "errors": []}
    with _LOCK:
        _STATE["ticks"] = int(_STATE.get("ticks", 0)) + 1
        _STATE["last_tick"] = result["at"]
        _STATE["last_error"] = ""
        try:
            rows = schedules.raw_schedules()
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(str(exc))
            _STATE["last_error"] = str(exc)
            return result
        for row in rows:
            try:
                state = schedules.due_state(row, now, settings.schedule_grace_minutes)
                if state not in {"missed", "due"}:
                    continue
                when = schedules.latest_occurrence(row, now)
                if when is None:
                    when = schedules.scheduled_datetime(row)
                if state == "missed":
                    _mark_missed(row, when)
                    result["missed"].append(row["id"])
                    continue
                job = _claim_and_queue(row, when, settings)
                if not job:
                    continue
                try:
                    submit(job)
                except Exception as exc:  # noqa: BLE001 - devolver la fila a estado fallido
                    _finalize_failure(job, f"no se pudo encolar: {exc}", "error")
                    result["errors"].append(str(exc))
                    continue
                result["queued"].append(job["scan_id"])
            except Exception as exc:  # noqa: BLE001 - una fila no bloquea al resto
                result["errors"].append(f"{row.get('id', '')}: {exc}")
                _STATE["last_error"] = str(exc)
                db.record_event(
                    f"Agenda: error al procesar fila {row.get('id', '')}: {exc}",
                    "error",
                )
    return result


def _reconcile_active() -> int:
    """Marca como interrumpidas las filas que quedaron activas tras un reinicio.

    Si el escaneo ya terminó, conserva el estado ``done`` y evita relanzarlo;
    si no, deja la fila en ``error`` para que el operador la reprograme.
    """

    changed = 0
    with db.tx() as conn:
        rows = conn.execute(
            "SELECT id, last_status, last_scan_id FROM schedules "
            "WHERE last_status IN ('queued','running')"
        ).fetchall()
        for row in rows:
            scan = conn.execute(
                "SELECT status FROM scans WHERE id=?", (row["last_scan_id"],)
            ).fetchone()
            scan_status = str(scan["status"] or "") if scan else ""
            if scan_status in {"done", "cancelled", "error"}:
                final = scan_status
                error = "" if final == "done" else f"escaneo {final} antes del reinicio"
            else:
                final = "error"
                error = "interrumpido por reinicio del panel"
                if row["last_scan_id"]:
                    conn.execute(
                        "UPDATE scans SET status='error', finished_at=?, error=? "
                        "WHERE id=? AND status IN ('queued','running')",
                        (_now_text(), error, row["last_scan_id"]),
                    )
            conn.execute(
                "UPDATE schedules SET last_status=?, last_error=? WHERE id=?",
                (final, error, row["id"]),
            )
            conn.execute(
                "UPDATE schedule_runs SET status=?, error=?, finished_at=? "
                "WHERE schedule_id=? AND status IN ('queued','running')",
                (final, error, _now_text(), row["id"]),
            )
            changed += 1
    return changed


def _loop() -> None:
    _STATE["running"] = True
    _STATE["started_at"] = _now_text()
    try:
        _reconcile_active()
    except Exception as exc:  # noqa: BLE001
        _STATE["last_error"] = f"reconcile: {exc}"
    while not _POLL_STOP.is_set():
        try:
            tick()
        except Exception as exc:  # noqa: BLE001 - el hilo nunca debe morir
            _STATE["last_error"] = str(exc)
            db.record_event(f"Agenda: fallo del planificador: {exc}\n{traceback.format_exc()[-800:]}", "error")
        _WAKE.wait(max(2, int(SETTINGS.schedule_poll)))
        _WAKE.clear()
    _STATE["running"] = False


def start() -> bool:
    """Arranca el hilo planificador si la agenda está habilitada."""

    global _THREAD
    if not SETTINGS.schedule_enabled:
        return False
    with _LOCK:
        if _THREAD is not None and _THREAD.is_alive():
            return False
        _POLL_STOP.clear()
        _WAKE.clear()
        _THREAD = threading.Thread(target=_loop, name="rovska-scheduler", daemon=True)
        _THREAD.start()
        return True


def stop() -> None:
    _POLL_STOP.set()
    _WAKE.set()
    thread = _THREAD
    if thread is not None and thread.is_alive():
        thread.join(timeout=3)


def wake() -> None:
    """Fuerza una revisión inmediata de la agenda."""

    _WAKE.set()


def status() -> dict:
    payload = dict(_STATE)
    payload["enabled"] = bool(SETTINGS.schedule_enabled)
    payload["poll_seconds"] = int(SETTINGS.schedule_poll)
    payload["thread_alive"] = bool(_THREAD is not None and _THREAD.is_alive())
    return payload
