#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Agenda de escaneos programados: acciones, validación y CRUD SQLite.

La agenda admite como máximo seis filas. Cada fila guarda objetivo, fecha
(día 1-31, mes, año), hora local, acción de la lista aprobada y recurrencia
(una vez, diaria, semanal o mensual). El estado de la última ejecución y del
envío por Telegram se conserva en la propia fila.
"""

from __future__ import annotations

import calendar
from datetime import datetime, timedelta
from typing import Any

from . import db, telegram
from .config import SETTINGS, Settings
from .scope import ScopeError, check_target


MAX_ROWS = 6
DAY_MAX = 31

ACTIONS: list[dict[str, str]] = [
    {
        "id": "quick",
        "label": "Rápido",
        "profile": "quick",
        "description": "Top-1000 + puertos curados, versiones, Vulners y sonda HTTP.",
    },
    {
        "id": "full",
        "label": "Completo",
        "profile": "full",
        "description": "Los 65535 puertos TCP con masscan + nmap.",
    },
    {
        "id": "web",
        "label": "Web",
        "profile": "web",
        "description": "WhatWeb, Nikto, Nuclei, testssl.sh y ffuf sobre servicios web.",
    },
    {
        "id": "infra",
        "label": "Infraestructura",
        "profile": "infra",
        "description": "SSH, SMB, LDAP, SNMP, DNS y servicios de gestión.",
    },
    {
        "id": "deep",
        "label": "Profundo",
        "profile": "deep",
        "description": "Cadena completa de auditoría, CVEs y exploits públicos.",
    },
]
ACTION_MAP = {item["id"]: item for item in ACTIONS}

RECURRENCES: list[dict[str, str]] = [
    {"id": "once", "label": "Una vez"},
    {"id": "daily", "label": "Diaria"},
    {"id": "weekly", "label": "Semanal"},
    {"id": "monthly", "label": "Mensual"},
]
RECURRENCE_MAP = {item["id"]: item for item in RECURRENCES}

STATUS_LABELS = {
    "": "Sin ejecutar",
    "queued": "En cola",
    "running": "En curso",
    "done": "Completado",
    "error": "Error",
    "cancelled": "Cancelado",
    "missed": "Omitida",
}


def action_label(action: str) -> str:
    item = ACTION_MAP.get(str(action or ""))
    return item["label"] if item else str(action or "")


def _recurrence(row: dict) -> str:
    value = str(row.get("recurrence") or "once").strip().lower()
    return value if value in RECURRENCE_MAP else "once"


def recurrence_label(recurrence: str) -> str:
    item = RECURRENCE_MAP.get(str(recurrence or "once").strip().lower())
    return item["label"] if item else "Una vez"


def _bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {"1", "true", "yes", "on", "si", "sí"}


def _int(value: Any, field: str, low: int, high: int) -> int:
    if value is None or value == "":
        raise ValueError(f"falta el campo {field}")
    if isinstance(value, bool):
        raise ValueError(f"{field} no es un número válido")
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} no es un número válido") from exc
    if number < low or number > high:
        raise ValueError(f"{field} debe estar entre {low} y {high}")
    return number


def scheduled_datetime(row: dict) -> datetime:
    return datetime(
        int(row["year"]),
        int(row["month"]),
        int(row["day"]),
        int(row["hour"]),
        int(row.get("minute", 0) or 0),
    )


def slot_key(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M")


def _monthly_occurrence(anchor: datetime, year: int, month: int) -> datetime:
    day = min(anchor.day, calendar.monthrange(year, month)[1])
    return anchor.replace(year=year, month=month, day=day)


def latest_occurrence(row: dict, now: datetime) -> datetime | None:
    """Última ocurrencia programada igual o anterior a ``now`` (o ``None``)."""

    try:
        anchor = scheduled_datetime(row)
    except (TypeError, ValueError):
        return None
    recurrence = _recurrence(row)
    if recurrence == "once":
        return anchor if anchor <= now else None
    if now < anchor:
        return None
    if recurrence == "daily":
        days = (now.date() - anchor.date()).days
        candidate = anchor + timedelta(days=days)
        if candidate > now:
            days -= 1
        return anchor + timedelta(days=max(0, days))
    if recurrence == "weekly":
        weeks = (now.date() - anchor.date()).days // 7
        candidate = anchor + timedelta(days=7 * weeks)
        if candidate > now:
            weeks -= 1
        if weeks < 0:
            return None
        return anchor + timedelta(days=7 * weeks)
    if recurrence == "monthly":
        year, month = now.year, now.month
        while (year, month) >= (anchor.year, anchor.month):
            candidate = _monthly_occurrence(anchor, year, month)
            if candidate <= now:
                return candidate
            if month == 1:
                year, month = year - 1, 12
            else:
                month -= 1
        return None
    return None


def next_occurrence(row: dict, now: datetime) -> datetime | None:
    """Próxima ocurrencia estrictamente posterior a ``now`` (o ``None``)."""

    try:
        anchor = scheduled_datetime(row)
    except (TypeError, ValueError):
        return None
    recurrence = _recurrence(row)
    if recurrence == "once":
        return anchor if anchor > now else None
    if now < anchor:
        return anchor
    if recurrence == "daily":
        days = (now.date() - anchor.date()).days
        candidate = anchor + timedelta(days=days)
        if candidate <= now:
            candidate += timedelta(days=1)
        return candidate
    if recurrence == "weekly":
        weeks = (now.date() - anchor.date()).days // 7
        candidate = anchor + timedelta(days=7 * weeks)
        while candidate <= now:
            candidate += timedelta(days=7)
        return candidate
    if recurrence == "monthly":
        year, month = max((anchor.year, anchor.month), (now.year, now.month))
        for _ in range(2400):
            candidate = _monthly_occurrence(anchor, year, month)
            if candidate > now:
                return candidate
            if month == 12:
                year, month = year + 1, 1
            else:
                month += 1
        return None
    return None


def due_state(row: dict, now: datetime, grace_minutes: int = 15) -> str:
    """Clasifica una fila: ``inactive``, ``busy``, ``done``, ``not_due``, ``missed`` o ``due``."""

    if not _bool(row.get("enabled"), True):
        return "inactive"
    status = str(row.get("last_status") or "")
    if status in {"queued", "running"}:
        return "busy"
    try:
        when = scheduled_datetime(row)
    except (TypeError, ValueError):
        return "inactive"
    occurrence = (
        latest_occurrence(row, now) if _recurrence(row) != "once" else when
    )
    if occurrence is None:
        return "not_due"
    slot = slot_key(occurrence)
    if str(row.get("last_slot") or "") == slot:
        return "done"
    if now < occurrence:
        return "not_due"
    if now > occurrence + timedelta(minutes=max(1, int(grace_minutes))):
        return "missed"
    return "due"


def _public_row(row: dict) -> dict:
    status = str(row.get("last_status") or "")
    action = str(row.get("action") or "")
    recurrence = _recurrence(row)
    telegram_info = db.json_loads(row.get("last_telegram_json"), {}) or {}
    upcoming = (
        next_occurrence(row, datetime.now())
        if _bool(row.get("enabled"), True)
        else None
    )
    return {
        "id": row.get("id", ""),
        "target": row.get("target", ""),
        "day": int(row.get("day") or 1),
        "month": int(row.get("month") or 1),
        "year": int(row.get("year") or 2000),
        "hour": int(row.get("hour") or 0),
        "minute": int(row.get("minute") or 0),
        "action": action,
        "action_label": action_label(action),
        "profile": row.get("profile", ""),
        "recurrence": recurrence,
        "recurrence_label": recurrence_label(recurrence),
        "authorization": bool(row.get("authorization")),
        "enabled": bool(row.get("enabled", 1)),
        "telegram": bool(row.get("telegram", 1)),
        "created_at": row.get("created_at", ""),
        "updated_at": row.get("updated_at", ""),
        "scheduled_at": (
            f"{int(row.get('year') or 0):04d}-{int(row.get('month') or 0):02d}-"
            f"{int(row.get('day') or 0):02d} {int(row.get('hour') or 0):02d}:"
            f"{int(row.get('minute') or 0):02d}:00"
        ),
        "next_run_at": upcoming.strftime("%Y-%m-%d %H:%M") if upcoming else "",
        "last_slot": row.get("last_slot", ""),
        "last_run_at": row.get("last_run_at", ""),
        "last_scan_id": row.get("last_scan_id", ""),
        "last_status": status,
        "last_status_label": STATUS_LABELS.get(status, status or "—"),
        "last_error": row.get("last_error", ""),
        "last_telegram": telegram_info if isinstance(telegram_info, dict) else {},
        "active": status in {"queued", "running"},
    }


def list_schedules() -> list[dict]:
    rows = db.query(
        "SELECT * FROM schedules ORDER BY year, month, day, hour, minute, created_at"
    )
    return [_public_row(row) for row in rows]


def raw_schedules() -> list[dict]:
    return db.query(
        "SELECT * FROM schedules ORDER BY year, month, day, hour, minute, created_at"
    )


def get_raw(schedule_id: str) -> dict | None:
    return db.query_one("SELECT * FROM schedules WHERE id=?", (schedule_id,))


def payload() -> dict:
    return {
        "server_now": db.utc_now(),
        "max_rows": MAX_ROWS,
        "day_max": DAY_MAX,
        "actions": ACTIONS,
        "recurrences": RECURRENCES,
        "schedules": list_schedules(),
        "telegram": telegram.config_status(),
    }


def _normalize_row(
    row: dict,
    index: int,
    *,
    global_authorization: bool,
    existing: dict[str, dict],
    now: datetime,
    now_text: str,
    settings: Settings,
) -> dict:
    rid = str(row.get("id") or "").strip()
    target = str(row.get("target") or "").strip()
    if not target:
        if rid and rid in existing:
            return {"delete": rid}
        if rid:
            raise ValueError(f"fila {index}: la programación ya no existe; recarga la agenda")
        return {}

    current = existing.get(rid) if rid else None
    if rid and current is None:
        raise ValueError(f"fila {index}: la programación ya no existe; recarga la agenda")

    day = _int(row.get("day"), "el día", 1, DAY_MAX)
    month = _int(row.get("month"), "el mes", 1, 12)
    year = _int(row.get("year"), "el año", 2020, 2100)
    hour = _int(row.get("hour"), "la hora", 0, 23)
    minute = _int(row.get("minute", 0), "los minutos", 0, 59)
    try:
        when = datetime(year, month, day, hour, minute)
    except ValueError as exc:
        raise ValueError(
            f"fila {index}: la fecha {day:02d}/{month:02d}/{year} no existe"
        ) from exc

    action = str(row.get("action") or "").strip()
    action_info = ACTION_MAP.get(action)
    if action_info is None:
        raise ValueError(f"fila {index}: acción no válida")
    profile = action_info["profile"]

    recurrence_raw = row.get("recurrence")
    if recurrence_raw in (None, ""):
        recurrence = _recurrence(current) if current is not None else "once"
    else:
        recurrence = str(recurrence_raw).strip().lower()
        if recurrence not in RECURRENCE_MAP:
            raise ValueError(f"fila {index}: recurrencia no válida")

    authorization = (
        _bool(row.get("authorization"), global_authorization)
        if row.get("authorization") is not None
        else bool(global_authorization)
    )
    enabled = _bool(row.get("enabled"), True)
    notify_telegram = _bool(row.get("telegram"), True)

    core_changed = True
    if current is not None:
        core_changed = any(
            (
                str(current.get("target") or "") != target,
                int(current.get("day") or 0) != day,
                int(current.get("month") or 0) != month,
                int(current.get("year") or 0) != year,
                int(current.get("hour") or 0) != hour,
                int(current.get("minute") or 0) != minute,
                str(current.get("action") or "") != action,
                str(current.get("profile") or "") != profile,
                _recurrence(current) != recurrence,
            )
        )
        if core_changed and str(current.get("last_status") or "") in {"queued", "running"}:
            raise ValueError(
                f"fila {index}: hay un escaneo en curso; espera antes de cambiar su programación"
            )

    if core_changed and when <= now:
        raise ValueError(
            f"fila {index}: la fecha y hora deben ser futuras "
            f"({when:%d/%m/%Y %H:%M})"
        )

    decision = check_target(target, settings, authorization)
    if not decision.allowed:
        raise ScopeError(f"fila {index}: {decision.reason}")

    if current is not None:
        created_at = str(current.get("created_at") or now_text)
        if core_changed:
            last = {
                "last_slot": "",
                "last_run_at": "",
                "last_scan_id": "",
                "last_status": "",
                "last_error": "",
                "last_telegram_json": "{}",
            }
        else:
            last = {
                "last_slot": current.get("last_slot", ""),
                "last_run_at": current.get("last_run_at", ""),
                "last_scan_id": current.get("last_scan_id", ""),
                "last_status": current.get("last_status", ""),
                "last_error": current.get("last_error", ""),
                "last_telegram_json": current.get("last_telegram_json", "{}") or "{}",
            }
        schedule_id = str(current["id"])
    else:
        created_at = now_text
        schedule_id = db.new_id("sch")
        last = {
            "last_slot": "",
            "last_run_at": "",
            "last_scan_id": "",
            "last_status": "",
            "last_error": "",
            "last_telegram_json": "{}",
        }

    return {
        "id": schedule_id,
        "target": target,
        "day": day,
        "month": month,
        "year": year,
        "hour": hour,
        "minute": minute,
        "action": action,
        "profile": profile,
        "recurrence": recurrence,
        "authorization": 1 if authorization else 0,
        "enabled": 1 if enabled else 0,
        "telegram": 1 if notify_telegram else 0,
        "created_at": created_at,
        "updated_at": now_text,
        "when": when,
        **last,
    }


def save_schedules(
    rows: list[dict],
    *,
    authorization: bool = False,
    settings: Settings | None = None,
) -> list[dict]:
    """Valida y guarda la agenda completa (máximo 6 filas).

    Las filas con objetivo vacío no se guardan; si traen ``id`` eliminan esa
    programación. Si una fila existente no aparece en ``rows`` también se
    elimina. Cualquier error de validación deja la agenda intacta.
    """

    if not isinstance(rows, list):
        raise ValueError("las filas de la agenda deben ser una lista")
    if len(rows) > MAX_ROWS:
        raise ValueError(f"la agenda admite como máximo {MAX_ROWS} filas")
    settings = settings or SETTINGS
    now = datetime.now()
    now_text = db.utc_now()
    existing = {row["id"]: row for row in raw_schedules()}

    normalized: list[dict] = []
    saved_ids: set[str] = set()
    delete_ids: set[str] = set()
    seen_ids: set[str] = set()

    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f"fila {index}: formato no válido")
        rid = str(row.get("id") or "").strip()
        if rid:
            if rid in seen_ids:
                raise ValueError(f"fila {index}: programación duplicada")
            seen_ids.add(rid)
        item = _normalize_row(
            row,
            index,
            global_authorization=bool(authorization),
            existing=existing,
            now=now,
            now_text=now_text,
            settings=settings,
        )
        if not item:
            continue
        if "delete" in item:
            delete_ids.add(item["delete"])
            continue
        if item["id"] in saved_ids:
            raise ValueError(f"fila {index}: programación duplicada")
        saved_ids.add(item["id"])
        normalized.append(item)

    for rid in existing:
        if rid not in saved_ids:
            delete_ids.add(rid)
    if len(saved_ids) > MAX_ROWS:
        raise ValueError(f"la agenda admite como máximo {MAX_ROWS} filas")
    for rid in delete_ids:
        current = existing.get(rid)
        if current and str(current.get("last_status") or "") in {"queued", "running"}:
            raise ValueError("no se puede eliminar una programación con un escaneo en curso")

    with db.tx() as conn:
        for rid in delete_ids:
            conn.execute("DELETE FROM schedule_runs WHERE schedule_id=?", (rid,))
            conn.execute("DELETE FROM schedules WHERE id=?", (rid,))
        for item in normalized:
            item = dict(item)
            item.pop("when", None)
            columns = (
                "id",
                "target",
                "day",
                "month",
                "year",
                "hour",
                "minute",
                "action",
                "profile",
                "recurrence",
                "authorization",
                "enabled",
                "telegram",
                "created_at",
                "updated_at",
                "last_slot",
                "last_run_at",
                "last_scan_id",
                "last_status",
                "last_error",
                "last_telegram_json",
            )
            values = tuple(item.get(column) for column in columns)
            conn.execute(
                f"INSERT INTO schedules ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)}) "
                "ON CONFLICT(id) DO UPDATE SET "
                + ", ".join(f"{column}=excluded.{column}" for column in columns if column != "id"),
                values,
            )
    return list_schedules()


def delete_schedule(schedule_id: str) -> None:
    current = get_raw(schedule_id)
    if current is None:
        raise KeyError(f"programación no encontrada: {schedule_id}")
    if str(current.get("last_status") or "") in {"queued", "running"}:
        raise ValueError("hay un escaneo en curso para esta programación")
    with db.tx() as conn:
        conn.execute("DELETE FROM schedule_runs WHERE schedule_id=?", (schedule_id,))
        conn.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))
