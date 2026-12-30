#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Agenda de escaneos programados: acciones, validación y CRUD SQLite.

La agenda admite como máximo seis filas. Cada fila guarda objetivo, hora
local, acción de la lista aprobada y recurrencia: ``once`` ("Una vez", que se
lanza cada día a esa hora mientras siga guardada) o ``weekly`` ("Semanal", que
se lanza solo los días de la semana marcados). El estado de la última ejecución
y del envío por Telegram se conserva en la propia fila.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from . import db, telegram
from .config import SETTINGS, Settings
from .scope import ScopeError, check_target


MAX_ROWS = 6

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
    {"id": "weekly", "label": "Semanal"},
]
RECURRENCE_MAP = {item["id"]: item for item in RECURRENCES}

WEEKDAYS: list[dict[str, Any]] = [
    {"id": 1, "letter": "L", "short": "Lun", "label": "Lunes"},
    {"id": 2, "letter": "M", "short": "Mar", "label": "Martes"},
    {"id": 3, "letter": "X", "short": "Mié", "label": "Miércoles"},
    {"id": 4, "letter": "J", "short": "Jue", "label": "Jueves"},
    {"id": 5, "letter": "V", "short": "Vie", "label": "Viernes"},
    {"id": 6, "letter": "S", "short": "Sáb", "label": "Sábado"},
    {"id": 7, "letter": "D", "short": "Dom", "label": "Domingo"},
]
WEEKDAY_MAP = {item["id"]: item for item in WEEKDAYS}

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


def parse_weekdays(value: Any) -> list[int]:
    """Normaliza los días de la semana (1=lunes ... 7=domingo)."""

    if value is None or value == "":
        return []
    if isinstance(value, str):
        parts: list[Any] = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple, set)):
        parts = list(value)
    else:
        raise ValueError("los días de la semana no tienen un formato válido")
    result: set[int] = set()
    for item in parts:
        if isinstance(item, bool):
            raise ValueError("día de la semana no válido")
        try:
            number = int(str(item).strip())
        except (TypeError, ValueError) as exc:
            raise ValueError("día de la semana no válido") from exc
        if number < 1 or number > 7:
            raise ValueError("el día de la semana debe estar entre 1 (lunes) y 7 (domingo)")
        result.add(number)
    return sorted(result)


def weekdays_label(weekdays: list[int]) -> str:
    return ", ".join(
        WEEKDAY_MAP[day]["short"] for day in weekdays if day in WEEKDAY_MAP
    )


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


def slot_key(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M")


def _anchor_datetime(row: dict) -> datetime | None:
    text = str(row.get("created_at") or "").strip()
    if not text:
        return None
    try:
        return datetime.strptime(text[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        try:
            return datetime.fromisoformat(text)
        except ValueError:
            return None


def _scheduled_time(row: dict) -> tuple[int, int]:
    hour = int(row.get("hour") or 0)
    minute = int(row.get("minute") or 0)
    return hour, minute


def _occurrence_on(day, hour: int, minute: int) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute)


def latest_occurrence(row: dict, now: datetime) -> datetime | None:
    """Última ocurrencia programada igual o anterior a ``now`` (o ``None``)."""

    hour, minute = _scheduled_time(row)
    anchor = _anchor_datetime(row)
    recurrence = _recurrence(row)
    if recurrence == "weekly":
        try:
            days = set(parse_weekdays(row.get("weekdays")))
        except ValueError:
            return None
        if not days:
            return None
        for offset in range(0, 8):
            day = now.date() - timedelta(days=offset)
            if day.isoweekday() not in days:
                continue
            candidate = _occurrence_on(day, hour, minute)
            if candidate > now:
                continue
            if anchor is not None and candidate < anchor:
                return None
            return candidate
        return None
    candidate = _occurrence_on(now.date(), hour, minute)
    if candidate > now:
        candidate -= timedelta(days=1)
    if anchor is not None and candidate < anchor:
        return None
    return candidate


def next_occurrence(row: dict, now: datetime) -> datetime | None:
    """Próxima ocurrencia estrictamente posterior a ``now`` (o ``None``)."""

    hour, minute = _scheduled_time(row)
    anchor = _anchor_datetime(row)
    recurrence = _recurrence(row)
    if recurrence == "weekly":
        try:
            days = set(parse_weekdays(row.get("weekdays")))
        except ValueError:
            return None
        if not days:
            return None
        for offset in range(0, 8):
            day = now.date() + timedelta(days=offset)
            if day.isoweekday() not in days:
                continue
            candidate = _occurrence_on(day, hour, minute)
            if candidate <= now:
                continue
            if anchor is not None and candidate < anchor:
                continue
            return candidate
        return None
    candidate = _occurrence_on(now.date(), hour, minute)
    if candidate <= now:
        candidate += timedelta(days=1)
    if anchor is not None and candidate < anchor:
        candidate = anchor
    return candidate


def due_state(row: dict, now: datetime, grace_minutes: int = 15) -> str:
    """Clasifica una fila: ``inactive``, ``busy``, ``done``, ``not_due``, ``missed`` o ``due``."""

    if not _bool(row.get("enabled"), True):
        return "inactive"
    status = str(row.get("last_status") or "")
    if status in {"queued", "running"}:
        return "busy"
    occurrence = latest_occurrence(row, now)
    if occurrence is None:
        return "not_due"
    slot = slot_key(occurrence)
    if str(row.get("last_slot") or "") == slot:
        return "done"
    if now > occurrence + timedelta(minutes=max(1, int(grace_minutes))):
        return "missed"
    return "due"


def _public_row(row: dict) -> dict:
    status = str(row.get("last_status") or "")
    action = str(row.get("action") or "")
    recurrence = _recurrence(row)
    try:
        days = parse_weekdays(row.get("weekdays")) if recurrence == "weekly" else []
    except ValueError:
        days = []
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
        "weekdays": days,
        "weekdays_label": weekdays_label(days),
        "authorization": bool(row.get("authorization")),
        "enabled": bool(row.get("enabled", 1)),
        "telegram": bool(row.get("telegram", 1)),
        "created_at": row.get("created_at", ""),
        "updated_at": row.get("updated_at", ""),
        "scheduled_at": upcoming.strftime("%Y-%m-%d %H:%M:%S") if upcoming else "",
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
        "SELECT * FROM schedules ORDER BY hour, minute, created_at"
    )
    return [_public_row(row) for row in rows]


def raw_schedules() -> list[dict]:
    return db.query(
        "SELECT * FROM schedules ORDER BY hour, minute, created_at"
    )


def get_raw(schedule_id: str) -> dict | None:
    return db.query_one("SELECT * FROM schedules WHERE id=?", (schedule_id,))


def payload() -> dict:
    return {
        "server_now": db.utc_now(),
        "max_rows": MAX_ROWS,
        "actions": ACTIONS,
        "recurrences": RECURRENCES,
        "weekdays": WEEKDAYS,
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

    hour = _int(row.get("hour"), "la hora", 0, 23)
    minute = _int(row.get("minute", 0), "los minutos", 0, 59)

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

    if recurrence == "weekly":
        try:
            if row.get("weekdays") is not None:
                weekdays = parse_weekdays(row.get("weekdays"))
            elif current is not None:
                weekdays = parse_weekdays(current.get("weekdays"))
            else:
                weekdays = []
        except ValueError as exc:
            raise ValueError(f"fila {index}: {exc}") from exc
        if not weekdays:
            raise ValueError(
                f"fila {index}: marca al menos un día de la semana (lunes a domingo)"
            )
    else:
        weekdays = []

    authorization = (
        _bool(row.get("authorization"), global_authorization)
        if row.get("authorization") is not None
        else bool(global_authorization)
    )
    enabled = _bool(row.get("enabled"), True)
    notify_telegram = _bool(row.get("telegram"), True)

    core_changed = True
    if current is not None:
        try:
            current_weekdays = (
                parse_weekdays(current.get("weekdays"))
                if _recurrence(current) == "weekly"
                else []
            )
        except ValueError:
            current_weekdays = []
        core_changed = any(
            (
                str(current.get("target") or "") != target,
                int(current.get("hour") or 0) != hour,
                int(current.get("minute") or 0) != minute,
                str(current.get("action") or "") != action,
                str(current.get("profile") or "") != profile,
                _recurrence(current) != recurrence,
                current_weekdays != weekdays,
            )
        )
        if core_changed and str(current.get("last_status") or "") in {"queued", "running"}:
            raise ValueError(
                f"fila {index}: hay un escaneo en curso; espera antes de cambiar su programación"
            )

    decision = check_target(target, settings, authorization)
    if not decision.allowed:
        raise ScopeError(f"fila {index}: {decision.reason}")

    if current is not None:
        created_at = str(current.get("created_at") or now_text)
        if core_changed:
            created_at = now_text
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
        "day": 1,
        "month": 1,
        "year": now.year,
        "hour": hour,
        "minute": minute,
        "action": action,
        "profile": profile,
        "recurrence": recurrence,
        "weekdays": ",".join(str(day) for day in weekdays),
        "authorization": 1 if authorization else 0,
        "enabled": 1 if enabled else 0,
        "telegram": 1 if notify_telegram else 0,
        "created_at": created_at,
        "updated_at": now_text,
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
                "weekdays",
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
