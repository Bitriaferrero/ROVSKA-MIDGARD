#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cliente mínimo de la Bot API de Telegram (solo biblioteca estándar).

El token nunca se guarda en la base de datos ni se devuelve al navegador: se
lee de ``ROVSKA_TELEGRAM_BOT_TOKEN`` (o ``TELEGRAM_BOT_TOKEN``) y se usa solo
en las peticiones HTTPS a ``api.telegram.org``. Para enviar imágenes y
documentos se construye un ``multipart/form-data`` con ``urllib``.
"""

from __future__ import annotations

import json
import mimetypes
import uuid
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import db
from .config import SETTINGS


class TelegramError(RuntimeError):
    """Error de configuración o de la Bot API de Telegram."""


def _mask_chat(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) <= 4:
        return "…" + text[-1:]
    return "…" + text[-4:]


def config_status() -> dict:
    """Estado público de Telegram, sin exponer el token ni el chat completo."""

    enabled = bool(SETTINGS.telegram_enabled)
    token = bool(str(SETTINGS.telegram_bot_token or "").strip())
    chat = bool(str(SETTINGS.telegram_chat_id or "").strip())
    configured = enabled and token and chat
    if configured:
        reason = ""
    elif not enabled:
        reason = "Telegram está desactivado (ROVSKA_TELEGRAM_ENABLED=0)"
    elif not token and not chat:
        reason = "Falta el token del bot y el chat ID en .env"
    elif not token:
        reason = "Falta ROVSKA_TELEGRAM_BOT_TOKEN en .env"
    else:
        reason = "Falta ROVSKA_TELEGRAM_CHAT_ID en .env"
    return {
        "enabled": enabled,
        "configured": bool(configured),
        "token_configured": token,
        "chat_configured": chat,
        "chat_hint": _mask_chat(SETTINGS.telegram_chat_id) if chat else "",
        "send_pdf": bool(SETTINGS.telegram_send_pdf),
        "reason": reason,
    }


class TelegramClient:
    def __init__(
        self,
        token: str,
        chat_id: str,
        api_base: str | None = None,
        timeout: int | None = None,
    ):
        self.token = str(token or "").strip()
        self.chat_id = str(chat_id or "").strip()
        self.api_base = str(api_base or SETTINGS.telegram_api or "https://api.telegram.org").rstrip("/")
        self.timeout = int(timeout or SETTINGS.telegram_timeout or 20)
        if not self.token:
            raise TelegramError("falta el token del bot de Telegram")
        if not self.chat_id:
            raise TelegramError("falta el chat ID de Telegram")

    def _url(self, method: str) -> str:
        return f"{self.api_base}/bot{self.token}/{method}"

    def _safe(self, value: object) -> str:
        text = str(value or "")
        if self.token:
            text = text.replace(self.token, "***")
        return text

    def _open(self, request: urllib.request.Request) -> dict:
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raw = ""
            try:
                raw = exc.read().decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass
            description = f"HTTP {exc.code}"
            try:
                payload = json.loads(raw)
                if isinstance(payload, dict) and payload.get("description"):
                    description = f"HTTP {exc.code}: {payload['description']}"
            except (TypeError, json.JSONDecodeError):
                if raw:
                    description = f"HTTP {exc.code}: {raw[:300]}"
            raise TelegramError(self._safe(description)) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TelegramError(self._safe(f"sin conexión con Telegram: {exc}")) from exc
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TelegramError("respuesta no válida de Telegram") from exc
        if not isinstance(payload, dict):
            raise TelegramError("respuesta inesperada de Telegram")
        if not payload.get("ok"):
            raise TelegramError(self._safe(payload.get("description") or "Telegram rechazó la petición"))
        return payload

    def call_json(self, method: str, payload: dict[str, Any] | None = None) -> dict:
        data = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self._url(method),
            data=data,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        return self._open(request)

    def call_multipart(
        self,
        method: str,
        fields: dict[str, str],
        files: list[tuple[str, str, str, bytes]],
    ) -> dict:
        boundary = "----rovska" + uuid.uuid4().hex
        body = bytearray()
        for name, value in fields.items():
            body.extend(f"--{boundary}\r\n".encode("utf-8"))
            body.extend(
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8")
            )
            body.extend(str(value).encode("utf-8"))
            body.extend(b"\r\n")
        for name, filename, content_type, content in files:
            safe_name = Path(filename).name or "archivo"
            body.extend(f"--{boundary}\r\n".encode("utf-8"))
            body.extend(
                (
                    f'Content-Disposition: form-data; name="{name}"; '
                    f'filename="{safe_name}"\r\n'
                ).encode("utf-8")
            )
            body.extend(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
            body.extend(content)
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode("utf-8"))
        request = urllib.request.Request(
            self._url(method),
            data=bytes(body),
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        return self._open(request)

    def get_me(self) -> dict:
        return self.call_json("getMe").get("result") or {}

    def get_updates(self, offset: int = 0, limit: int = 20) -> list[dict]:
        payload = {"timeout": 0, "limit": limit, "allowed_updates": ["message"]}
        if offset:
            payload["offset"] = offset
        result = self.call_json("getUpdates", payload).get("result") or []
        return result if isinstance(result, list) else []

    def send_message(
        self,
        text: str,
        *,
        parse_mode: str = "HTML",
        disable_web_page_preview: bool = True,
    ) -> dict:
        payload: dict[str, Any] = {
            "chat_id": self.chat_id,
            "text": str(text),
            "disable_web_page_preview": bool(disable_web_page_preview),
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        return self.call_json("sendMessage", payload).get("result") or {}

    def send_photo(
        self,
        png: bytes,
        caption: str = "",
        *,
        filename: str = "severidad.png",
        parse_mode: str = "HTML",
    ) -> dict:
        fields = {"chat_id": self.chat_id}
        if caption:
            fields["caption"] = caption
            if parse_mode:
                fields["parse_mode"] = parse_mode
        return self.call_multipart(
            "sendPhoto",
            fields,
            [("photo", filename, "image/png", png)],
        ).get("result") or {}

    def send_document(
        self,
        content: bytes,
        filename: str,
        caption: str = "",
        *,
        parse_mode: str = "HTML",
    ) -> dict:
        fields = {"chat_id": self.chat_id}
        if caption:
            fields["caption"] = caption
            if parse_mode:
                fields["parse_mode"] = parse_mode
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        return self.call_multipart(
            "sendDocument",
            fields,
            [("document", filename, content_type, content)],
        ).get("result") or {}


def make_client() -> TelegramClient | None:
    if not config_status().get("configured"):
        return None
    return TelegramClient(SETTINGS.telegram_bot_token, SETTINGS.telegram_chat_id)


def record_outbox(
    kind: str,
    ok: bool,
    *,
    scan_id: str = "",
    schedule_id: str = "",
    error: str = "",
    payload: dict | None = None,
) -> None:
    """Registra cada envío en ``telegram_outbox`` sin guardar secretos."""

    safe_payload = dict(payload or {})
    for key in ("token", "bot_token", "authorization"):
        safe_payload.pop(key, None)
    try:
        db.execute(
            "INSERT INTO telegram_outbox (scan_id, schedule_id, kind, ok, error, payload_json, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                scan_id,
                schedule_id,
                kind,
                1 if ok else 0,
                str(error or "")[:1000],
                db.json_dumps(safe_payload),
                db.utc_now(),
            ),
        )
    except Exception:  # noqa: BLE001 - el registro nunca debe romper el envío
        pass


def send_test_message(client: TelegramClient | None = None) -> dict:
    """Envía un mensaje corto para validar token, chat y conectividad."""

    client = client or make_client()
    if client is None:
        status = config_status()
        raise TelegramError(status.get("reason") or "Telegram no configurado")
    text = (
        "✅ <b>ROVSKA · prueba de Telegram</b>\n"
        "La agenda de escaneos podrá enviar aquí los informes y las alertas rojas "
        "cuando detecte servicios o hallazgos nuevos."
    )
    try:
        result = client.send_message(text)
    except TelegramError as exc:
        record_outbox("test", False, error=str(exc))
        raise
    record_outbox(
        "test",
        True,
        payload={"message_id": result.get("message_id", "")},
    )
    return {
        "ok": True,
        "message_id": result.get("message_id", ""),
        "chat_hint": _mask_chat(client.chat_id),
    }
