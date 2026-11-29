#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Terminal interactivo dentro del contenedor Kali.

El panel usa solo la biblioteca estándar, así que el transporte es SSE para la
salida y POST para la entrada. Cada sesión tiene su propio token efímero y no
se guarda ninguna transcripción en disco: el buffer vive solo en memoria y se
descarta al cerrar la sesión.
"""

from __future__ import annotations

import codecs
import fcntl
import os
import pty
import queue
import secrets
import shutil
import signal
import struct
import subprocess
import termios
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .config import SETTINGS


MAX_SESSIONS = 4
MAX_BUFFER = 200_000
MAX_INPUT = 65_536
MAX_SUBSCRIBERS = 4
IDLE_TIMEOUT = 30 * 60
SESSION_PREFIX = "trm_"

TERMINAL_SHELL = "bash"
TERMINAL_CWD = "/data"
MARKER_ENV = "ROVSKA_TERMINAL_SESSION"

# Colores de `ls` por plantilla. El contenedor usa dircolors (di=01;34, azul)
# y su .bashrc lo vuelve a aplicar, así que la sesión arranca con un rcfile
# efímero que lo carga y añade estas entradas al final: en LS_COLORS gana la
# última coincidencia. Solo se aceptan valores de esta tabla.
LS_COLORS_THEMES = {
    # Verde fósforo para directorios y fondo verde para 777.
    "matrix": "di=01;32:ow=30;42",
    # Ámbar de Gruvbox.
    "gruvbox": "di=01;33:ow=30;43",
}

BOOTSTRAP_RC = "ROVSKA_TERMINAL_RC"
BOOTSTRAP_RC_FILE = "ROVSKA_TERMINAL_RC_FILE"

# Plantillas que entiende el frontend. El tema solo se guarda si está en esta
# lista: así la API nunca devuelve texto libre del cliente.
KNOWN_THEMES = (
    "default",
    "matrix",
    "nord",
    "dracula",
    "solarized-light",
    "gruvbox",
    "tokyo-night",
    "catppuccin",
)


class TerminalError(RuntimeError):
    """El terminal no se puede abrir o la sesión ya no es válida."""


class TerminalAuthError(TerminalError):
    """El token de la sesión no coincide."""


class TerminalNotFound(TerminalError):
    """La sesión no existe o ya se cerró."""


def ls_colors_for(theme: str | None) -> str:
    """Entradas de LS_COLORS para una plantilla, o cadena vacía."""

    return LS_COLORS_THEMES.get(normalize_theme(theme), "")


def normalize_theme(theme: str | None) -> str:
    """Devuelve la plantilla si es conocida; si no, cadena vacía."""

    value = (theme or "").strip().lower()
    return value if value in KNOWN_THEMES else ""


def _session_bootstrap(ls_colors: str) -> str:
    """Contenido del rcfile efímero que sobrevive al ``.bashrc`` del contenedor."""

    return (
        "source /root/.bashrc\n"
        'export LS_COLORS="$LS_COLORS:' + ls_colors + '"\n'
        f'rm -f -- "${BOOTSTRAP_RC_FILE}"\n'
        f"unset {BOOTSTRAP_RC} {BOOTSTRAP_RC_FILE}\n"
    )


def docker_command(
    container: str | None = None,
    session_id: str = "",
    ls_colors: str = "",
) -> list[str]:
    """Comando fijo para abrir un shell dentro del contenedor Kali.

    No se acepta ningún dato del cliente: el contenedor sale de la
    configuración del panel y el comando es siempre el mismo. Cada sesión
    lleva una marca en el entorno para poder cerrar sus procesos en el
    contenedor aunque el cliente ``docker exec`` muera de golpe. Si la
    plantilla aporta colores de ``ls``, se prepara un rcfile temporal dentro
    del contenedor (en su tmpfs) que se borra al cargarse.
    """

    argv = [
        "docker",
        "exec",
        "-i",
        "-t",
        "-w",
        TERMINAL_CWD,
        "-e",
        "TERM=xterm-256color",
        "-e",
        "LANG=C.UTF-8",
        "-e",
        "HISTFILE=/dev/null",
        "-e",
        "HISTSIZE=0",
    ]
    if session_id:
        argv += ["-e", f"{MARKER_ENV}={session_id}"]
    target = container or SETTINGS.container
    if not ls_colors:
        return argv + [target, TERMINAL_SHELL]

    rc_path = f"/tmp/.rovska-term-{session_id or 'x'}"
    argv += [
        "-e",
        f"{BOOTSTRAP_RC}={_session_bootstrap(ls_colors)}",
        "-e",
        f"{BOOTSTRAP_RC_FILE}={rc_path}",
        target,
        TERMINAL_SHELL,
        "-c",
        f'printf %s "${BOOTSTRAP_RC}" > "${BOOTSTRAP_RC_FILE}" '
        f'&& exec {TERMINAL_SHELL} --rcfile "${BOOTSTRAP_RC_FILE}"',
    ]
    return argv


def _kill_container_processes(container: str, session_id: str) -> None:
    """Termina en el contenedor los procesos marcados con esta sesión.

    Matar el cliente ``docker exec`` no siempre cierra el PTY del contenedor:
    el shell puede quedar huérfano. La marca de entorno se hereda por los
    hijos, así que este barrido deja la sesión limpia sin tocar el resto del
    contenedor.
    """

    script = (
        f"target='{session_id}'\n"
        'pids=""\n'
        "for p in /proc/[0-9]*; do\n"
        '  [ -r "$p/environ" ] || continue\n'
        f'  tr "\\0" "\\n" < "$p/environ" 2>/dev/null | grep -qx "{MARKER_ENV}=$target" '
        '&& pids="$pids ${p#/proc/}"\n'
        "done\n"
        '[ -n "$pids" ] && kill -TERM $pids 2>/dev/null\n'
        "sleep 0.3\n"
        '[ -n "$pids" ] && kill -KILL $pids 2>/dev/null\n'
        "exit 0\n"
    )
    try:
        subprocess.run(
            ["docker", "exec", container, "sh", "-c", script],
            capture_output=True,
            text=True,
            timeout=6,
        )
    except (OSError, subprocess.SubprocessError):
        pass



def _set_winsize(fd: int, rows: int, cols: int) -> None:
    try:
        fcntl.ioctl(
            fd,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", int(rows), int(cols), 0, 0),
        )
    except OSError:
        pass


@dataclass
class TerminalSession:
    id: str
    token: str
    process: subprocess.Popen
    master_fd: int
    created_at: float = field(default_factory=time.time)
    touched_at: float = field(default_factory=time.time)
    buffer: str = ""
    subscribers: list[queue.Queue] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    exit_code: int | None = None
    reader: threading.Thread | None = None
    container: str = ""
    theme: str = ""
    decoder: Any = field(
        default_factory=lambda: codecs.getincrementaldecoder("utf-8")("replace")
    )

    @property
    def alive(self) -> bool:
        return not self.closed and self.process.poll() is None

    def start(self) -> None:
        self.reader = threading.Thread(
            target=self._read_loop,
            name=f"terminal-{self.id}",
            daemon=True,
        )
        self.reader.start()

    def public(self) -> dict:
        return {
            "id": self.id,
            "container": SETTINGS.container,
            "cwd": TERMINAL_CWD,
            "theme": self.theme,
            "created_at": self.created_at,
            "closed": self.closed,
            "exit_code": self.exit_code,
        }

    def subscribe(self, replay: bool = False) -> tuple[queue.Queue, str, bool, int | None]:
        """Registra un cliente SSE y devuelve el estado inicial.

        El buffer solo se entrega en la primera conexión. Si el navegador se
        reconecta, no se reenvía para no duplicar la salida en xterm.
        """

        client: queue.Queue = queue.Queue(maxsize=2000)
        with self.lock:
            if len(self.subscribers) >= MAX_SUBSCRIBERS:
                raise TerminalError("demasiadas conexiones para esta sesión")
            self.subscribers.append(client)
            self.touched_at = time.time()
            text = self.buffer if replay else ""
            return client, text, self.closed, self.exit_code

    def unsubscribe(self, client: queue.Queue) -> None:
        with self.lock:
            try:
                self.subscribers.remove(client)
            except ValueError:
                pass

    def write(self, data: str) -> None:
        if not data:
            return
        if len(data) > MAX_INPUT:
            raise TerminalError("entrada demasiado grande")
        raw = data.encode("utf-8", errors="replace")
        with self.lock:
            if self.closed or self.master_fd < 0:
                raise TerminalError("la sesión ya está cerrada")
            fd = self.master_fd
        try:
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("escritura incompleta")
                view = view[written:]
        except OSError as exc:
            raise TerminalError(f"no se pudo escribir en el terminal: {exc}") from exc
        self.touched_at = time.time()

    def resize(self, cols: int, rows: int) -> None:
        cols = max(20, min(int(cols), 400))
        rows = max(5, min(int(rows), 200))
        with self.lock:
            if self.closed or self.master_fd < 0:
                return
            fd = self.master_fd
        _set_winsize(fd, rows, cols)

    def close(self, grace: float = 2.0) -> None:
        process = self.process
        if process.poll() is None:
            # Pedir al shell que salga deja que bash ejecute sus traps y
            # cierre los hijos de forma ordenada.
            with self.lock:
                fd = self.master_fd
            if fd >= 0:
                try:
                    os.write(fd, b"exit\n")
                except OSError:
                    pass
            try:
                process.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGTERM)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
                try:
                    process.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                    except (ProcessLookupError, PermissionError, OSError):
                        pass
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
        if self.container:
            _kill_container_processes(self.container, self.id)
        self._finish(process.poll())

    def _read_loop(self) -> None:
        while True:
            try:
                chunk = os.read(self.master_fd, 65_536)
            except OSError:
                break
            if not chunk:
                break
            text = self.decoder.decode(chunk)
            if text:
                self._publish({"type": "data", "data": text})
        tail = self.decoder.decode(b"", final=True)
        if tail:
            self._publish({"type": "data", "data": tail})
        try:
            code = self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            code = None
        self._finish(code)

    def _publish(self, event: dict) -> None:
        with self.lock:
            if event.get("type") == "data":
                self.buffer = (self.buffer + str(event.get("data", "")))[-MAX_BUFFER:]
                self.touched_at = time.time()
            subscribers = list(self.subscribers)
        for client in subscribers:
            try:
                client.put_nowait(event)
            except queue.Full:
                # El cliente está muy atrasado: se descarta lo más antiguo
                # antes que bloquear la shell.
                try:
                    client.get_nowait()
                    client.put_nowait(event)
                except (queue.Empty, queue.Full):
                    pass

    def _finish(self, code: int | None) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
            self.exit_code = code
        self._publish({"type": "end", "code": code})
        with self.lock:
            fd = self.master_fd
            self.master_fd = -1
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


class TerminalManager:
    """Crea y conserva las sesiones PTY del panel."""

    def __init__(self) -> None:
        self._sessions: dict[str, TerminalSession] = {}
        self._lock = threading.Lock()

    def status(self) -> dict:
        enabled = SETTINGS.runner == "docker" and shutil.which("docker") is not None
        reason = ""
        if SETTINGS.runner != "docker":
            reason = "el terminal solo está disponible con el runner Docker"
        elif not enabled:
            reason = "docker no está disponible en el host del panel"
        with self._lock:
            sessions = len(self._sessions)
        return {
            "enabled": enabled,
            "container": SETTINGS.container,
            "cwd": TERMINAL_CWD,
            "sessions": sessions,
            "max_sessions": MAX_SESSIONS,
            "idle_timeout": IDLE_TIMEOUT,
            "reason": reason,
        }

    def create(self, theme: str = "") -> TerminalSession:
        if SETTINGS.runner != "docker":
            raise TerminalError("el terminal solo está disponible con el runner Docker")
        if shutil.which("docker") is None:
            raise TerminalError("docker no está disponible en el host del panel")
        self._ensure_container()
        self.prune()
        theme = normalize_theme(theme)
        ls_colors = ls_colors_for(theme)

        oldest: TerminalSession | None = None
        with self._lock:
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions.values(), key=lambda item: item.created_at)
        if oldest is not None:
            self._discard(oldest)

        master, slave = pty.openpty()
        _set_winsize(master, 24, 100)
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        session_id = SESSION_PREFIX + secrets.token_hex(8)
        try:
            process = subprocess.Popen(
                docker_command(session_id=session_id, ls_colors=ls_colors),
                stdin=slave,
                stdout=slave,
                stderr=slave,
                cwd=None,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            os.close(master)
            os.close(slave)
            raise TerminalError(f"no se pudo abrir el terminal: {exc}") from exc
        os.close(slave)

        session = TerminalSession(
            id=session_id,
            token=secrets.token_urlsafe(32),
            process=process,
            master_fd=master,
            container=SETTINGS.container,
            theme=theme,
        )
        with self._lock:
            self._sessions[session.id] = session
        session.start()
        return session

    def get(self, session_id: str, token: str | None) -> TerminalSession:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise TerminalNotFound("sesión de terminal no encontrada")
        if not token or not secrets.compare_digest(session.token, token):
            raise TerminalAuthError("token de terminal no válido")
        return session

    def close(self, session_id: str, token: str | None) -> None:
        session = self.get(session_id, token)
        self._discard(session)

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for session in sessions:
            self._discard(session)

    def prune(self) -> None:
        now = time.time()
        with self._lock:
            sessions = list(self._sessions.values())
        for session in sessions:
            if session.closed and now - session.touched_at > 60:
                self._discard(session)
            elif now - session.touched_at > IDLE_TIMEOUT:
                self._discard(session)

    def _discard(self, session: TerminalSession) -> None:
        try:
            session.close()
        finally:
            with self._lock:
                if self._sessions.get(session.id) is session:
                    del self._sessions[session.id]

    def _ensure_container(self) -> None:
        try:
            result = subprocess.run(
                [
                    "docker",
                    "inspect",
                    "-f",
                    "{{.State.Running}}",
                    SETTINGS.container,
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TerminalError(f"no se pudo consultar el contenedor: {exc}") from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise TerminalError(
                f"no se pudo consultar el contenedor {SETTINGS.container}: {detail or 'error de docker'}"
            )
        if result.stdout.strip().lower() != "true":
            raise TerminalError(f"el contenedor {SETTINGS.container} no está en marcha")


SESSIONS = TerminalManager()
