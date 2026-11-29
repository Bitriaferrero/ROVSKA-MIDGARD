#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests del terminal PTY y de sus sesiones."""

from __future__ import annotations

import os
import pty
import queue
import subprocess
import time
import unittest
from unittest import mock

from rovvska import terminal


def _shell_session() -> terminal.TerminalSession:
    """Sesión real con /bin/sh para probar el PTY sin Docker."""

    master, slave = pty.openpty()
    process = subprocess.Popen(
        ["/bin/sh"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
        close_fds=True,
    )
    os.close(slave)
    session = terminal.TerminalSession(
        id="trm_test",
        token="token-de-prueba",
        process=process,
        master_fd=master,
    )
    session.start()
    return session


def _read_until(client: queue.Queue, needle: str, timeout: float = 5.0) -> str:
    deadline = time.time() + timeout
    output = ""
    while time.time() < deadline:
        try:
            event = client.get(timeout=0.2)
        except queue.Empty:
            continue
        if event.get("type") == "data":
            output += str(event.get("data", ""))
            if needle in output:
                return output
        if event.get("type") == "end":
            break
    return output


class TerminalCommandTests(unittest.TestCase):
    def test_docker_command_is_fixed_and_uses_container(self) -> None:
        argv = terminal.docker_command("rovska-kali")

        self.assertEqual(argv[:7], ["docker", "exec", "-i", "-t", "-w", "/data", "-e"])
        self.assertIn("HISTFILE=/dev/null", argv)
        self.assertEqual(argv[-2:], ["rovska-kali", "bash"])
        self.assertNotIn("/bin/sh", argv)

    def test_docker_command_marks_the_session(self) -> None:
        argv = terminal.docker_command("rovska-kali", "trm_abc123")

        self.assertIn("ROVSKA_TERMINAL_SESSION=trm_abc123", argv)
        self.assertEqual(argv[-2:], ["rovska-kali", "bash"])

    def test_ls_colors_only_accepts_known_themes(self) -> None:
        self.assertEqual(terminal.ls_colors_for("matrix"), "di=01;32:ow=30;42")
        self.assertEqual(terminal.ls_colors_for("MATRIX"), "di=01;32:ow=30;42")
        self.assertEqual(terminal.ls_colors_for("gruvbox"), "di=01;33:ow=30;43")
        self.assertEqual(terminal.ls_colors_for("inventado"), "")
        self.assertEqual(terminal.ls_colors_for(None), "")
        self.assertEqual(terminal.ls_colors_for("matrix:di=01;35"), "")
        self.assertEqual(terminal.ls_colors_for("matrix$(id)"), "")

    def test_docker_command_applies_theme_colors_via_rcfile(self) -> None:
        argv = terminal.docker_command(
            "rovska-kali", "trm_abc123", terminal.ls_colors_for("matrix")
        )
        joined = " ".join(argv)

        self.assertIn("di=01;32", joined)
        self.assertIn("--rcfile", joined)
        self.assertIn("ROVSKA_TERMINAL_SESSION=trm_abc123", argv)
        self.assertIn("ROVSKA_TERMINAL_RC=", joined)
        self.assertIn("ROVSKA_TERMINAL_RC_FILE=/tmp/.rovska-term-trm_abc123", joined)
        self.assertNotIn("/bin/sh", joined)
        self.assertEqual(argv[argv.index("rovska-kali") + 1], "bash")


class TerminalThemeTests(unittest.TestCase):
    def test_every_ls_color_entry_is_safe(self) -> None:
        self.assertEqual(set(terminal.LS_COLORS_THEMES), {"matrix", "gruvbox"})
        for name, value in terminal.LS_COLORS_THEMES.items():
            self.assertTrue(value, name)
            for entry in value.split(":"):
                key, sep, codes = entry.partition("=")
                self.assertTrue(key and sep, f"{name}: {entry}")
                self.assertRegex(codes, r"^[0-9]+(;[0-9]+)*$")

    def test_theme_is_used_only_as_a_whitelist_key(self) -> None:
        self.assertNotIn("matrix.png", terminal.ls_colors_for("matrix.png"))
        self.assertEqual(terminal.ls_colors_for("  Matrix  "), "di=01;32:ow=30;42")

    def test_normalize_theme_keeps_only_known_templates(self) -> None:
        self.assertEqual(terminal.normalize_theme("  Nord "), "nord")
        self.assertEqual(terminal.normalize_theme("solarized-light"), "solarized-light")
        self.assertEqual(terminal.normalize_theme("matrix;di=01;35"), "")
        self.assertEqual(terminal.normalize_theme("../../etc/passwd"), "")
        self.assertEqual(terminal.normalize_theme(None), "")

    def test_no_theme_reuses_the_shell_without_rcfile(self) -> None:
        argv = terminal.docker_command("rovska-kali", "trm_x", "")

        self.assertEqual(argv[-2:], ["rovska-kali", "bash"])
        self.assertNotIn("--rcfile", " ".join(argv))


class TerminalSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.session = _shell_session()
        self.addCleanup(self.session.close)

    def test_pty_writes_and_receives_output(self) -> None:
        client, replay, closed, _ = self.session.subscribe(replay=False)
        self.assertFalse(closed)
        self.assertEqual(replay, "")

        self.session.write("printf 'valor-%s\\n' 12345\n")
        output = _read_until(client, "valor-12345")

        self.assertIn("valor-12345", output)
        self.session.unsubscribe(client)

    def test_replay_returns_buffered_output(self) -> None:
        self.session.write("printf 'replay-%s\\n' 987\n")
        time.sleep(0.4)

        client, replay, _, _ = self.session.subscribe(replay=True)

        self.assertIn("replay-987", replay)
        self.session.unsubscribe(client)

    def test_resize_does_not_fail(self) -> None:
        self.session.resize(120, 40)
        self.session.resize(1, 1)
        self.assertTrue(self.session.alive)

    def test_subscriber_limit(self) -> None:
        for _ in range(terminal.MAX_SUBSCRIBERS):
            self.session.subscribe(replay=False)

        with self.assertRaises(terminal.TerminalError):
            self.session.subscribe(replay=False)

    def test_exit_sends_end_event(self) -> None:
        client, _, _, _ = self.session.subscribe(replay=False)
        self.session.write("exit\n")
        deadline = time.time() + 5
        ended = False
        while time.time() < deadline:
            try:
                event = client.get(timeout=0.2)
            except queue.Empty:
                continue
            if event.get("type") == "end":
                ended = True
                break
        self.assertTrue(ended)
        self.session.unsubscribe(client)


class TerminalManagerTests(unittest.TestCase):
    def test_tokens_and_missing_sessions(self) -> None:
        session = _shell_session()
        manager = terminal.TerminalManager()
        manager._sessions[session.id] = session

        self.assertIs(manager.get(session.id, session.token), session)
        with self.assertRaises(terminal.TerminalAuthError):
            manager.get(session.id, "otro-token")
        with self.assertRaises(terminal.TerminalNotFound):
            manager.get("trm_inexistente", "x")

        manager.close_all()
        self.assertNotIn(session.id, manager._sessions)

    def test_status_reports_disabled_without_docker_runner(self) -> None:
        with mock.patch.object(terminal.SETTINGS, "runner", "local"):
            status = terminal.TerminalManager().status()

        self.assertFalse(status["enabled"])
        self.assertIn("Docker", status["reason"])


if __name__ == "__main__":
    unittest.main()
