#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gráfica de severidad en PNG sin dependencias externas.

Genera una imagen lista para ``sendPhoto`` de Telegram usando solo la
biblioteca estándar: mapa de bits RGB, tipografía 5x7 propia y codificación
PNG con ``zlib``. El panel muestra la misma imagen como ``data:image/png`` en
la simulación del informe.
"""

from __future__ import annotations

import struct
import zlib

from .models import SEV_ORDER


_COLORS = {
    "CRÍTICO": (224, 108, 117),
    "ALTO": (245, 167, 66),
    "MEDIO": (229, 192, 123),
    "BAJO": (86, 182, 194),
    "INFO": (92, 156, 245),
}
_LABELS = {
    "CRÍTICO": "CRITICO",
    "ALTO": "ALTO",
    "MEDIO": "MEDIO",
    "BAJO": "BAJO",
    "INFO": "INFO",
}
_BG = (13, 17, 23)
_TRACK = (27, 32, 40)
_TEXT = (238, 238, 238)
_MUTED = (154, 163, 175)

# Tipografía 5x7. Cada glifo son 7 filas de 5 columnas ('#' = píxel).
_FONT: dict[str, tuple[str, ...]] = {
    " ": ("     ",) * 7,
    "A": (" ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"),
    "B": ("#### ", "#   #", "#   #", "#### ", "#   #", "#   #", "#### "),
    "C": (" ####", "#    ", "#    ", "#    ", "#    ", "#    ", " ####"),
    "D": ("#### ", "#   #", "#   #", "#   #", "#   #", "#   #", "#### "),
    "E": ("#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#####"),
    "F": ("#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#    "),
    "G": (" ####", "#    ", "#    ", "#  ##", "#   #", "#   #", " ####"),
    "H": ("#   #", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"),
    "I": ("#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "#####"),
    "J": ("  ###", "   # ", "   # ", "   # ", "   # ", "#  # ", " ##  "),
    "K": ("#   #", "#  # ", "# #  ", "##   ", "# #  ", "#  # ", "#   #"),
    "L": ("#    ", "#    ", "#    ", "#    ", "#    ", "#    ", "#####"),
    "M": ("#   #", "## ##", "# # #", "# # #", "#   #", "#   #", "#   #"),
    "N": ("#   #", "##  #", "# # #", "#  ##", "#   #", "#   #", "#   #"),
    "O": (" ### ", "#   #", "#   #", "#   #", "#   #", "#   #", " ### "),
    "P": ("#### ", "#   #", "#   #", "#### ", "#    ", "#    ", "#    "),
    "Q": (" ### ", "#   #", "#   #", "#   #", "# # #", "#  # ", " ## #"),
    "R": ("#### ", "#   #", "#   #", "#### ", "# #  ", "#  # ", "#   #"),
    "S": (" ####", "#    ", "#    ", " ### ", "    #", "    #", "#### "),
    "T": ("#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  "),
    "U": ("#   #", "#   #", "#   #", "#   #", "#   #", "#   #", " ### "),
    "V": ("#   #", "#   #", "#   #", "#   #", "#   #", " # # ", "  #  "),
    "W": ("#   #", "#   #", "#   #", "# # #", "# # #", "## ##", "#   #"),
    "X": ("#   #", "#   #", " # # ", "  #  ", " # # ", "#   #", "#   #"),
    "Y": ("#   #", "#   #", " # # ", "  #  ", "  #  ", "  #  ", "  #  "),
    "Z": ("#####", "    #", "   # ", "  #  ", " #   ", "#    ", "#####"),
    "0": (" ### ", "#   #", "#  ##", "# # #", "##  #", "#   #", " ### "),
    "1": ("  #  ", " ##  ", "  #  ", "  #  ", "  #  ", "  #  ", "#####"),
    "2": (" ### ", "#   #", "    #", "   # ", "  #  ", " #   ", "#####"),
    "3": ("#### ", "    #", "    #", " ### ", "    #", "    #", "#### "),
    "4": ("   # ", "  ## ", " # # ", "#  # ", "#####", "   # ", "   # "),
    "5": ("#####", "#    ", "#### ", "    #", "    #", "#   #", " ### "),
    "6": (" ### ", "#    ", "#    ", "#### ", "#   #", "#   #", " ### "),
    "7": ("#####", "    #", "   # ", "  #  ", " #   ", " #   ", " #   "),
    "8": (" ### ", "#   #", "#   #", " ### ", "#   #", "#   #", " ### "),
    "9": (" ### ", "#   #", "#   #", " ####", "    #", "    #", " ### "),
    "-": ("     ", "     ", "     ", "#####", "     ", "     ", "     "),
    "+": ("     ", "  #  ", "  #  ", "#####", "  #  ", "  #  ", "     "),
    ":": ("     ", "  #  ", "  #  ", "     ", "  #  ", "  #  ", "     "),
    "/": ("    #", "    #", "   # ", "  #  ", " #   ", "#    ", "#    "),
    ".": ("     ", "     ", "     ", "     ", "     ", "  ## ", "  ## "),
    "%": ("##  #", "##  #", "   # ", "  #  ", " #   ", "#  ##", "#  ##"),
    "?": (" ### ", "#   #", "    #", "   # ", "  #  ", "     ", "  #  "),
    "!": ("  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "     ", "  #  "),
    "·": ("     ", "     ", "     ", "  #  ", "     ", "     ", "     "),
}


def _chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def encode_png(width: int, height: int, pixels: bytearray) -> bytes:
    """Codifica un buffer RGB (sin fila de filtro) como PNG."""

    stride = width * 3
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        start = y * stride
        rows.extend(pixels[start : start + stride])
    return b"".join(
        (
            b"\x89PNG\r\n\x1a\n",
            _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)),
            _chunk(b"IDAT", zlib.compress(bytes(rows), 9)),
            _chunk(b"IEND", b""),
        )
    )


class _Canvas:
    def __init__(self, width: int, height: int, background: tuple[int, int, int]):
        self.width = width
        self.height = height
        self.pixels = bytearray(background * (width * height))

    def rect(self, x: int, y: int, w: int, h: int, color: tuple[int, int, int]) -> None:
        x0 = max(0, x)
        y0 = max(0, y)
        x1 = min(self.width, x + w)
        y1 = min(self.height, y + h)
        if x1 <= x0 or y1 <= y0:
            return
        row = bytes(color) * (x1 - x0)
        stride = self.width * 3
        for yy in range(y0, y1):
            start = yy * stride + x0 * 3
            self.pixels[start : start + len(row)] = row

    def text_width(self, text: str, scale: int = 2) -> int:
        if not text:
            return 0
        return len(text) * (5 * scale + scale) - scale

    def text(
        self,
        x: int,
        y: int,
        text: str,
        color: tuple[int, int, int],
        scale: int = 2,
    ) -> None:
        cursor = x
        for char in text.upper():
            glyph = _FONT.get(char, _FONT["?"])
            for row_index, row in enumerate(glyph):
                for col_index, cell in enumerate(row):
                    if cell == "#":
                        self.rect(
                            cursor + col_index * scale,
                            y + row_index * scale,
                            scale,
                            scale,
                            color,
                        )
            cursor += 6 * scale


def severity_chart_png(counts: dict, subtitle: str = "") -> bytes:
    """Devuelve una gráfica de barras PNG con los hallazgos por severidad."""

    width, height = 880, 440
    canvas = _Canvas(width, height, _BG)
    canvas.rect(0, 0, width, 5, (250, 178, 131))

    title = "ROVSKA · SEVERIDAD"
    canvas.text(40, 28, title, _TEXT, 3)
    total = sum(int(counts.get(sev, 0) or 0) for sev in SEV_ORDER)
    extra = f" · TOTAL {total}"
    info = f"{subtitle.upper()}{extra}" if subtitle else f"TOTAL {total}"
    canvas.text(40, 72, info, _MUTED, 2)
    canvas.rect(40, 102, width - 80, 1, (52, 58, 68))

    baseline = 376
    max_height = 214
    bar_width = 96
    gap = 52
    group_width = len(SEV_ORDER) * bar_width + (len(SEV_ORDER) - 1) * gap
    start_x = (width - group_width) // 2
    max_value = max((int(counts.get(sev, 0) or 0) for sev in SEV_ORDER), default=0)
    if max_value <= 0:
        canvas.text(40, 150, "SIN HALLAZGOS", _MUTED, 3)

    for index, severity in enumerate(SEV_ORDER):
        value = int(counts.get(severity, 0) or 0)
        x = start_x + index * (bar_width + gap)
        canvas.rect(x, 128, bar_width, baseline - 128, _TRACK)
        bar_height = 0 if max_value <= 0 else max(4, round((value / max_value) * max_height))
        color = _COLORS.get(severity, _MUTED)
        if value > 0:
            canvas.rect(x, baseline - bar_height, bar_width, bar_height, color)
            value_text = str(value)
            value_width = canvas.text_width(value_text, 3)
            canvas.text(
                x + (bar_width - value_width) // 2,
                baseline - bar_height - 28,
                value_text,
                _TEXT,
                3,
            )
        else:
            value_text = "0"
            value_width = canvas.text_width(value_text, 2)
            canvas.text(
                x + (bar_width - value_width) // 2,
                baseline - 20,
                value_text,
                _MUTED,
                2,
            )
        label = _LABELS.get(severity, severity)
        label_width = canvas.text_width(label, 2)
        canvas.text(x + (bar_width - label_width) // 2, baseline + 16, label, color, 2)

    canvas.rect(40, 418, width - 80, 2, (52, 58, 68))
    return encode_png(width, height, canvas.pixels)
