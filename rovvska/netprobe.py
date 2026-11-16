#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sondeo rápido de puertos TCP para operaciones sueltas.

Cuando se lanza una herramienta desde **Operaciones** solo hay un objetivo, no
el inventario de un escaneo previo. Este módulo resuelve dos cosas:

  - reutilizar los puertos abiertos que ya conoce la base de datos;
  - si no hay ninguno, probar un conjunto corto de puertos habituales por
    categoría para que la herramienta tenga dónde trabajar.

Solo se usa con un único host (IP o nombre). Nunca recorre rangos ni lanza
nmap: son conexiones TCP breves y en paralelo.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor

WEB_PORTS = (80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000)
COMMON_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017,
)
MAX_PORTS = 64


def ports_for(category: str) -> tuple[int, ...]:
    """Puertos a probar según la categoría de la herramienta."""
    return WEB_PORTS if (category or "").lower() == "web" else COMMON_PORTS


def single_host(value: str) -> bool:
    """True solo para una IP o un nombre, nunca CIDR, rangos o listas."""
    text = str(value or "").strip()
    if not text or any(char in text for char in "/,; \t"):
        return False
    # Rangos tipo 192.168.1.1-20 no son un único host.
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}-", text):
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return "." in text and all(part for part in text.split("."))


def open_ports(
    host: str,
    ports: tuple[int, ...] | list[int] | None = None,
    timeout: float = 0.4,
    workers: int = 32,
) -> list[int]:
    """Devuelve los puertos TCP que aceptan conexión, ordenados."""
    target = str(host or "").strip()
    if not single_host(target):
        return []
    candidates = list(dict.fromkeys(int(port) for port in (ports or COMMON_PORTS)))
    if not candidates:
        return []

    def probe(port: int) -> int | None:
        try:
            with socket.create_connection((target, port), timeout=timeout):
                return port
        except OSError:
            return None

    found: list[int] = []
    with ThreadPoolExecutor(max_workers=min(workers, len(candidates))) as pool:
        for port in pool.map(probe, candidates):
            if port is not None:
                found.append(port)
    return sorted(found)
