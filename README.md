# ROVSKA

<p align="center">
  <a href="README.md">🇪🇸 Castellano</a> ·
  <a href="README_CA.md">🏴 Català</a> ·
  <a href="README_EN.md">🇬🇧 English</a>
</p>

Un solo proyecto y **un solo panel web** para auditar y documentar redes, sin IA en tiempo de ejecución. Convivencia de dos motores principales:

| Motor | Qué hace | Dónde se usa |
|---|---|---|
| **ROVSKA** | Auditoría ofensiva/defensiva, inventario, MITRE ATT&CK, PTES, OSSTMM, OWASP, CWE, informes y evidencia verificable | Pestañas del panel |
| **NETMAP** | Mapa de red por ARP y fingerprint, inventario visual | Pestaña **Netmap** |
| **LibreNMS** | Inventario SNMP, histórico y topología L2 cuando hay SNMP | Servicio Docker enlazado |

## Acceso

| Servicio | URL |
|---|---|
| Panel unificado | `http://192.168.88.252:8780/` |
| Evidencias | `http://192.168.88.252:8780/#evidence` |
| Netmap | `http://192.168.88.252:8780/#netmap` |
| LibreNMS | `http://192.168.88.252:8780/#librenms` |
| Por Tailscale | igual, con `100.88.33.77` |

Las vistas internas usan hash (`#evidence`, `#netmap`, `#librenms`). Las URLs antiguas `/midgard.html` y `/netmap.html` redirigen a la vista correspondiente del SPA.

## Funcionalidades principales

- Tareas con ejecución, seguimiento, cancelación y registro en vivo.
- NETMAP añade ARP, fingerprint de puertos e inventario visual.
- LibreNMS aporta SNMP, historial y topología L2 opcional.
- Evidencia verificable con manifiesto SHA-256.
- Detección de SO mediante nmap, banners, SNMP, fabricante MAC y TTL.
- Integración opcional con Proxmox mediante API de solo lectura.
- Temas visuales y modo aplicación guardados en `localStorage`.
- Informes, importaciones, anotaciones y tareas desde el panel unificado.

## Arranque rápido

```bash
cd ~/ROVSKA-MIDGARD
./run.sh init
./run.sh up
./run.sh librenms-up       # opcional
./run.sh serve
```

Para ejecutarlo en segundo plano:

```bash
setsid nohup ./run.sh serve >> /tmp/opencode/rovska-serve.log 2>&1 < /dev/null &
```

## Comandos útiles

```bash
./run.sh scan 192.168.88.0/24 quick
python3 -m rovvska scan 192.168.1.0/24 --profile quick --evidence
./run.sh netmap wlan0
./run.sh librenms-status
./run.sh test
./run.sh clean
```

## Documentación

- `LEEME.txt` — guía completa de arranque y arquitectura.
- `docs/ROVSKA.md` — documentación original de ROVSKA.
- `netmap/README.md` — detalle de NETMAP y LibreNMS.
- [English](README_EN.md) — versión en inglés.
- [Català](README_CA.md) — versió en català.

## Seguridad

- Uso limitado a LAN y Tailscale.
- MariaDB y Redis escuchan en `127.0.0.1`.
- Los secretos usan permisos `600`.
- Las auditorías requieren autorización.
- Sin IA, sin telemetría y sin envío de datos a la nube.
