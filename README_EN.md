# ROVSKA

<p align="center">
  <a href="README.md">🇪🇸 Castellano</a> ·
  <a href="README_CA.md">🏴 Català</a> ·
  <a href="README_EN.md">🇬🇧 English</a>
</p>

A single project and **single web panel** for auditing and documenting networks, with no runtime AI. It combines three components:

| Component | Purpose | Where to use it |
|---|---|---|
| **ROVSKA** | Offensive/defensive auditing, inventory, MITRE ATT&CK, PTES, OSSTMM, OWASP, CWE, reports and verifiable evidence | Panel tabs |
| **NETMAP** | ARP and port-fingerprint network map, visual inventory | **Netmap** tab |
| **LibreNMS** | SNMP inventory, history and L2 topology when SNMP is available | Linked Docker service |

## Access

| Service | URL |
|---|---|
| Unified panel | `http://192.168.88.252:8780/` |
| Evidence | `http://192.168.88.252:8780/#evidence` |
| Netmap | `http://192.168.88.252:8780/#netmap` |
| LibreNMS | `http://192.168.88.252:8780/#librenms` |
| Through Tailscale | Same endpoints with `100.88.33.77` |

Internal views use hashes (`#evidence`, `#netmap`, `#librenms`). Legacy URLs `/midgard.html` and `/netmap.html` redirect to the corresponding SPA view.

## Main features

- Tasks with execution, progress, cancellation and live logs.
- NETMAP adds ARP discovery, port fingerprinting and visual inventory.
- LibreNMS provides optional SNMP, history and L2 topology.
- Verifiable evidence packages with a SHA-256 manifest.
- OS detection using nmap, service banners, SNMP, MAC vendor and TTL.
- Optional read-only Proxmox integration.
- Visual themes and application mode stored in `localStorage`.
- Reports, imports, annotations and tasks in the unified panel.

## Quick start

```bash
cd ~/ROVSKA-MIDGARD
./run.sh init
./run.sh up
./run.sh librenms-up       # optional
./run.sh serve
```

Run it in the background:

```bash
setsid nohup ./run.sh serve >> /tmp/opencode/rovska-serve.log 2>&1 < /dev/null &
```

## Useful commands

```bash
./run.sh scan 192.168.88.0/24 quick
python3 -m rovvska scan 192.168.1.0/24 --profile quick --evidence
./run.sh netmap wlan0
./run.sh librenms-status
./run.sh test
./run.sh clean
```

## Documentation

- `LEEME.txt` — complete startup and architecture guide.
- `docs/ROVSKA.md` — original ROVSKA documentation.
- `netmap/README.md` — NETMAP and LibreNMS details.
- [Castellano](README.md) — Spanish version.
- [Català](README_CA.md) — Catalan version.

## Security

- Intended only for LAN and Tailscale use.
- MariaDB and Redis listen on `127.0.0.1`.
- Secrets use `600` permissions.
- Audits require authorization.
- No AI, telemetry or cloud data transfer.
