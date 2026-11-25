# ROVSKA

<p align="center">
  <a href="README.md">🇪🇸 Castellano</a> ·
  <a href="README_CA.md">🏴 Català</a> ·
  <a href="README_EN.md">🇬🇧 English</a>
</p>

Un sol projecte i **un sol panell web** per auditar i documentar xarxes, sense IA en temps d'execució. Combina tres components:

| Component | Funció | On s'utilitza |
|---|---|---|
| **ROVSKA** | Auditoria ofensiva i defensiva, inventari, MITRE ATT&CK, PTES, OSSTMM, OWASP, CWE, informes i evidència verificable | Pestanyes del panell |
| **NETMAP** | Mapa de xarxa per ARP i empremta de ports, inventari visual | Pestanya **Netmap** |
| **LibreNMS** | Inventari SNMP, historial i topologia L2 quan hi ha SNMP | Servei Docker vinculat |

## Accés

| Servei | URL |
|---|---|
| Panell unificat | `http://192.168.88.252:8780/` |
| Evidències | `http://192.168.88.252:8780/#evidence` |
| Netmap | `http://192.168.88.252:8780/#netmap` |
| LibreNMS | `http://192.168.88.252:8780/#librenms` |
| Per Tailscale | Les mateixes URL amb `100.88.33.77` |

Les vistes internes fan servir hash (`#evidence`, `#netmap`, `#librenms`). Les URL antigues `/midgard.html` i `/netmap.html` redirigeixen a la vista corresponent del SPA.

## Característiques principals

- Tasques amb execució, progrés, cancel·lació i registres en directe.
- NETMAP afegeix descoberta ARP, empremta de ports i inventari visual.
- LibreNMS proporciona SNMP, historial i topologia L2 opcionals.
- Paquets d'evidència verificables amb manifest SHA-256.
- Detecció de SO mitjançant nmap, bàners de servei, SNMP, fabricant MAC i TTL.
- Integració opcional amb Proxmox mitjançant API de només lectura.
- Temes visuals i mode aplicació desats a `localStorage`.
- Informes, importacions, anotacions i tasques al panell unificat.

## Inici ràpid

```bash
cd ~/ROVSKA-MIDGARD
./run.sh init
./run.sh up
./run.sh librenms-up       # opcional
./run.sh serve
```

Per executar-ho en segon pla:

```bash
setsid nohup ./run.sh serve >> /tmp/opencode/rovska-serve.log 2>&1 < /dev/null &
```

## Ordres útils

```bash
./run.sh scan 192.168.88.0/24 quick
python3 -m rovvska scan 192.168.1.0/24 --profile quick --evidence
./run.sh netmap wlan0
./run.sh librenms-status
./run.sh test
./run.sh clean
```

## Documentació

- `LEEME.txt` — guia completa d'inici i arquitectura.
- `docs/ROVSKA.md` — documentació original de ROVSKA.
- `netmap/README.md` — detall de NETMAP i LibreNMS.
- [Castellano](README.md) — versió en castellà.
- [English](README_EN.md) — versió en anglès.

## Seguretat

- Només per a LAN i Tailscale.
- MariaDB i Redis escolten a `127.0.0.1`.
- Els secrets fan servir permisos `600`.
- Les auditories requereixen autorització.
- Sense IA, sense telemetria i sense enviament de dades al núvol.
