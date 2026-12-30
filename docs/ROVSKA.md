# ROVSKA

Plataforma local de auditoría de red **ofensiva y defensiva** que ejecuta las
herramientas dentro de un contenedor Kali y correlaciona cada resultado con
**MITRE ATT&CK**, **PTES**, **OSSTMM**, **OWASP Top 10 / WSTG** y **CWE**.

El backend y el panel usan únicamente la biblioteca estándar de Python: no hay
`pip install`, ni Node, ni base de datos externa. Las herramientas viven en
Docker; el host solo ejecuta el servidor web y la CLI.

> **Uso responsable.** ROVSKA está pensada para redes propias o auditorías con
> autorización escrita. Por defecto bloquea objetivos públicos y ejecuta las
> herramientas ofensivas en `dry-run`. Ver [`docs/SECURITY.md`](docs/SECURITY.md).

---

## Estado

| Área | Estado |
| --- | --- |
| Backend (Python stdlib) | Operativo |
| CLI (`init`, `doctor`, `scan`, `operation`, `orchestrate`, `serve`, `mcp`) | Operativo |
| Panel web (11 vistas, SSE, ATT&CK, kill chain, comparativa) | Operativo |
| Informes JSON / XML / HTML / PDF / SARIF / CSV | Operativo |
| Importación de informes JSON/XML | Operativa |
| Adaptadores de herramientas | 19 |
| Servidor MCP para OpenCode | Operativo |
| Imagen Kali (`docker/kali`) | Construida y validada (19/19 herramientas) |
| Tests unitarios | 178 en verde |

### Validación realizada

- Imagen `rovvska/kali-tools:latest` construida con Kali rolling, Metasploit,
  Hydra, Exploit-DB, SecLists y las 19 herramientas del catálogo.
- `./run.sh doctor` → **19/19** disponibles. El doctor separa ahora
  imprescindibles y opcionales, y avisa si falta alguna esencial.
- Escaneo `quick` real contra `127.0.0.1:8080` con `runner=docker`: nmap,
  sonda HTTP y hallazgos persistidos.
- Escaneo `web` real: nmap, http_probe, WhatWeb, Nikto, Nuclei, testssl y ffuf.
- Operaciones `hydra` y `metasploit` verificadas en **dry-run** (sin tráfico de
  ataque).
- API y panel con Docker: `/api/health`, `/api/tools`, `/api/data`, `/api/scans`,
  `/api/tasks` y descarga de informes → HTTP 200.
- PDF profesional con WeasyPrint 70.0 dentro de Kali: A4, 5 páginas, portada,
  resumen ejecutivo, ATT&CK, cadena de ataque y numeración.
- Comparativa y importación validadas por API y por la interfaz: importación
  JSON/XML de ROVSKA y de terceros, diff de hosts/puertos/hallazgos y descarga
  del PDF importado sin sobrescribir la evidencia original.

> El binario de testssl.sh en Kali se llama `testssl`. El adaptador usa ese
> nombre; el paquete APT sigue siendo `testssl.sh`.

---

## Arquitectura en un minuto

```
┌──────────────────────────── host ────────────────────────────┐
│  Panel web (web/)  ──HTTP/SSE──  API + orquestador (rovvska)  │
│                                      │                        │
│                                      │ docker exec            │
│                                      ▼                        │
│                         ┌──── contenedor rovska-kali ────┐   │
│                         │ nmap · nuclei · nikto · ffuf … │   │
│                         │ hydra · msfconsole (dry-run)   │   │
│                         └───────────────┬────────────────┘   │
│                                         │ /data              │
│                    data/{reports,evidence,work,rovska.db}     │
└───────────────────────────────────────────────────────────────┘
```

- **Runner**: `docker` (por defecto) o `local` para desarrollo.
- **Evidencia**: cada ejecución guarda su salida cruda y su SHA-256.
- **Persistencia**: SQLite (`data/rovska.db`), sin servidor.
- **Informes**: se regeneran desde la base de datos, no desde la salida de la
  herramienta, para que sean reproducibles.

Detalle completo en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Requisitos

- Linux (probado en Debian/Ubuntu). En macOS/Windows usa una VM Linux: el
  `network_mode: host` de Docker Desktop no equivale al de Linux.
- Python **3.11+** (el host de desarrollo usa 3.14).
- Docker Engine + `docker compose`.
- Opcional: OpenCode con el modelo `opencode/deepseek-v4.1-flash-free` para el
  orquestador y el servidor MCP.

No se instala nada en el host: ni pip, ni npm, ni herramientas de pentest.

---

## Arranque rápido

```bash
cd ~/ROVSKA-MIDGARD

# 1. Configuración local (no sobrescribe un .env existente)
./run.sh env

# 2. Base de datos y directorios
./run.sh init

# 3. Construye y arranca Kali (la primera vez tarda; la imagen es grande)
./run.sh up

# 4. Comprueba Docker, herramientas y OpenCode
./run.sh doctor

# 5. Panel web en http://127.0.0.1:8780
./run.sh serve
```

> Guía paso a paso para arrancar el panel, el contenedor y el primer escaneo:
> [`ARRANQUE.TXT`](ARRANQUE.TXT).

La imagen se puede aligerar omitiendo grupos de herramientas:

```bash
ROVSKA_WITH_ATTACK=0 ROVSKA_WITH_WEB=0 ./run.sh up
```

Con `WITH_ATTACK=0` no se instalan Hydra, Metasploit ni Exploit-DB; el catálogo
las marcará como no disponibles y los perfiles las omitirán.

---

## Uso por CLI

```bash
# Descubrimiento sin escaneo de puertos
python3 -m rovvska scan 192.168.1.0/24 --profile discovery

# Escaneo rápido con informes
python3 -m rovvska scan 192.168.1.0/24 --profile quick

# El mismo escaneo, además con paquete de evidencia verificable
python3 -m rovvska scan 192.168.1.0/24 --profile quick --evidence

# Web sobre un host concreto
python3 -m rovvska scan 10.0.0.10 --profile web

# SO con -O (por defecto) y sonda SNMP para la versión exacta
python3 -m rovvska scan 192.168.88.1 --profile quick --snmp
python3 -m rovvska scan 192.168.88.1 --profile quick --no-os

# Herramienta suelta (dry-run por defecto)
python3 -m rovvska operation nuclei --target 10.0.0.10
python3 -m rovvska operation nuclei --target 10.0.0.10 --execute --authorization

# Plan con OpenCode (sin ejecutar)
python3 -m rovvska orchestrate -g "audita los servicios web" -t 10.0.0.10

# Estado e informes
python3 -m rovvska status
python3 -m rovvska report --list
python3 -m rovvska report scan_4a13ac0a245d
```

### Paquete de evidencia

Con `--evidence` (o con el tipo **Auditoría ROVSKA** del Panel) el mismo
escaneo deja una carpeta `evidence/rovska-<scan_id>/` con:

- `command.txt` — comandos ejecutados, objetivo, perfil y fecha.
- `nmap_*.xml` — XML crudo de cada pasada de nmap.
- `hosts.json` y `hosts.csv` — inventario normalizado.
- `findings.json` — hallazgos con severidad.
- `report.html` y `summary.md` — informe y resumen legibles.
- `manifest.json` — `tool: ROVSKA`, `ai_runtime: false`, `telemetry: false` y
  SHA-256 + tamaño de cada artefacto.

No se lanza un segundo nmap: la evidencia reutiliza el directorio de trabajo del
escaneo. Es el único flujo de inventario y auditoría: objetivo, perfil y casilla
de evidencia en el **Panel**.

### Perfiles

| Perfil | Qué hace |
| --- | --- |
| `discovery` | Hosts activos, MAC/fabricante y nombres. Sin puertos. |
| `quick` | Top-1000 + puertos curados, versiones, scripts seguros, CVEs de Vulners y sonda HTTP. |
| `full` | Masscan descubre los 65535 puertos TCP y nmap solo valida los abiertos con versiones/scripts. |
| `web` | WhatWeb, Nikto, Nuclei, testssl.sh y ffuf. |
| `infra` | SSH, SMB (enum4linux-ng y smbmap), LDAP, SNMP, DNS y servicios de gestión. |
| `deep` | Cadena completa: red, web, infraestructura, CVEs de Vulners y búsqueda de exploits públicos. |
| `attack` | Añade Hydra/Metasploit; **siempre dry-run** salvo autorización explícita. |

### Rendimiento y robustez

- **`full` sin duplicar el barrido**: `masscan` (1000 pps por defecto) descubre
  los puertos abiertos y nmap hace una única pasada global de versiones/scripts
  sobre la unión de esos puertos. Ya no se ejecuta `nmap -p-` después de
  masscan. Si masscan no está, falla o no devuelve puertos, nmap conserva el
  barrido completo como respaldo.
- **Reintentos por host**: para los hosts con puertos descubiertos pero sin
  versión, nmap repite solo esos puertos con `--max-retries 1`, `--max-rate`
  bajo, `--version-light` y sin `-O`. El presupuesto se controla con
  `nmap_retry_hosts` (16), `nmap_retry_timeout` (90 s por host) y
  `nmap_retry_budget` (240 s en total).
- **`-O` acotado**: la detección de SO solo se pide para hosts con puertos
  abiertos; los hosts sin puertos se comprueban sin `-O`.
- **Sin puertos repetidos en `quick`**: la pasada top-1000 excluye los puertos
  curados y la pasada curada los cubre completos.
- **Persistencia incremental**: hosts y puertos se guardan después de cada
  fase, de modo que el panel muestra avance aunque el escaneo siga en curso.
  Los hallazgos y el análisis final se guardan al terminar.
- **PDF bajo demanda**: el escaneo genera JSON, XML, HTML, SARIF y CSV; el PDF
  se renderiza desde **Informes** (`POST /api/reports`) cuando el operador lo
  pide, sin alargar el cierre del escaneo.

### Detección y confirmación

- **Puertos de masscan confirmados por nmap**: si masscan vio un puerto abierto
  pero nmap lo marca como `closed` o `filtered` en la pasada de validación, el
  puerto se descarta del inventario y queda anotado en
  `host.extra.discarded_ports`. Si nmap lo ve abierto en cualquier pasada, el
  estado abierto gana. Esto evita falsos positivos por pérdida de paquetes.
- **Servicios por puerto**: cuando nmap/masscan dejan el servicio vacío o como
  `unknown`, se completa por puerto con una tabla conservadora (MikroTik WinBox
  8291, API RouterOS 8728/8729, Proxmox 8006, RabbitMQ 5672/15672, Elasticsearch
  9200/9300, Kubernetes 6443/10250, etcd 2379/2380, Grafana, Prometheus, MQTT,
  WinRM…). Nunca se pisa un banner ni una versión real.
- **SO por puertos y MAC**: si `-O` no da nada, los puertos de gestión
  (3389/135+445/5985, 8291/8728/8729, 8006) y el fabricante MAC permiten asignar
  una familia razonable. La versión exacta sigue mandando cuando existe banner.
- **HTTP↔HTTPS**: la sonda web prueba el esquema contrario si el original no
  responde (por ejemplo, un puerto 80 que en realidad habla TLS) y actualiza el
  servicio del puerto.
- **SMB y LDAP**: `smbmap` complementa a `enum4linux-ng` con permisos de
  recursos y sesión nula; `ldapsearch` detecta bind anónimo y contextos de
  nombres expuestos. Solo se usan credenciales vacías, sin fuerza bruta.
- **Herramientas esenciales**: `nmap`, `arp-scan`, la sonda HTTP y Vulners se
  marcan como esenciales en el catálogo. `doctor` las muestra aparte y avisa si
  falta alguna; el panel añade la etiqueta **esencial**.

### CVEs con Vulners

`quick` y `deep` consultan la API de Vulners (la misma que usa `vulners.nse`)
para los servicios con CPE o producto+versión detectados por nmap. La consulta
prioriza el CPE y, si no hay coincidencias, prueba producto+versión. También
incluye alias conocidos (por ejemplo, `MikroTik …` → `RouterOS`) para no perder
CVEs por el nombre que usa nmap. La
severidad sale del CVSS (≥9 CRÍTICO, ≥7 ALTO, ≥4 MEDIO, >0 BAJO); la presencia
de exploits públicos se usa como desempate y se marca con la etiqueta
`exploit-publico`. Los hallazgos son orientativos: confianza **media** y
etiqueta `posible`.

- **Caché** en SQLite por CPE/producto+versión, 14 días por defecto. También se
  cachean las respuestas sin coincidencias.
- **Deduplicación** dentro del escaneo: dos hosts con el mismo servicio hacen
  una sola consulta.
- **Presupuesto**: 60 consultas y 90 s por herramienta (configurable con las
  opciones `vulners_max_queries`, `vulners_budget`, `vulners_timeout`,
  `vulners_min_cvss`, `vulners_cache_days` y `vulners_max_cves`).
- **Privacidad**: solo se envían el nombre y la versión del producto (o el
  CPE), nunca IPs ni datos internos. Se puede desactivar con
  `vulners_enabled: false` en las opciones del escaneo.
- **Estado honesto**: si hay 403/429/timeout o se agota el presupuesto, el
  resultado dice **«CVEs no consultadas»** y se registra en `tool_runs`; nunca
  se presenta un fallo de consulta como «sin CVEs». El detalle (consultas a la
  API, aciertos de caché y fallos) queda en `meta_json` y en `vulners.json`.

---

## Panel web

Una sola página y sin dependencias externas (xterm.js va vendorizado en
`web/vendor/`), con la estética de `AUDITORIA_PLUS/OVERSEER`:

- **Panel**: riesgo global, KPIs, severidad, servicios/puertos más vistos,
  evolución entre escaneos, hosts con más riesgo y hallazgos filtrables. Incluye
  **Nuevo trabajo** con un único objetivo, un perfil y la casilla de paquete de
  evidencia. Siempre es una auditoría ROVSKA con la cadena completa; la
  evidencia se genera con el mismo escaneo.
- **Operaciones**: formulario para lanzar herramientas sueltas, historial y log
  en vivo por SSE. El escaneo de red se lanza desde **Panel**. Si no se indican
  `ports`, se usan los del último escaneo del host (conservando el servicio) o
  se sondean los habituales; el dry-run se limita a mostrar el comando.
- **Tareas**: todo lo que corre en segundo plano (escaneos, herramientas e
  importaciones) con objetivo, estado, duración, último paso, log y botón de
  cancelación. Se refresca cada 5 segundos y el contador de la barra superior
  muestra cuántas tareas siguen activas.
- **Terminal**: shell interactiva (`bash`) dentro del contenedor Kali, en
  `/data`, para lanzar herramientas a mano. Solo se habilita con el runner
  Docker y el contenedor en marcha; nunca abre un shell del host. La salida
  viaja por SSE y la entrada por `POST`, con un token efímero por sesión que la
  interfaz muestra y permite copiar. Hay un máximo de 4 sesiones simultáneas,
  expiran tras 30 minutos de inactividad y se cierran al salir de la vista o al
  cerrar la página. No se guarda transcripción: el buffer vive solo en memoria
  y el shell arranca con `HISTFILE=/dev/null`. Si `ROVSKA_API_TOKEN` está
  definido, crear una sesión exige ese token (`X-ROVSKA-Token`). El terminal
  toma la paleta de la plantilla activa: Actual, Matrix, Nord, Dracula,
  Solarized Light, Gruvbox, Tokyo Night y Catppuccin, también si se cambia el
  tema con una sesión abierta. Los colores de `ls` también siguen al tema: el
  frontend envía `theme` al crear la sesión, el backend consulta una tabla
  blanca (`LS_COLORS_THEMES`) y arranca `bash` con un rcfile efímero en el
  tmpfs del contenedor que se borra al cargarse. Matrix pinta directorios en
  verde y Gruvbox en ámbar; el resto conserva el azul de `dircolors`. Como
  `LS_COLORS` se fija al arrancar el shell, un cambio de tema con la sesión
  abierta se aplica con **Nueva sesión**.
- **ATT&CK**: matriz Enterprise por táctica y cadena de ataque reconstruida en
  siete fases (las no evaluadas se marcan como tal, sin inventar evidencia).
- **Marcos**: tablas PTES, OSSTMM, OWASP Top 10, WSTG y CWE con conteos.
- **Comparativa**: diff entre dos escaneos (hosts, puertos, hallazgos nuevos,
  cerrados y cambios de severidad), delta de riesgo y técnicas ATT&CK.
- **Informes**: listado, tamaño, descarga, regeneración del último escaneo e
  importación de informes JSON/XML externos.
- **Evidencias**: visor de solo lectura de los paquetes en `evidence/`
  (`/api/evidence/runs`), con origen, objetivo, perfil, hosts, artefactos y
  manifiesto. Muestra también paquetes históricos. No tiene formulario propio:
  los trabajos se lanzan desde **Panel**.
- **Ajustes**: runner, seguridad, rutas, comprobación de alcance y catálogo de
  herramientas. Incluye **Tema de color** con ocho plantillas (Actual,
  Matrix, Nord, Dracula, Solarized Light, Gruvbox, Tokyo Night y Catppuccin);
  la elección se guarda en `localStorage` y no altera estructura, opciones ni
  alertas semánticas. También incluye **Visualización**: **Web clásica** (por
  defecto) o **Aplicación**. El modo aplicación se activa con
  `data-layout="app"` en `<html>`, se guarda en `localStorage`
  (`rovska.layout`) y su CSS queda aislado bajo
  `@media screen and (min-width: 981px)`; sin ese atributo, o en móvil, se
  mantiene la web clásica. La impresión usa siempre los estilos claros. El
  terminal hereda la paleta del tema activo mediante `TERMINAL_THEMES` y la
  cambia en caliente con `term.options.theme`.

Atajos: `/` busca, `R` recarga, `Esc` cierra el modal.

---

## OpenCode como orquestador

ROVSKA expone sus capacidades como **servidor MCP local** (`python3 -m rovvska mcp`):
`rovska_scan`, `rovska_scan_status`, `rovska_findings`, `rovska_attack_matrix`,
`rovska_kill_chain`, `rovska_run_tool`, `rovska_tools`, `rovska_scope_check`,
`rovska_report`, `rovska_plan` y `rovska_narrate`.

Añádelo a la configuración de OpenCode V2 (`opencode.jsonc` del proyecto o
global):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "rovska": {
        "type": "local",
        "command": ["python3", "-m", "rovska", "mcp"],
        "cwd": "/home/rorshach/ROVSKA-MIDGARD",
        "environment": {
          "ROVSKA_RUNNER": "docker",
          "ROVSKA_ALLOW_ATTACK": "0"
        }
      }
    }
  }
}
```

También se puede registrar desde la CLI:

```bash
opencode mcp add rovvska -- python3 -m rovvska mcp
opencode mcp list
```

El orquestador (`rovvska orchestrate`) usa `opencode run --format json -m
opencode/deepseek-v4.1-flash-free --auto`. ROVSKA **valida el plan**: solo acepta
herramientas registradas y objetivos dentro de alcance; si OpenCode no está
disponible, cae a un plan determinista.

---

## Informes

Cada escaneo genera JSON, XML, HTML, SARIF y CSV en `data/reports/`. El PDF se
añade bajo demanda desde **Informes**:

| Formato | Uso |
| --- | --- |
| `informe_<objetivo>_<fecha>.json` | Fuente de verdad, esquema `2.0`. |
| `.xml` | Integración con inventarios y herramientas XML. |
| `.html` | Informe autocontenido, imprimible, con ATT&CK y kill chain. |
| `.pdf` | Informe profesional A4: portada, resumen ejecutivo, metodología y hallazgos. |
| `.sarif` | Consumo por CI/IDE y agregadores SARIF 2.1.0. |
| `.csv` | Hoja de cálculo para triaje. |

El PDF se renderiza con **WeasyPrint dentro del contenedor Kali**, no en el
host. Si WeasyPrint no está disponible, el resto de formatos se generan igual y
el error queda en `stats.pdf`. El fichero resultante se devuelve al UID/GID del
usuario del host para que se pueda abrir y mover sin `sudo`.

El JSON conserva las claves compatibles de AUDITORIA_PLUS (`target`,
`scanned_at`, `mode`, `hosts`, `findings`, `good_checks`, `proxmox`, `counts`) y
añade `attack`, `frameworks`, `operations`, `tools`, `stats`, `limitations` y
`scope`.

### Comparativa e importación

- `GET /api/compare?base=<scan_id>&target=<scan_id>` devuelve hosts y puertos
  nuevos/retirados/cambiados, hallazgos nuevos/cerrados, cambios de severidad,
  delta de riesgo y técnicas ATT&CK nuevas o desaparecidas. Sin parámetros
  compara los dos últimos escaneos.
- `POST /api/import-report` acepta `{filename, content}` con un informe JSON o
  XML. Reconoce el formato propio de ROVSKA y claves habituales de terceros
  (`hosts`, `assets`, `findings`, `vulnerabilities`, `issues`, `alerts`). El
  escaneo importado se guarda como uno más, se enriquece con ATT&CK/marcos y
  aparece en el panel, la comparativa y las exportaciones.
- El original se conserva en `data/reports/imports/`. Si el informe importado
  comparte objetivo y fecha con otro escaneo, los nombres de salida reciben un
  sufijo para **no sobrescribir la evidencia** del escaneo original.

### Tareas en segundo plano

- `GET /api/tasks` une el estado persistido en SQLite (`scans`, `operations`)
  con los trabajos en memoria (`JOBS`) y devuelve una lista ordenada: primero
  las tareas activas o interrumpidas y después el historial, de más reciente a
  más antigua.
- Cada tarea incluye `id`, `target`, `type` (`scan`, `operation`, `import`,
  `orchestration`), `label`, `status`, `status_label`, `started_at`,
  `finished_at`, `duration_seconds`, `active`, `can_cancel`, `cancel_kind`,
  `operation_id`, `scan_id`, `log_available` y `current` (último paso). El
  payload incluye además `counts` con los totales por estado.
- Estados: `queued` (en cola), `running` (activo), `cancelling` (cancelando),
  `done` (completado), `error` (fallido), `cancelled` (cancelado) e
  `interrupted` (el panel se reinició mientras la tarea estaba activa).
- La cancelación reutiliza `POST /api/scans/<id>/cancel` y
  `POST /api/operations/<id>/cancel`. Las tareas sin registro en la base de
  datos (por ejemplo, una orquestación en curso) se muestran igualmente, pero
  no se pueden cancelar desde esta vista.
- El panel consulta `/api/tasks` cada 5 segundos solo mientras la vista
  **Tareas** está abierta. Si el servidor aún no expone la ruta, reconstruye la
  tabla con `/api/data` para no romper la interfaz.

### Terminal

- `GET /api/terminal` devuelve el estado: `enabled`, `container`, `cwd`,
  `sessions`, `max_sessions`, `idle_timeout` y `reason` (por qué está
  deshabilitado, si aplica).
- `POST /api/terminal` crea la sesión y responde `201` con `id` y un `token`
  efímero. Acepta `{"theme":"<plantilla>"}` para elegir los colores de `ls`
  (tabla blanca limitada a `matrix` y `gruvbox`; cualquier otro valor, o
  ninguno, deja el azul del contenedor). Solo funciona con el runner Docker y
  el contenedor en marcha; si `ROVSKA_API_TOKEN` está definido, exige
  `X-ROVSKA-Token`.
- `GET /api/terminal/<id>/stream?token=<token>&replay=1` abre el SSE de salida.
  `replay=1` reenvía el buffer inicial en memoria; las reconexiones usan
  `replay=0` para no duplicar texto. El evento `end` cierra la sesión.
- `POST /api/terminal/<id>/input` con `{data}` escribe en el PTY (lotes de hasta
  64 KB). `POST /api/terminal/<id>/resize` con `{cols, rows}` ajusta la ventana.
  Ambos usan `X-ROVSKA-Terminal: <token>`.
- `POST /api/terminal/<id>/close?token=<token>` termina la sesión y sus procesos
  dentro del contenedor (también cuando la pestaña se cierra con `sendBeacon`).
- Límites: 4 sesiones simultáneas, 30 minutos de inactividad y buffer de salida
  de 200 KB solo en memoria. No se escribe transcripción ni historial de shell.

### Agenda y alertas por Telegram

- La opción **Agenda** (icono de calendario en la barra superior) abre un panel
  flotante en primer plano: el panel principal queda detrás, atenuado e
  inactivo (`inert`) hasta cerrarla con `Esc` o con la ✕.
- Admite hasta **6 filas**. Cada fila tiene objetivo (IP, CIDR o rango), hora
  local, una acción de la lista desplegable (*Rápido* `quick`, *Completo*
  `full`, *Web* `web`, *Infraestructura* `infra` o *Profundo* `deep`), la
  casilla **TG** (enviar el informe por Telegram) y una recurrencia con solo
  dos opciones: *Una vez* (`once`) o *Semanal* (`weekly`). No hay campos de
  día, mes ni año.
  - **Una vez**: se lanza hoy a la hora elegida o mañana si esa hora ya pasó,
    y se repite cada día a la misma hora mientras siga guardada.
  - **Semanal**: muestra un grid de casillas cuadradas **L-M-X-J-V-S-D**
    (1=lunes … 7=domingo); las casillas marcadas con una X son los días en que
    se lanza el escaneo y las no marcadas se omiten. Debe marcarse al menos un
    día y se repite cada semana, todos los meses, mientras siga guardada.
  - Al crear una fila o cambiar su objetivo, hora, acción, recurrencia o días,
    se reinicia el estado de la última ejecución y se fija un nuevo punto de
    inicio para las ocurrencias.
- `GET /api/schedules` devuelve agenda, acciones, recurrencias disponibles,
  días de la semana (`weekdays`), estado del planificador, próximas ejecuciones,
  últimos envíos a Telegram y escaneos completados recientes.
  `POST /api/schedules` valida y guarda la agenda completa (máximo 6 filas);
  `POST /api/schedules/<id>/delete` elimina una fila. Los objetivos pasan el
  mismo control de alcance que un escaneo manual (autorización expresa para
  rangos públicos).
- El planificador (`rovvska/scheduler.py`) corre en un hilo demonio y revisa
  la agenda cada `ROVSKA_SCHEDULE_POLL_SECONDS` (15 s por defecto). Al vencer
  una fila reclama el slot de forma atómica en SQLite (`last_slot`) y encola el
  escaneo en `JOBS`; si el panel no estaba activo dentro de la ventana de
  gracia (`ROVSKA_SCHEDULE_GRACE_MINUTES`, 15 min), la marca como **Omitida**
  y no la lanza a destiempo. Tras un reinicio, las filas que quedaron en curso
  se reconcilian sin relanzarse.
- Al terminar, el informe se resume y se envía por Telegram (si hay token y
  chat configurados): mensaje principal con fecha/día del escaneo, severidad,
  servicios más vistos, puertos abiertos, CVEs y servicios afectados, hosts con
  más riesgo (en rangos, mostrando nombre de host e IP cuando se conoce),
  resumen MITRE ATT&CK y estado de CVEs no consultadas; gráfica de severidad en
  PNG generada sin dependencias; HTML adjunto y PDF bajo demanda. Si se detecta
  un servicio, puerto, host o fallo nuevo respecto al escaneo anterior del
  mismo objetivo, sube una severidad o aparece una **CVE nueva en un hallazgo
  ya existente**, se envía además una **alerta roja** especial con esa sección
  de CVEs nuevas.
- La pestaña **Simulación Telegram** construye el mismo informe con un escaneo
  real ya completado, añade un ejemplo de servicio/hallazgo/CVE nueva y muestra
  la vista previa (gráfica + mensajes) sin lanzar ningún escaneo. Si Telegram está
  configurado, puede enviarse marcada como simulación (`POST
  /api/schedules/simulate` y `POST /api/telegram/simulation`).
- Variables en `.env`: `ROVSKA_TELEGRAM_BOT_TOKEN`, `ROVSKA_TELEGRAM_CHAT_ID`,
  `ROVSKA_TELEGRAM_ENABLED`, `ROVSKA_TELEGRAM_SEND_PDF`,
  `ROVSKA_SCHEDULE_ENABLED`, `ROVSKA_SCHEDULE_POLL_SECONDS` y
  `ROVSKA_SCHEDULE_GRACE_MINUTES`. El token nunca se guarda en SQLite ni se
  devuelve al navegador; `POST /api/telegram/test` valida la conexión.

---

## Estructura del repositorio

```
ROVSKA/
├── rovvska/               backend (stdlib)
│   ├── tools/             un adaptador por herramienta
│   ├── api.py             HTTP + SSE + estáticos
│   ├── scanner.py         perfiles y orquestación de escaneos
│   ├── analyzer.py        reglas heurísticas y enriquecimiento
│   ├── attack.py          catálogo ATT&CK, matriz y kill chain
│   ├── frameworks.py      PTES/OSSTMM/OWASP/CWE
│   ├── report.py          JSON/XML/HTML/PDF/SARIF/CSV
│   ├── compare.py         diff entre escaneos
│   ├── schedules.py       agenda: acciones, validación y CRUD SQLite
│   ├── scheduler.py       hilo planificador de escaneos programados
│   ├── notify.py          resumen de informe, alerta roja y simulación
│   ├── telegram.py        cliente Bot API (stdlib, multipart)
│   ├── chart.py           gráfica PNG de severidad sin dependencias
│   ├── importer.py        importación JSON/XML
│   ├── orchestrator.py    OpenCode como cerebro
│   ├── terminal.py        PTY dentro del contenedor Kali (SSE + POST)
│   ├── mcp_server.py      servidor MCP por stdio
│   └── cli.py             interfaz de línea de comandos
├── web/                   panel (HTML/CSS/JS) + vendor/xterm.js
├── docker/kali/           Dockerfile, entrypoint y lista de herramientas
├── data/                  base de datos, informes, evidencias y trabajo
├── docs/                  arquitectura, metodología, seguridad y roadmap
├── tests/                 unittest (sin Docker)
├── docker-compose.yml
├── Makefile
├── ARRANQUE.TXT           guía de arranque paso a paso
└── run.sh
```

`README` (sin extensión) contiene las instrucciones originales del proyecto y
no se modifica.

---

## Tests

```bash
./run.sh test
# o
python3 -m unittest discover -s tests -v
```

Los tests usan una base de datos temporal y no requieren Docker. Cubren alcance,
reglas de análisis, ATT&CK, marcos, los formatos de informe (incluido el HTML
paginado del PDF), la comparativa, la importación JSON/XML y los adaptadores con
salidas simuladas (SMB, SNMP y Metasploit).

---

## Configuración

Todas las variables están documentadas en [`.env.example`](.env.example). Las
más relevantes:

| Variable | Defecto | Efecto |
| --- | --- | --- |
| `ROVSKA_RUNNER` | `docker` | `docker` o `local`. |
| `ROVSKA_CONTAINER` | `rovska-kali` | Contenedor donde se ejecutan las herramientas. |
| `ROVSKA_DATA_DIR` | `data/` | Datos y montaje `/data` del contenedor. |
| `ROVSKA_ALLOW_PUBLIC` | `0` | Permite objetivos públicos (exige autorización). |
| `ROVSKA_ALLOWED_CIDRS` | vacío | Si se define, limita los públicos a esos rangos. |
| `ROVSKA_ALLOW_ATTACK` | `0` | Habilita Hydra/Metasploit reales. |
| `ROVSKA_MAX_HOSTS` | `256` | Máximo de hosts por barrido. |
| `ROVSKA_TOOL_TIMEOUT` | `900` | Segundos por herramienta. |
| `ROVSKA_HIBP_ENABLED` | `1` | Comprueba con HIBP si las contraseñas halladas están filtradas. |
| `ROVSKA_HIBP_TIMEOUT` | `8` | Segundos de espera por consulta a HIBP. |
| `ROVSKA_API_TOKEN` | vacío | Si se define, exige `X-ROVSKA-Token` en escrituras. |
| `ROVSKA_HOST` / `ROVSKA_PORT` | `127.0.0.1` / `8780` | Escucha del panel. |

Si cambias `ROVSKA_DATA_DIR`, ejecuta `./run.sh init` **antes** de
`docker compose up`: el montaje del compose sigue esa variable y el directorio
debe existir con permisos del usuario del host. `./run.sh up` ya lo hace.

---

## Limitaciones conocidas

- El SO y el tipo de host se infieren por banners, puertos y MAC; sin root no
  hay fingerprint `-O`.
- Las reglas EOL/CVE son heurísticas: confirma con los avisos del fabricante.
- La asignación exacta IP → invitado de Proxmox requiere DHCP o la API.
- La exposición desde WAN no se puede comprobar desde la LAN.
- Las operaciones ofensivas son `dry-run` salvo autorización expresa.
- ROVSKA no modifica el objetivo salvo que se habilite una operación de ataque.

Siguientes pasos en [`docs/ROADMAP.md`](docs/ROADMAP.md).

---

## Documentación

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — componentes, flujo, base de
  datos, API, MCP y esquema de informe.
- [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md) — PTES, OSSTMM, OWASP, CWE,
  ATT&CK, severidad y confianza.
- [`docs/SECURITY.md`](docs/SECURITY.md) — modelo de autorización, alcance,
  aislamiento, datos y uso responsable.
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — mejoras propuestas por prioridad.

---

## Licencia y ética

Uso exclusivo en sistemas propios o con autorización escrita. El operador es
responsable del alcance, de la ventana de pruebas y del tratamiento de los
datos. ROVSKA registra cada comando y cada evidencia para que la auditoría sea
trazable.
