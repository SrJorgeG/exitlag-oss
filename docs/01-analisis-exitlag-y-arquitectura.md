# ExitLag Open Source: Análisis Técnico y Arquitectura

> Estudio en profundidad sobre cómo opera ExitLag a nivel de red, el impacto de los anti-cheats modernos en la captura de tráfico, comparativa de piezas open source reutilizables y propuesta de arquitectura MVP con costes reales a diciembre de 2026.

## Contenido del informe

1. [Cómo funciona ExitLag por dentro](#1-cómo-funciona-exitlag-por-dentro)
2. [Captura por proceso y Anti-Cheat](#2-captura-de-tráfico-por-proceso-y-compatibilidad-con-anti-cheat)
3. [Transporte, Multipath y FEC](#3-transporte-multipath-y-mitigación-de-packet-loss--jitter)
4. [Comparativa Open Source](#4-comparativa-de-proyectos-open-source-existentes)
5. [Propuesta de Arquitectura MVP](#5-propuesta-de-arquitectura-mvp-exitlag-oss)
6. [Viabilidad y costes reales](#6-viabilidad-y-costes-reales-de-infraestructura-dic-2026)
7. [Fuentes verificadas](#7-fuentes-verificadas)

> [!NOTE]
> **Veredicto de viabilidad técnica.** Construir el plano de datos multipath en Rust con relays propios (BYO-VPS) es totalmente viable y barato (~10 EUR/mes para 2 nodos en Europa). El verdadero cuello de botella no es la red ni el túnel: es la captura de tráfico por proceso en Windows compatible con anti-cheats de kernel (Riot Vanguard, FACEIT AC) y la firma EV + Microsoft WHCP del driver.

## 1. Cómo funciona ExitLag por dentro

*ExitLag no acelera la fibra: sustituye el enrutamiento BGP por defecto de tu ISP por un túnel privado con múltiples caminos simultáneos.*

```mermaid
flowchart LR
    game(["Proceso del juego<br/>UDP / TCP sockets"])
    driver["Driver de filtrado<br/>Captura por PID / ejecutable"]
    popA["Relay A (ISP/Carrier 1)<br/>Ruta primaria"]
    popB["Relay B (ISP/Carrier 2)<br/>Ruta redundante"]
    egress{"PoP de Egreso<br/>Deduplicación + IP fija"}
    srv(["Servidor de juego<br/>Ve 1 sola IP estable"])

    game -->|"Hook local"| driver
    driver -->|"Paquete #N"| popA
    driver -.->|"Copia #N"| popB
    popA -->|"Peering Tier-1"| egress
    popB -.->|"Peering alt."| egress
    egress -->|"Primero en llegar"| srv
```

A nivel de red, ExitLag intercepta únicamente los sockets del ejecutable del juego mediante un driver de filtrado en Windows y encapsula esos paquetes hacia su malla de servidores (PoPs) repartidos cerca de los centros de datos de los juegos. Su tecnología central, ExitLag Multipath, envía simultáneamente los paquetes por dos o más rutas distintas y selecciona dinámicamente el camino con menor RTT, menor jitter y menor pérdida de paquetes.

### Cuándo baja el ping o mejora la estabilidad de verdad

- **Mal peering del ISP local:** tu operadora da un rodeo geográfico (p. ej. Madrid → París → Londres → Fráncfort) por acuerdos de tránsito baratos y un relay directo acorta saltos.
- **Congestión en horas punta** en el tránsito del ISP hacia el proveedor del juego (p. ej. Riot Direct o AWS Fráncfort).
- **Pérdida de paquetes intermitente o picos de jitter:** la duplicación multipath permite que si se pierde un paquete en la Ruta A, llegue la copia de la Ruta B sin esperar retransmisión.

### Límites físicos: cuándo NO puede bajar el ping

- **Límite de la velocidad de la luz en fibra** (~200 km/ms ida y vuelta ≈ 10 ms cada 1.000 km): si tu ISP ya tiene ruta directa y limpia, ningún túnel puede bajar el ping mínimo físico.
- **Problemas en la última milla** (Wi-Fi saturado, bufferbloat en el router doméstico, saturación de tu propia línea o nodo DOCSIS/4G congestionado): ambos caminos salen por el mismo enlace roto.
- **Overhead mínimo de encapsulación y reenvío:** si la ruta directa del ISP ya es óptima, añadir un salto extra por un relay añade entre 1 y 4 ms.

## 2. Captura de tráfico por proceso y compatibilidad con Anti-Cheat

*Elegir mal la capa de captura en Windows garantiza bloqueos inmediatos por Riot Vanguard o FACEIT AC.*

### Windows (WFP / Wintun / WinDivert)

| Enfoque en Windows | Mecanismo | Ventajas | Riesgo Anti-Cheat / Firma |
| --- | --- | --- | --- |
| WFP Callout Driver + Wintun (estilo Mullvad) | Driver KMDF (`mullvad/win-split-tunnel`) redirige bind/sockets por ruta de proceso; tráfico sale por adaptador TUN (`Wintun` de WireGuard). | Aislamiento atómico por proceso, propaga a procesos hijos, no inyecta DLLs en el juego. | ✅ Bajo si está firmado por Microsoft (WHCP/Attestation) |
| Wintun / TUN puro + routing por IP/puerto | Interfaz virtual L3 (`Wintun`, ya firmado por WireGuard) con rutas hacia las subredes de los servidores de juego. | Cero driver propio que firmar o mantener; compatible con todos los anti-cheats. | ✅ Muy bajo (tráfico de red estándar) |
| WinDivert (`WinDivert64.sys`) | Driver WFP de propósito general (LGPLv3) que desvía y reinyecta paquetes arbitrarios desde espacio de usuario. | API sencillísima para prototipar rápido filtrado L3/L4 en Windows. | ❌ Alto: bloqueado con frecuencia por anti-cheats por usarse en cheats de red (lag-switch/packet-edit) |

### Linux (cgroups v2 / eBPF / TUN)

| Enfoque en Linux | Mecanismo | Ventajas | Notas de despliegue |
| --- | --- | --- | --- |
| cgroups v2 + `nftables` + `fwmark` + TUN | Se lanza el juego en un cgroup v2 concreto (`systemd-run --scope` o PID), `nftables` marca paquetes por `meta cgroup` y `ip rule` los manda a una tabla con interfaz TUN. | Cero módulos kernel fuera de árbol, 100% nativo en Linux moderno (CachyOS, Arch, Ubuntu) y usado por Mullvad VPN. | ✅ Estándar recomendado para Linux |
| eBPF (`cgroup_skb` / `cgroup/connect4`) | Programas eBPF adjuntos al cgroup del proceso que inspeccionan o redirigen sockets UDP/TCP antes del stack de red. | Overhead mínimo, control granular por socket y telemetría directa en kernel. | ⚠️ Requiere `CAP_BPF` / `CAP_NET_ADMIN` |

### Compatibilidad real con Anti-Cheats de kernel

| Anti-Cheat | Juegos ejemplo | Carga | Requisitos de seguridad | Impacto en ExitLag OSS |
| --- | --- | --- | --- | --- |
| Riot Vanguard | Valorant, League of Legends | En el arranque de Windows (boot) | TPM 2.0, Secure Boot, HVCI / Memory Integrity en muchos equipos | ❌ Bloquea drivers no firmados, test-signing y drivers vulnerables/genéricos; exige driver WHCP/Microsoft o solo Wintun. |
| FACEIT AC | CS2 (plataforma FACEIT) | En el arranque de Windows | Secure Boot, TPM 2.0, lista estricta de Forbidden Drivers | ❌ Rechaza carga de drivers con capacidades genéricas de intercepción/memoria; Wintun y VPNs estándar pasan si no inyectan. |
| Easy Anti-Cheat (EAC) | Fortnite, Apex Legends, Rust | Al abrir el juego | Integridad de procesos y módulos cargados | ⚠️ Tolera VPNs y Wintun; puede bloquear WinDivert o hooks que alteren sockets dentro del proceso. |
| BattlEye | PUBG, Rainbow Six Siege, DayZ | Al abrir el juego | Escaneo de drivers y archivos cargados por el proceso | ⚠️ Bloquea DLLs inyectadas y ciertos drivers de captura si los asocia a manipulación de red. |
| RICOCHET | Call of Duty (Warzone, BO6/BO7, MW) | Al abrir el juego | Driver kernel activo solo durante la sesión | ⚠️ Tolera túneles de red limpios (VPN/TUN), vigila interacción directa con memoria o hooks del juego. |

> [!WARNING]
> **El muro real de Windows en 2026: firma EV + Microsoft WHCP.** Con Secure Boot y HVCI activos, Windows 10/11 solo carga drivers de kernel firmados por la propia Microsoft a través del Windows Hardware Developer Program (Partner Center). Además, desde abril de 2026 Windows está retirando la confianza por defecto a drivers antiguos de cross-signing. Para firmar un driver propio (como un fork de `mullvad/win-split-tunnel`) hace falta una entidad legal, un certificado EV Code Signing (entre 226 y 600 USD/año según autoridad: Certum ~226–290 USD, SSL.com ~299–499 USD, Sectigo/DigiCert ~400–600 USD) y pasar la certificación HLK (WHCP) para producción (la firma por Attestation está catalogada solo para pruebas). Conclusión práctica para el MVP: evitar escribir un driver kernel propio al principio usando `Wintun` (ya firmado por WireGuard) con routing por rangos IP de servidores de juego en Windows, y `cgroups v2` + `nftables` en Linux.

## 3. Transporte, Multipath y Mitigación de Packet Loss / Jitter

*El protocolo del túnel debe evitar a toda costa el Head-of-Line blocking y mantener una IP de salida constante.*

| Protocolo | Overhead y latencia | Soporte Multipath / FEC | Adecuación para ExitLag OSS |
| --- | --- | --- | --- |
| UDP custom ligero (estilo gaming tunnel) | Mínimo: cabecera de 8–16 bytes (`session_id`, `seq_num`, `path_id`, flags) + AEAD opcional (ChaCha20-Poly1305). | Control total sobre duplicación por paquete, FEC XOR/Reed-Solomon y sondas de RTT. | ✅ Óptimo para el data-plane propio |
| WireGuard (L3 UDP) | Muy bajo (~32 bytes overhead), implementación en kernel Linux y Rust (`BoringTun`). | No soporta multipath simultáneo nativo ni FEC; habría que montarlo encima o modificarlo. | ✅ Excelente para fase 1 (single-path / failover) |
| QUIC / MASQUE (`CONNECT-UDP`) | Mayor complejidad y cabecera (TLS 1.3 + QUIC), pero usa datagramas sin HoL blocking y sobrevive bien a NAT rebinding. | Multipath QUIC en estandarización y soporte nativo de migración de conexión; menos flexible para FEC a medida. | ⚠️ Útil para traversar redes restrictivas, menos ligero que UDP custom |

### Cómo implementar Multipath real sin tirar la sesión del juego

La mayoría de servidores de juegos autentican la sesión UDP por la tupla IP origen + puerto origen. Si el cliente cambia de relay de salida en mitad de una partida, el servidor descarta los paquetes o te expulsa. La solución obligatoria es separar el relay de tránsito (entrada) del nodo de egreso (salida): ambos caminos convergen en un único PoP de egreso cercano al servidor del juego, que mantiene una única IP pública y puerto NAT hacia el juego.

#### Duplicación 2x + Deduplicación

- El cliente añade un número de secuencia monotónico (`seq_num`, 32 bits) a cada datagrama del juego y lo envía a la vez por Ruta A y Ruta B.
- El nodo de egreso mantiene una ventana deslizante (bitmap de 64–256 bits por sesión): reenvía al juego el primer paquete que llega y descarta el duplicado.
- Latencia efectiva: `min(RTT_A, RTT_B)` en cada paquete individual, eliminando micro-cortes sin esperar timeouts.
- Coste: exactamente el doble de tráfico (2x) en ambos sentidos.

#### FEC (Forward Error Correction)

- Agrupa K paquetes de datos y genera M paquetes de paridad (XOR simple o Reed-Solomon, como en `UDPspeeder` / `tinyfecVPN`).
- Con FEC XOR (p. ej. K=4, M=1) el overhead baja al 25%, pero si se pierde el paquete 1 hay que esperar a que llegue el 4 y la paridad para reconstruirlo.
- Ese retardo de bloque (fec-delay) añade jitter en juegos con tickrate alto (64–128 Hz).
- Recomendación: usar duplicación 2x para tráfico de juego (muy bajo volumen, ~0,5–1 Mbps) y reservar FEC solo para enlaces móviles/4G con >3% de pérdida.

| Aspecto | Detalle |
| --- | --- |
| **Telemetría continua** | Sondas UDP ligeras cada 250–500 ms entre cliente, relays de entrada y nodo de egreso midiendo RTT p50/p95, jitter RFC 3550 y pérdida en ventana de 10 s. |
| **Conmutación con histéresis** | Cambiar de ruta solo si la alternativa mejora el score compuesto (RTT + 2×jitter + 50×loss%) en al menos un 10–15% durante 3 ventanas seguidas, evitando flapping. |
| **Mismo retorno simétrico** | En sentido bajada (juego → cliente), el nodo de egreso duplica los paquetes del servidor por los dos túneles activos y el cliente deduplica localmente. |

## 4. Comparativa de proyectos Open Source existentes

*Ningún proyecto OSS maduro reúne hoy todas las piezas de ExitLag, pero casi todos los bloques base ya existen.*

Categorías: **Túneles y Split-Tunnel**, **Multipath y FEC**, **Gaming OSS**.

| Proyecto | Categoría | Lenguaje / Base | Qué resuelve | Qué reutilizar | Qué le falta para ExitLag OSS |
| --- | --- | --- | --- | --- | --- |
| WireGuard | Túneles y Split-Tunnel | C / Rust (BoringTun) | Túnel L3 UDP ultrarrápido y cifrado | Protocolo de cifrado y data-plane base | Sin multipath activo, sin FEC ni routing por proceso |
| mullvad/win-split-tunnel | Túneles y Split-Tunnel | C (KMDF + WFP) | Driver Windows de split tunneling por proceso (GPLv3) | Referencia exacta para capturar procesos vía WFP sin WinDivert | Requiere firma EV + Microsoft Partner Center si se modifica |
| sing-box | Túneles y Split-Tunnel | Go | Proxy/túnel universal con TUN, rules por proceso y múltiples protocolos | Motor de reglas por proceso y manejo de TUN multiplataforma | Orientado a evasión/proxy, no a duplicación UDP sub-milisegundo |
| OpenMPTCPRouter | Multipath y FEC | OpenWrt / C / Go | Agregación de múltiples WAN (MPTCP + Shadowsocks/Glorytun UDP) | Patrón de agregación en VPS de salida con IP pública única | Pensado para router completo, no cliente ligero por juego |
| UDPspeeder / tinyfecVPN | Multipath y FEC | C++ | Túnel UDP con Forward Error Correction (Reed-Solomon) y duplicación | Implementación real de FEC Reed-Solomon y envío redundante de paquetes | Sin multipath entre 2 relays distintos ni captura por proceso |
| Tailscale / Headscale | Túneles y Split-Tunnel | Go | Malla WireGuard + NAT traversal + DERP relays | Control-plane ligero, gestión de claves y descubrimiento de nodos | Relays DERP van sobre TCP/HTTP; no optimiza rutas BGP para gaming |
| omdezo/lowpath | Gaming OSS | Open Source (GitHub) | Optimizador gaming OSS con multipath relays y duplicación de paquetes | Diseño de arquitectura de relays multipath y medición honesta de ping/loss | Proyecto muy incipiente (0 estrellas a dic. 2026); requiere auditoría y madurez |
| Del-Iternenko/pingless | Gaming OSS | Open Source (Windows) | Alternativa OSS a ExitLag con routing por app sin TUN (VLESS/WG/relays) | UX orientada a juegos y selección de rutas por aplicación | Enfocado a Windows y protocolos proxy; sin ecosistema de relays ni driver WHCP |

### Piezas listas para reutilizar

- ✅ `Wintun` (adaptador TUN de WireGuard firmado por Microsoft) para plano de datos en Windows.
- ✅ `cgroups v2` + `nftables` + `tun` en Linux (arquitectura probada por Mullvad VPN).
- ✅ `mullvad/win-split-tunnel` como base de código abierta si en Fase 2 se financia la firma EV + WHCP.
- ✅ Algoritmos de deduplicación y FEC inspirados en `UDPspeeder` / `tinyfecVPN` y diseños de `OpenMPTCPRouter`.

### Qué falta por construir

- ❌ Data-plane ligero en Rust con cabecera multipath mínima (`seq_num`, deduplicación por bitmap y soporte de 2+ túneles simultáneos hacia un mismo nodo de egreso).
- ❌ Control-plane de descubrimiento y medición de rutas (RTT/jitter/loss) con selección automática e histéresis.
- ❌ Base de datos comunitaria de rangos IP / puertos de servidores de juegos (para operar sin driver kernel propio en Windows Fase 1).
- ❌ UI ligera (Tauri o CLI + tray) con métricas honestas de ping directo vs ping por túnel.

## 5. Propuesta de Arquitectura MVP (ExitLag OSS)

*Diseño pensado para iterar rápido en modo BYO-VPS (el usuario despliega 1 o 2 VPS propios en 5 minutos con Docker).*

```mermaid
flowchart LR
    cli["Cliente local (Rust)<br/>TUN + Deduplicador + Sonda"]
    r1["Relay Entrada A<br/>Ej. Vultr Madrid / OVH"]
    r2["Relay Entrada B<br/>Ruta directa al egreso"]
    eg{"Nodo Egreso (Rust)<br/>Hetzner / OVH Fráncfort"}
    gs(["Servidor de juego<br/>IP única de egreso"])

    cli -->|"Túnel UDP #1"| r1
    cli -.->|"Túnel UDP #2"| r2
    r1 -->|"Salto optimizado"| eg
    r2 -.->|"Camino directo"| eg
    eg -->|"NAT estable"| gs
```

| Aspecto | Decisión |
| --- | --- |
| **Lenguaje del data-plane** | Rust (`tokio` + `socket2` + `tun-rs` / `wintun`): sin pausas de Garbage Collector, memoria segura y latencia de microsegundos. |
| **Cifrado del túnel** | Noise Protocol / ChaCha20-Poly1305 (o modo sin cifrado opcional en pruebas de laboratorio, ya que muchos juegos ya cifran su capa UDP). |
| **Interfaz y orquestación** | Daemon CLI en Rust + UI opcional en Tauri (bajo consumo de RAM en segundo plano mientras se juega) + despliegue de relays en un solo binario/Docker. |
| **Despliegue de relays** | Binario estático Linux (`x86_64` y `aarch64`) o contenedor Docker con `docker compose` y configuración declarativa en TOML. |

```text
[ Cabecera UDP Multipath propuesta — 16 bytes ]
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Ver (4) | Flags (4) | PathID (8)   |     SessionID (16)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       SequenceNumber (32)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    TimestampMs (32) / AuthTag                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Payload IP/UDP del juego ...                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

1. **Fase 1 — MVP Funcional (Linux + Windows vía Wintun por subredes).** Construir el binario cliente y relay en Rust con soporte de 2 rutas UDP simultáneas, deduplicación por `SequenceNumber`, métricas RTT/jitter/loss en vivo y despliegue BYO-VPS con Docker. En Linux usa `cgroups v2` + `nftables`; en Windows usa `Wintun` + rutas por rangos IP de juegos (cero problemas de anti-cheat y cero coste de firma EV).
2. **Fase 2 — Enrutamiento inteligente y base comunitaria de juegos.** Añadir conmutación automática con histéresis, modo FEC opcional para conexiones con alta pérdida y un repositorio comunitario de perfiles de juegos (subredes de Riot, Valve, AWS, Cloudflare).
3. **Fase 3 — Captura nativa por proceso en Windows (opcional).** Si el proyecto crece y consigue financiación/patrocinio (p. ej. Open Collective), empaquetar un driver WFP basado en `mullvad/win-split-tunnel` con certificado EV y certificación Microsoft WHCP para no depender de rangos IP.

## 6. Viabilidad y costes reales de infraestructura (dic. 2026)

*Precios públicos verificados a diciembre de 2026 (sin IVA). Ajusta el consumo para estimar el tráfico real por jugador.*

El tráfico de un videojuego online es muy bajo comparado con vídeo o descargas (entre 45 y 400 MB/hora según el título y tickrate), por lo que incluso con duplicación 2x multipath un VPS europeo económico soporta decenas o cientos de jugadores simultáneos antes de acercarse a su cuota mensual.

### Calculadora de tráfico por jugador

Fórmula usada en el informe interactivo:

```text
monthlyGbPerGamer   = (avgMbPerHour × horasPorDía × 30 × multiplicador) / 1024
multiplicador       = 2,15 con duplicación Multipath 2x (envío redundante por 2 rutas + ~15% overhead de cabeceras y sondas)
                    = 1,08 sin duplicación
gamersPerHetzner    = floor((20 × 1024) / monthlyGbPerGamer)   # solo por cuota de tráfico (20 TB/mes UE)
coste BYO-VPS       = 5,99 EUR (Hetzner CX23) + 3,81 EUR (OVH VPS-1) = 9,80 EUR/mes (sin IVA)
coste por gamer     = 9,80 / 100 = 0,10 EUR/mes (100 usuarios, comunidad pequeña)
```

Consumo medio por hora usado: CS2 (180–400 MB/h) → 290 MB/h · Valorant (200–300 MB/h) → 250 MB/h · League of Legends (45–120 MB/h) → 85 MB/h · Fortnite / Apex (~100 MB/h) → 100 MB/h.

| Juego | Horas/día | Duplicación Multipath 2x | Tráfico mensual por gamer | Gamers por 1 Hetzner CX23 |
| --- | --- | --- | --- | --- |
| CS2 | 2 | Sí | 36,5 GB | ~560 |
| CS2 | 2 | No | 18,4 GB | ~1115 |
| CS2 | 4 | Sí | 73,1 GB | ~280 |
| CS2 | 4 | No | 36,7 GB | ~557 |
| CS2 | 6 | Sí | 109,6 GB | ~186 |
| CS2 | 6 | No | 55,1 GB | ~371 |
| Valorant | 2 | Sí | 31,5 GB | ~650 |
| Valorant | 2 | No | 15,8 GB | ~1294 |
| **Valorant (vista por defecto)** | **4** | **Sí** | **63,0 GB** | **~325** |
| Valorant | 4 | No | 31,6 GB | ~647 |
| Valorant | 6 | Sí | 94,5 GB | ~216 |
| Valorant | 6 | No | 47,5 GB | ~431 |
| League of Legends | 2 | Sí | 10,7 GB | ~1912 |
| League of Legends | 2 | No | 5,4 GB | ~3807 |
| League of Legends | 4 | Sí | 21,4 GB | ~956 |
| League of Legends | 4 | No | 10,8 GB | ~1903 |
| League of Legends | 6 | Sí | 32,1 GB | ~637 |
| League of Legends | 6 | No | 16,1 GB | ~1269 |
| Fortnite / Apex | 2 | Sí | 12,6 GB | ~1625 |
| Fortnite / Apex | 2 | No | 6,3 GB | ~3236 |
| Fortnite / Apex | 4 | Sí | 25,2 GB | ~812 |
| Fortnite / Apex | 4 | No | 12,7 GB | ~1618 |
| Fortnite / Apex | 6 | Sí | 37,8 GB | ~541 |
| Fortnite / Apex | 6 | No | 19,0 GB | ~1078 |

Resumen de métricas para la vista por defecto (Valorant, 4 h/día, duplicación 2x activada):

| Métrica | Valor | Detalle |
| --- | --- | --- |
| Tráfico mensual por gamer | 63,0 GB | Valorant (200–300 MB/h) · 4 h/día |
| Gamers por 1 Hetzner CX23 | ~325 | Solo por cuota de tráfico (20 TB/mes UE) |
| Coste BYO-VPS (2 nodos UE) | 9,80 EUR/mes | 1× Hetzner CX23 + 1× OVH VPS-1 (sin IVA) |
| Coste por gamer (100 usuarios) | 0,10 EUR/mes | Repartiendo 2 nodos en comunidad pequeña |

### Precios de VPS en Europa

| Proveedor y plan | Ubicaciones clave UE | Specs | Tráfico incluido | Precio ref. (sin IVA) | Notas |
| --- | --- | --- | --- | --- | --- |
| Hetzner Cloud (CX23) | Núremberg / Falkenstein / Helsinki | 2 vCPU x86 · 4 GB RAM · 40 GB NVMe | 20 TB incluidos (UE) · ~1 EUR/TB extra | 5,99 EUR/mes | Incluye IPv4, sin IVA (dic. 2026). Reemplaza al retirado CX22. |
| Hetzner Cloud (CAX11) | Núremberg / Falkenstein / Helsinki | 2 vCPU Arm64 · 4 GB RAM · 40 GB NVMe | 20 TB incluidos (UE) · ~1 EUR/TB extra | 6,49 EUR/mes | Incluye IPv4, sin IVA. Arm64 requiere compilar relay para aarch64. |
| OVHcloud (VPS-1) | Gravelines / Estrasburgo / Fráncfort | 2 vCPU · 4 GB RAM · 40 GB NVMe | Tráfico ilimitado en UE/NA | Desde 3,81 EUR/mes | Precio base sin IVA (dic. 2026). Excelente red anti-DDoS y peering UE. |
| OVHcloud (VPS-2) | Gravelines / Estrasburgo / Fráncfort | 4 vCPU · 8 GB RAM · 75 GB NVMe | Tráfico ilimitado en UE/NA | Desde 7,21 EUR/mes | Sin IVA. Margen de CPU para decenas de sesiones concurrentes. |
| Vultr (VC2 1C 1GB) | Madrid / Fráncfort / París / Ámsterdam | 1 vCPU · 1 GB RAM · 25 GB NVMe | 1 TB incluido | 5,00 USD/mes | PoP directo en Madrid; útil como relay de entrada cercano al ISP. |

Comparativa de precio mensual:

| Plan | Precio | Tráfico |
| --- | --- | --- |
| OVHcloud VPS-1 (Fráncfort/UE) | 3,81 EUR/mes | Tráfico ilimitado |
| Vultr VC2 1C 1GB (Madrid/FRA) | ~4,75 EUR/mes (5 USD) | 1 TB incluido |
| Hetzner CX23 (Núremberg/FSN) | 5,99 EUR/mes | 20 TB incluidos |
| Hetzner CAX11 Arm64 (UE) | 6,49 EUR/mes | 20 TB incluidos |
| OVHcloud VPS-2 (4 vCPU / 8 GB) | 7,21 EUR/mes | Tráfico ilimitado |

### Modelos de despliegue comparados

| Modelo | Coste para el usuario | Complejidad operativa | Peering / calidad de ruta | Viabilidad OSS |
| --- | --- | --- | --- | --- |
| Self-hosted / BYO-VPS | 4–10 EUR/mes (1 o 2 VPS propios, compartibles con amigos) | Baja si el despliegue es un `docker compose` en 1 comando | Muy buena si eliges proveedores con buen peering (Hetzner, OVH, Vultr Madrid) | ✅ Ideal para empezar (cero costes fijos para el proyecto) |
| Red comunitaria / federada | 0 EUR o donación voluntaria | Media-alta: abuso de IP (baneos en juegos), DDoS, gestión de confianza entre nodos | Variable según la calidad de los nodos aportados por voluntarios | ⚠️ Viable en grupos cerrados (clanes/amigos), arriesgada abierta al público |
| Servicio gestionado (SaaS OSS) | 3–6 EUR/mes suscripción (vs ExitLag comercial) | Alta: flota multi-región, acuerdos BGP/peering, soporte 24/7, facturación y firma WHCP | Máxima si se alquilan múltiples carriers por región | ⚠️ Solo tras validar el cliente OSS en modo BYO-VPS |

## 7. Fuentes verificadas

1. [How ExitLag Works: The Technology That Eliminates Lag for Gamers](https://www.exitlag.com/blog/how-exitlag-works/) — ExitLag Blog, Jun 2026
2. [mullvad/win-split-tunnel — Mullvad split tunnel KMDF/WFP driver for Windows](https://github.com/mullvad/win-split-tunnel) — GitHub
3. [basil00/WinDivert — Windows Packet Divert (LGPLv3)](https://github.com/basil00/WinDivert) — GitHub
4. [Driver Code Signing Requirements — Windows Hardware Dev Center](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs) — Microsoft Learn, Ago 2026
5. [Sign a Kernel Driver in 2026: EV and Attestation](https://klarseal.com/guides/kernel-driver-signing/) — Klarseal, Oct 2026
6. [Code Signing Certificate Costs (2026 Pricing Comparison)](https://desktopcore.com/compare/code-signing-costs) — DesktopCore, 2026
7. [Vanguard vs. BattlEye vs. EAC vs. FACEIT AC Compared](https://www.privatecore.org/en/guides/anti-cheat-systems-compared/) — PrivateCore, Ago 2026
8. [Forbidden driver error message and blocked drivers](https://support.faceit.com/hc/en-us/articles/360014237259--Forbidden-driver-error-message-and-blocked-drivers) — FACEIT Support
9. [wangyu-/tinyfecVPN — VPN con Forward Error Correction (Reed-Solomon)](https://github.com/wangyu-/tinyfecvpn) — GitHub
10. [Ysurac/openmptcprouter — Agregación MPTCP/UDP en OpenWrt](https://github.com/ysurac/openmptcprouter) — GitHub
11. [omdezo/lowpath — Open-source game network optimizer (multipath relays)](https://github.com/omdezo/lowpath) — GitHub
12. [Del-Iternenko/pingless — Free open-source ExitLag alternative for Windows](https://github.com/Del-Iternenko/pingless) — GitHub
13. [Hetzner Cloud Pricing 2026 (CX23, CAX11 & IPv4)](https://vpsdex.com/en/activity/hetzner-cloud-pricing-2026/) — VPSDEX, Dic 2026
14. [OVH VPS prices in 2026: every plan in one table](https://trackvps.com/ovh-vps) — TrackVPS, Dic 2026
15. [Vultr VPS & Cloud Compute Pricing & Plans (2026)](https://matchvps.com/providers/vultr) — MatchVPS, Dic 2026
