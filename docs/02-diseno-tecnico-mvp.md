# ExitLag OSS — Diseño Técnico del MVP

> Especificación de ingeniería para construir en Rust un túnel UDP multipath con deduplicación, pensado para que Jorge (Madrid) y su colega (Argentina) jueguen a Valorant, CS2 y R6S a través de relays gratuitos de Oracle Cloud.

## Contenido

- [Decisiones de partida](#decisiones-de-partida)
- [1. Topología de red (Madrid ↔ Argentina)](#1-topología-de-red-madrid--argentina)
  - [Flujo de paquetes y IP de salida estable](#flujo-de-paquetes-y-ip-de-salida-estable)
- [2. Protocolo de transporte UDP custom (v0.1)](#2-protocolo-de-transporte-udp-custom-v01)
  - [Framing binario](#framing-binario)
  - [Cifrado, nonce y anti-replay](#cifrado-nonce-y-anti-replay)
  - [Multipath y deduplicación O(1)](#multipath-y-deduplicación-o1)
  - [Telemetría de ruta](#telemetría-de-ruta)
- [3. Cliente Windows/Linux compatible con anti-cheat](#3-cliente-windowslinux-compatible-con-anti-cheat)
  - [games.toml y descubrimiento de destinos](#gamestoml-y-descubrimiento-de-destinos)
  - [Laboratorio local con netns y tc netem](#laboratorio-local-con-netns-y-tc-netem)
- [4. Relay Linux para Oracle Cloud Always Free](#4-relay-linux-para-oracle-cloud-always-free)
- [5. Workspace Rust y hoja de ruta por fases](#5-workspace-rust-y-hoja-de-ruta-por-fases)
  - [Fase 0: prueba rápida con WireGuard](#fase-0-prueba-rápida-con-wireguard)
- [Riesgos y cuestiones abiertas](#riesgos-y-cuestiones-abiertas)

## Decisiones de partida

| Aspecto | Decisión |
| --- | --- |
| **Lenguaje** | Rust (workspace Cargo), runtime `tokio` |
| **Captura de tráfico** | Interfaz TUN: Wintun en Windows, `/dev/net/tun` en Linux. Sin drivers de filtrado ni hooks. |
| **Transporte** | UDP propio sobre UDP, cifrado con ChaCha20-Poly1305 y clave precompartida (PSK) por usuario |
| **Selección de tráfico** | Por destino: solo las subredes de los servidores de juego entran al túnel |
| **MTU del túnel** | 1380 bytes |
| **Infraestructura** | Oracle Cloud Always Free: 1 VM en Europa (escenario A) o 1 en Europa + 1 en Sudamérica (escenario B) |
| **Estado** | Diseño v0.1 para revisión, 26-12-2026. Todavía no hay código. |

> [!NOTE]
> **Qué puede mejorar y qué no.** Un relay solo ayuda si la ruta de tu operadora es peor que la ruta pasando por él, o si hay pérdida que la duplicación pueda tapar. Nunca baja del mínimo físico: la latencia de ida y vuelta entre São Paulo y Frankfurt que publica Valve para su propia red es de 196 ms. Para CS2 la ganancia esperable es menor, porque Valve ya enruta por Steam Datagram Relay.

## 1. Topología de red (Madrid ↔ Argentina)

### Escenario A · 1 relay EU

```mermaid
flowchart LR
    jorge(["Jorge · Madrid<br/>Cliente Windows"])
    amigo(["Colega · Argentina<br/>Cliente Windows"])
    eu["Relay EU<br/>Oracle Madrid o Frankfurt"]
    game(["Servidor de partida<br/>EU: Valorant, CS2 SDR, R6S"])

    jorge -->|"Túnel UDP, ruta 0"| eu
    amigo -->|"Túnel UDP, ruta 0"| eu
    eu -->|"UDP nativo, IP pública del relay"| game
```

Una sola VM en Europa hace de entrada y de salida. Cada cliente tiene una única ruta, así que aquí solo cabe la duplicación 2x por la misma ruta. El colega entra en Europa por el relay, y el servidor de partida ve siempre la IP pública de esa VM.

### Escenario B · SA + EU

```mermaid
flowchart LR
    jorge(["Jorge · Madrid<br/>Cliente Windows"])
    amigo(["Colega · Argentina<br/>Cliente Windows"])
    sa["Relay SA · tránsito<br/>Oracle São Paulo o Santiago"]
    eu["Relay EU · egreso<br/>Oracle Madrid o Frankfurt"]
    game(["Servidor de partida<br/>EU: Valorant, CS2 SDR, R6S"])

    amigo -->|"Ruta 1"| sa
    sa -->|"Tramo SA a EU"| eu
    amigo -->|"Ruta 0, directa"| eu
    jorge -->|"Ruta 0"| eu
    eu -->|"UDP nativo, IP pública del relay EU"| game
```

El colega tiene dos rutas hacia el mismo relay de egreso: la directa a EU (ruta 0) y la encadenada por SA (ruta 1). Las dos copias llegan al relay EU, que se queda con la primera y descarta la otra. Como solo el relay EU habla con el servidor de partida, la IP de salida no cambia aunque el cliente alterne de ruta. Jorge sigue con una sola ruta, porque desde Madrid un rodeo por Sudamérica solo añadiría latencia.

| Escenario | Quién | Rutas del cliente | Relay de egreso |
| --- | --- | --- | --- |
| A · 1 relay EU | Jorge | 1: directa al relay EU | Relay EU |
| A · 1 relay EU | Colega | 1: directa al relay EU | Relay EU |
| B · SA + EU | Jorge | 1: directa al relay EU | Relay EU |
| B · SA + EU | Colega | 2: directa al relay EU y encadenada por SA | Relay EU |

### Flujo de paquetes y IP de salida estable

```mermaid
sequenceDiagram
    participant juego as Juego (PC del colega)
    participant cli as Cliente (TUN + rutas)
    participant sa as Relay SA (solo tránsito)
    participant eu as Relay EU (egreso + NAT)
    participant srv as Servidor (partida)

    juego->>cli: Paquete IP/UDP hacia el servidor
    cli->>eu: DATA seq=N por ruta 0
    cli->>sa: DATA seq=N copia por ruta 1
    sa->>eu: Reenvía la copia, hop=1
    eu->>srv: Primera copia: UDP nativo desde IP:puerto fijos
    Note over eu: La segunda copia de seq=N llega después y se descarta
    srv-->>eu: Respuesta al IP:puerto del relay
    eu-->>cli: DATA de bajada por ruta 0
    eu-->>sa: DATA de bajada copia, ruta 1
    sa-->>cli: Reenvía la copia
    cli-->>juego: Primera copia escrita en el TUN
```

1. El juego envía un datagrama UDP al servidor. Como el destino cae en una subred de `games.toml`, la tabla de rutas lo manda a la interfaz TUN y lo lee el cliente.
2. El cliente le asigna el siguiente `seq_num` de la sesión, lo cifra y lo envía por cada ruta activa. Si la duplicación está apagada, solo usa la mejor ruta según la telemetría.
3. El relay SA es de tránsito: valida el tag, incrementa `hop` y reenvía el datagrama tal cual al relay EU por el tramo entre relays. No descifra el payload ni abre sockets hacia el juego.
4. El relay EU descifra, aplica la deduplicación y entrega solo la primera copia. La saca por el socket NAT asociado a `(session_id, dst_ip, dst_port)`, que conserva su puerto de origen durante toda la sesión.
5. El servidor responde a la IP pública y al puerto del relay EU. El relay busca a qué sesión pertenece ese socket, cifra la respuesta y la manda al cliente, duplicada por las dos rutas si toca.
6. El cliente deduplica, escribe el paquete IP en el TUN y el sistema lo entrega al juego.

La IP de salida es estable porque la decide solo el relay de egreso, y cada flujo hacia un servidor sale siempre por el mismo socket. Si el colega pasa de la ruta directa a la encadenada, o su operadora le cambia la IP pública, el relay EU actualiza la dirección de retorno de esa ruta, pero el socket que ve el servidor no cambia. Por eso el relay SA nunca hace de egreso en el escenario B.

## 2. Protocolo de transporte UDP custom (v0.1)

Cada datagrama del túnel lleva una cabecera fija de 22 bytes en claro pero autenticada, el payload cifrado y una etiqueta de 16 bytes. Todos los enteros van en big-endian (orden de red).

### Framing binario

| Offset | Bytes | Campo | Contenido |
| ---: | ---: | --- | --- |
| 0 | 1 | ver_flags | Bits 7–4: versión = 1. Bits 3–0: flags. Bit 0 DUP (copia redundante), bit 1 CHAIN (va hacia otro relay), bit 2 DOWN (sentido relay → cliente). Bit 3 reservado a 0. |
| 1 | 1 | type | 0x01 DATA, 0x02 PROBE, 0x03 PROBE_ACK, 0x04 KEEPALIVE. 0x05 CLOSE y 0x06 PATH_CTRL quedan reservados para fases posteriores. |
| 2 | 4 | session_id | Identificador aleatorio de 32 bits que genera el cliente al arrancar. Va en claro para que el relay encuentre la sesión antes de descifrar. |
| 6 | 4 | seq_num | Número de secuencia por sesión y sentido, común a todas las rutas. Una copia duplicada lleva el mismo seq_num que el original. |
| 10 | 1 | path_id | Ruta por la que viaja este datagrama: 0 directa, 1 encadenada por SA, 2–255 reservadas. |
| 11 | 1 | hop | Saltos de relay que lleva el paquete. El cliente lo pone a 0 y cada relay de tránsito lo incrementa. Si pasa de 3, se descarta (evita bucles). |
| 12 | 8 | timestamp_us | Reloj monotónico local del emisor, en microsegundos. Solo se compara con ecos del mismo emisor, así que no hace falta sincronizar relojes. |
| 20 | 2 | payload_len | Longitud del payload en claro. Tras cifrar, el payload ocupa lo mismo porque ChaCha20 es un cifrado de flujo. |
| 22 | N | payload | Paquete IP completo leído del TUN (DATA), o los campos propios de PROBE, PROBE_ACK y KEEPALIVE. Va cifrado. |
| 22 + N | 16 | tag | Etiqueta Poly1305. Cubre la cabecera de 22 bytes (como datos asociados) y el payload. |

Sobrecarga total: 22 + 16 = 38 bytes de túnel, más 28 bytes de IP y UDP exteriores, 66 bytes en total. Con una MTU de enlace de 1500 quedan 1434 bytes para el paquete interior, y con PPPoE (1492) quedan 1426. La MTU de 1380 deja margen para encapsulados del operador móvil o de CGNAT.

| Tipo | Payload en claro | Uso |
| --- | --- | --- |
| DATA 0x01 | Paquete IP completo | Tráfico del juego en ambos sentidos |
| PROBE 0x02 | probe_id (4) + seq_echo_max (4) | Sonda de ruta; también sirve de latido |
| PROBE_ACK 0x03 | probe_id (4) + t1_echo (8) + t_recv (8) + t_send (8) | Eco de la sonda con las marcas del otro extremo, para separar RTT de red y tiempo de proceso |
| KEEPALIVE 0x04 | vacío | Mantiene abierta la NAT del router cuando no hay sondas ni tráfico |

### Cifrado, nonce y anti-replay

- Algoritmo: ChaCha20-Poly1305 (RFC 8439), clave de 32 bytes por usuario, una PSK para Jorge y otra para el colega. El relay prueba las PSK configuradas; con dos usuarios el coste es nulo.
- Datos asociados: los 22 bytes de cabecera. Así nadie puede cambiar `session_id`, `seq_num`, `path_id` o `hop` sin invalidar el tag.
- Nonce de 12 bytes: `session_id` (4) + `seq_num` (4) + `path_id` (1) + sentido (1) + `type` (1) + 0 (1). Las copias de un mismo paquete salen por `path_id` distintos, así que nunca se repite nonce con la misma clave.
- Sentido: 0 para cliente → relay y 1 para relay → cliente, porque cada lado lleva su propio contador de secuencia.
- Al reconectar, el cliente genera un `session_id` nuevo. Si por un reinicio se repitiera un `session_id` con la misma clave, habría reutilización de nonce: para cerrarlo, la fase 2 deriva la clave de sesión con HKDF a partir de la PSK y un valor aleatorio intercambiado al inicio.
- Anti-replay: la misma ventana de deduplicación descarta secuencias ya vistas o anteriores a la ventana.

### Multipath y deduplicación O(1)

Cada receptor (cliente y relay de egreso) mantiene por sesión y sentido una ventana deslizante: el `seq_num` más alto aceptado y un bitset de 128 bits. El bit i indica si se recibió `max_seq − i`. Los relays de tránsito no deduplican.

| Caso | Condición | Acción |
| --- | --- | --- |
| Paquete nuevo | seq > max_seq | Desplazar el bitset (seq − max_seq) bits, marcar el bit 0, actualizar max_seq y entregar |
| Copia tardía | seq dentro de la ventana y su bit ya está a 1 | Descartar y contar como duplicado |
| Adelantado por otra ruta | seq dentro de la ventana y su bit está a 0 | Marcar el bit y entregar |
| Demasiado antiguo | seq ≤ max_seq − 128 | Descartar y contar como fuera de ventana |

- Coste O(1): desplazar 128 bits son dos palabras de 64 bits, sin recorrer estructuras.
- Por qué 128 y no 64: a 128 ticks por segundo, 64 paquetes son medio segundo de margen; 128 cubren un segundo y absorben diferencias grandes entre rutas sin falsos descartes.
- First-packet-wins: el primer ejemplar que llega y autentica se entrega al momento. No hay buffer de reordenación, así que el túnel no añade espera; el juego ya tolera paquetes desordenados porque usa su propia numeración.
- Hay una ventana por sentido: subida en el relay de egreso y bajada en el cliente.

| Modo | Cuándo duplica | Por dónde |
| --- | --- | --- |
| off | Nunca | Solo la mejor ruta |
| selective (por defecto) | Payload DATA < 512 B, o pérdida > 0,5 %, o jitter > 15 ms en la mejor ruta | La segunda mejor ruta; con una sola ruta, por la misma |
| always | Todo DATA | Las dos mejores rutas |

Los paquetes de juego suelen ser pequeños, así que el umbral de 512 B cubre casi todo el tráfico de partida y deja fuera descargas o actualizaciones. Con pérdida independiente p en cada ruta, duplicar por dos rutas baja la pérdida efectiva a p²: un 2 % pasa a un 0,04 %. El coste es doblar el tráfico, que sigue siendo mínimo: dos jugadores generan bastante menos de 1 Mbps incluso duplicando.

### Telemetría de ruta

- Cada extremo envía un PROBE por ruta cada 250 ms mientras hay partida y cada 500 ms en reposo. El otro extremo responde con PROBE_ACK por la misma ruta.
- RTT de una muestra: tiempo local de recepción menos el `timestamp_us` que se envió en el PROBE y vuelve en `t1_echo`.
- RTT suavizado con EWMA: srtt ← srtt + (muestra − srtt) / 8.
- Jitter según RFC 3550: J ← J + (|D| − J) / 16, donde D es la diferencia entre los retardos relativos de dos paquetes consecutivos.
- Pérdida en ventana móvil: de los últimos 64 PROBE enviados por ruta, proporción sin PROBE_ACK tras 2 × srtt. En datos, además, se cuentan los huecos de `seq_num` que no cubrió ninguna ruta.
- Puntuación de ruta: srtt + 4 × jitter + 200 ms × pérdida. La ruta con menor puntuación es la principal; el cambio exige una mejora de al menos un 10 % sostenida 3 s para evitar oscilaciones.
- Ruta caída: sin PROBE_ACK durante 2 s. El tráfico pasa a la otra ruta sin renegociar la sesión.

## 3. Cliente Windows/Linux compatible con anti-cheat

### Por qué no WinDivert ni hooks

- WinDivert y cualquier captura por proceso necesitan un driver de filtrado o inyectarse en el proceso del juego, justo el tipo de comportamiento que vigilan los anti-cheat en modo kernel.
- WinDivert se apoya en un driver que habría que cargar aparte; Wintun es el adaptador virtual firmado que ya usa WireGuard y se comporta como una tarjeta de red más.
- Con TUN no se toca el juego: el sistema enruta hacia el adaptador solo los destinos elegidos, y el cliente trabaja en espacio de usuario.
- Riesgo residual: ningún enfoque garantiza compatibilidad futura. La Fase 0 con WireGuard, que también usa Wintun, sirve para comprobarlo en Valorant y R6S antes de escribir el cliente.

### Windows con Wintun

1. **Crear el adaptador.** Cargar `wintun.dll` firmada y crear el adaptador `ExitLagOSS` con la API de Wintun. Requiere permisos de administrador.
2. **Configurar la interfaz.** Asignar una IP privada al adaptador (por ejemplo `10.77.0.2/32`) y fijar MTU 1380 con `netsh interface ipv4 set subinterface`.
3. **Guardar la ruta al relay.** Antes de tocar nada, añadir una ruta /32 hacia cada IP de relay por la puerta de enlace física, para que el propio túnel no se enrute dentro de sí mismo.
4. **Enrutar los juegos.** Añadir una ruta por cada CIDR del perfil activo de `games.toml` con la interfaz `ExitLagOSS` y métrica baja.
5. **Mover paquetes.** Leer del TUN, filtrar por protocolo y puerto del perfil, cifrar y enviar por UDP. Lo que vuelve se descifra, se deduplica y se escribe en el TUN.
6. **Limpiar al salir.** Borrar las rutas añadidas y cerrar el adaptador, también si el proceso termina de forma inesperada, guardando la lista de rutas en disco para restaurar al arrancar.

> **Implementado en la fase 1 (cambios frente a este diseño):**
>
> - La red del túnel es `10.99.0.2/24` y todo se configura con la API de IP Helper, no con `netsh`: el perfil de R6S tiene 927 prefijos.
> - No hay ruta `/32` hacia el relay. Su IP se resta de los prefijos y los sockets del cliente van atados a la interfaz física (`IP_UNICAST_IF`), así que no quedan rutas ajenas que limpiar.
> - No se guarda la lista de rutas en disco: cuelgan del adaptador Wintun, que desaparece con el proceso.
> - Lo capturado que no es del juego sale por la conexión normal con un NAT en espacio de usuario. TCP pasa por un proxy transparente (smoltcp), porque Windows no permite enviar TCP por sockets en bruto.

### Linux con TUN

- Crear la interfaz con `/dev/net/tun` (crate `tun` o ioctl `TUNSETIFF` con `IFF_TUN | IFF_NO_PI`), `ip addr add` y `ip link set dev exitlag0 mtu 1380 up`.
- Rutas: `ip route add <cidr> dev exitlag0` por cada prefijo del perfil, y `ip route add <ip_relay>/32 via <puerta_enlace>` para proteger el túnel.
- Opcional con `nftables`: marcar solo UDP hacia los puertos del perfil y mandar el resto por la ruta normal, si un prefijo compartido arrastra tráfico que no es del juego.
- Jorge juega en Windows 11 y en CachyOS, así que el cliente Linux le sirve también para probar en su propio equipo.

### games.toml y descubrimiento de destinos

Solo CS2 tiene prefijos verificables: Valve publica la lista de relays de Steam Datagram Relay. Riot y Ubisoft no publican las IP de sus servidores de partida. Los prefijos propios de Riot (AS6507) no garantizan ser los de los servidores de Valorant, que en buena parte se han alojado en AWS. Por eso Valorant empieza con la lista vacía y se rellena observando una partida real. R6S usa los rangos oficiales de Azure West Europe y North Europe, donde PlayFab aloja sus servidores; las fuentes están en `configs/games.toml`. El ejemplo siguiente es el diseño original: el fichero vigente es `configs/games.toml`.

```toml
# configs/games.toml
# Perfiles de destino que el cliente enruta por el túnel.
# Solo CS2 lleva prefijos, y son reales: salen de la configuración pública de
# Steam Datagram Relay para CS2 (appid 730), revisión 1797464577, consultada el 26-12-2026:
# https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730
# Valorant y R6S no publican los prefijos de sus servidores de partida, así que
# sus listas empiezan vacías y se rellenan con el modo descubrimiento.

[defaults]
tunnel_mtu = 1380
dup_mode = "selective"      # off | selective | always

[games.cs2]
name = "Counter-Strike 2"
note = "El cliente habla con los relays SDR de Valve, no directamente con el servidor de partida."
udp_ports = ["27015-27140"]
cidrs = [
  # Relays SDR en Europa
  "155.133.246.0/24", # Madrid
  "155.133.226.0/24", # Frankfurt
  "162.254.197.0/24", # Frankfurt
  "89.222.108.0/24",  # Frankfurt (Datapacket)
  "155.133.248.0/24", # Ámsterdam
  "185.25.182.0/24",  # París
  "162.254.196.0/24", # Londres
  "146.66.155.0/24",  # Viena
  "155.133.230.0/24", # Varsovia
  "162.254.198.0/24", # Estocolmo (Kista)
  "155.133.252.0/24", # Estocolmo (Bromma)
  # Relays SDR en Sudamérica (por si la partida cae allí)
  "155.133.255.0/24", # Buenos Aires
  "155.133.227.0/24", # São Paulo
  "155.133.249.0/24", # Santiago
  "155.133.244.0/24", # Lima
]
source = "sdr-api"
refresh = "al arrancar el cliente, si hay red"

[games.valorant]
name = "Valorant"
udp_ports = ["7000-8000", "8180-8181"]   # puertos del cliente publicados por Riot Support
cidrs = []                               # se rellena con 'exitlag discover'
source = "discover"

[games.r6s]
name = "Rainbow Six Siege"
udp_ports = ["3074", "6015", "10000-10099"]  # atribuidos a Ubisoft Support; confirmar en partida
cidrs = []                                   # se rellena con 'exitlag discover'
source = "discover"
```

Modo descubrimiento: se capturan los destinos UDP mientras se juega y el cliente agrupa las IP vistas en prefijos /24, que se revisan antes de añadirlos al perfil. Comandos para obtener esa lista:

```bash
# Windows, PowerShell como administrador, durante una partida
pktmon filter remove
pktmon filter add JuegoUDP -t UDP
pktmon start -c
# ... jugar 2-3 minutos ...
pktmon stop
pktmon etl2txt PktMon.etl -o juego.txt
Select-String -Path juego.txt -Pattern '\d+\.\d+\.\d+\.\d+\.\d+ > \d+\.\d+\.\d+\.\d+\.\d+' | Select-Object -First 40

# Linux
sudo tcpdump -ni any udp -c 500 -nn
```

### Laboratorio local con netns y tc netem

```mermaid
flowchart LR
    c["ns cliente<br/>exitlag-client + juego simulado"]
    net["ns red<br/>tc netem: latencia, jitter, pérdida"]
    sa["ns relay SA<br/>exitlag-relay tránsito"]
    eu["ns relay EU<br/>exitlag-relay egreso"]
    srv(["ns servidor<br/>eco UDP tipo juego"])

    c -->|"veth"| net
    net -->|"perfil ar-eu"| sa
    net -->|"perfil ar-eu-malo"| eu
    sa -->|"tramo SA a EU"| eu
    eu -->|"UDP nativo"| srv
```

Todo corre en el PC de desarrollo o en este entorno con Docker o network namespaces, sin coste. `crates/lab` genera tráfico UDP con el tamaño y la cadencia de un juego (unos 100–128 paquetes por segundo) y mide RTT, jitter, pérdida y reordenación extremo a extremo. Criterio para pasar a Oracle: con 2 % de pérdida por ruta, la duplicación debe dejar la pérdida vista por el juego por debajo del 0,1 % sin añadir más de 1 ms de latencia propia.

```bash
# lab/netem.sh — dentro del namespace que hace de "internet"
# Uso: ./netem.sh <interfaz> <perfil>
#   ar-eu   : Argentina -> Europa, 80 ms por sentido (≈160 ms RTT), jitter 10 ms, 2 % pérdida
#   ar-eu-malo: ruta mala del ISP, 110 ms por sentido, jitter 25 ms, 5 % pérdida
#   md-eu   : Madrid -> relay EU, 8 ms por sentido, jitter 1 ms, 0,1 % pérdida
IF=$1
case $2 in
  ar-eu)      sudo tc qdisc replace dev "$IF" root netem delay 80ms 10ms distribution normal loss 2% ;;
  ar-eu-malo) sudo tc qdisc replace dev "$IF" root netem delay 110ms 25ms distribution normal loss 5% ;;
  md-eu)      sudo tc qdisc replace dev "$IF" root netem delay 8ms 1ms loss 0.1% ;;
  limpio)     sudo tc qdisc del dev "$IF" root 2>/dev/null || true ;;
esac
tc qdisc show dev "$IF"
```

## 4. Relay Linux para Oracle Cloud Always Free

| Aspecto | Detalle |
| --- | --- |
| **Binario** | `exitlag-relay`, un solo proceso `tokio` con sockets UDP no bloqueantes |
| **Puerto de clientes** | UDP 51821 |
| **Puerto entre relays** | UDP 51822, solo en el relay EU y limitado a la IP del relay SA |
| **Roles** | `egress` (habla con el servidor del juego) o `transit` (solo reenvía al egreso) |
| **Tamaño** | Cabe de sobra en la VM AMD Micro de 1 GB; ARM A1 si hay capacidad |

### Sesiones y NAT estable

- Tabla de sesiones: `session_id` → PSK del usuario, ventanas de deduplicación por sentido, rutas conocidas (`path_id` → dirección de origen vista, con su última actividad) y métricas.
- Tabla NAT: `(session_id, dst_ip, dst_port)` → socket UDP propio, enlazado a un puerto efímero. El primer paquete hacia un destino crea el socket; los siguientes reutilizan el mismo, así que el servidor ve siempre la misma IP y el mismo puerto.
- Retorno: cada socket NAT tiene una tarea que recibe respuestas, comprueba que vienen del destino esperado, las cifra con el `seq_num` de bajada de la sesión y las envía por las rutas activas del cliente.
- Aprendizaje de dirección: si llega un paquete válido desde una IP o puerto nuevos en una ruta, se actualiza la dirección de retorno de esa ruta. Solo se acepta tras validar el tag.
- Expiración: un flujo NAT caduca tras 60 s sin tráfico; una sesión, tras 180 s sin paquetes ni sondas. La limpieza corre cada 10 s.
- Destinos permitidos: el relay de egreso solo reenvía a los prefijos y puertos de `games.toml`, para que no se pueda usar como proxy abierto.
- Tránsito: el relay SA valida el tag con la PSK, incrementa `hop` y reenvía por un socket hacia el relay EU. No guarda estado NAT.

### Firewall y kernel

```bash
# 1) Consola de Oracle: Networking > Virtual Cloud Networks > <VCN> > Security Lists > Default
#    Add Ingress Rules:
#      Source 0.0.0.0/0 · IP Protocol UDP · Destination Port Range 51821 (túnel custom)
#      Source 0.0.0.0/0 · IP Protocol UDP · Destination Port Range 51822 (solo relay EU, tramo entre relays)
#    (51820/UDP solo si se mantiene la prueba de WireGuard de la Fase 0)

# 2) Dentro de la VM Ubuntu
sudo iptables -I INPUT -p udp --dport 51821 -j ACCEPT
sudo iptables -I INPUT -p udp --dport 51822 -j ACCEPT
sudo netfilter-persistent save
# Alternativa si la VM usa ufw y está activo:
# sudo ufw allow 51821/udp && sudo ufw allow 51822/udp

# 3) Tuning de kernel: /etc/sysctl.d/99-exitlag.conf
sudo tee /etc/sysctl.d/99-exitlag.conf > /dev/null <<'EOF'
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.core.netdev_max_backlog = 5000
net.core.default_qdisc = fq
EOF
sudo sysctl --system
```

Oracle aplica el firewall en dos capas: la Security List de la VCN y las iptables de la imagen Ubuntu, que por defecto rechazan todo salvo SSH. Hay que abrir el puerto en las dos. Además, las cuentas Always Free pueden ver reclamada una VM que pase 7 días casi inactiva; jugar con regularidad o pasar la cuenta a Pay-As-You-Go sin salirse de los límites gratuitos evita esa reclamación.

## 5. Workspace Rust y hoja de ruta por fases

```text
exitlag-oss/
├── Cargo.toml              # workspace
├── configs/
│   ├── games.toml          # perfiles de destino por juego
│   ├── client.toml         # relays, rutas, PSK (fuera de git), modo de duplicación
│   └── relay.toml          # rol (egress | transit), puertos, peers, timeouts
├── crates/
│   ├── proto/              # framing, AEAD, ventana de deduplicación, telemetría, sin E/S
│   │   └── src/{lib.rs, frame.rs, crypto.rs, dedup.rs, stats.rs, probe.rs}
│   ├── relay/              # binario del servidor para Oracle
│   │   └── src/{main.rs, sessions.rs, nat.rs, forward.rs, config.rs}
│   ├── client/             # binario del cliente Windows/Linux + TUI
│   │   ├── src/{main.rs, tun_windows.rs, tun_linux.rs, routes_windows.rs, routes_linux.rs, paths.rs, tui.rs, discover.rs}
│   │   └── wintun/wintun.dll
│   └── lab/                # utilidades de prueba: generador UDP tipo juego, medidor de pérdida y jitter
├── lab/
│   ├── docker-compose.yml  # cliente, red, relay SA, relay EU, servidor de juego simulado
│   └── netem.sh
└── docs/
    └── protocolo-v0.1.md
```

| Crate | Dependencias previstas | Responsabilidad |
| --- | --- | --- |
| proto | `chacha20poly1305`, `bytes`, `hkdf` | Codificar y decodificar tramas, cifrar, deduplicar y calcular métricas. Sin red, para probarlo con tests unitarios. |
| relay | `proto`, `tokio`, `serde`, `toml`, `tracing` | Sesiones, NAT estable, tránsito y egreso |
| client | `proto`, `tokio`, `wintun`, `tun`, `ratatui`, `toml` | TUN, rutas, rutas múltiples, descubrimiento y TUI |
| lab | `tokio` | Generador de tráfico y medidor para el laboratorio |

### Fase 0: prueba rápida con WireGuard

Antes de escribir el túnel propio, WireGuard mide la ruta real a través de Oracle y comprueba que Wintun convive con Vanguard y BattlEye. Además, en la consola del juego se compara el ping con y sin túnel.

1. **Abrir el puerto en Oracle.** En la Security List de la VCN, añadir una regla de entrada UDP 51820 desde 0.0.0.0/0.
2. **Instalar y configurar el servidor.** Ejecutar el bloque siguiente en la VM. Genera las claves del servidor y de los dos clientes.
3. **Preparar los clientes.** Instalar WireGuard para Windows, crear un túnel con la configuración de cliente y activarlo. Pasar `jorge.key` y `amigo.key` por un canal privado, nunca por un repositorio.
4. **Medir.** Hacer ping y traceroute a la VM sin túnel y con túnel, y anotar el ping que muestra cada juego en una partida.

```bash
# En la VM de Oracle (Ubuntu 22.04/24.04), como usuario ubuntu
sudo apt update && sudo apt install -y wireguard iptables-persistent

umask 077
wg genkey | tee server.key | wg pubkey > server.pub
wg genkey | tee jorge.key  | wg pubkey > jorge.pub
wg genkey | tee amigo.key  | wg pubkey > amigo.pub

IFACE=$(ip route show default | awk '{print $5; exit}')
echo "Interfaz de salida: $IFACE"

sudo tee /etc/wireguard/wg0.conf > /dev/null <<EOF
[Interface]
Address = 10.77.0.1/24
ListenPort = 51820
PrivateKey = $(cat server.key)
PostUp = iptables -t nat -A POSTROUTING -s 10.77.0.0/24 -o $IFACE -j MASQUERADE; iptables -A FORWARD -i wg0 -j ACCEPT; iptables -A FORWARD -o wg0 -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s 10.77.0.0/24 -o $IFACE -j MASQUERADE; iptables -D FORWARD -i wg0 -j ACCEPT; iptables -D FORWARD -o wg0 -j ACCEPT

[Peer]
# Jorge
PublicKey = $(cat jorge.pub)
AllowedIPs = 10.77.0.2/32

[Peer]
# Colega (Argentina)
PublicKey = $(cat amigo.pub)
AllowedIPs = 10.77.0.3/32
EOF
sudo chmod 600 /etc/wireguard/wg0.conf

echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-exitlag.conf
sudo sysctl --system

# Las imágenes Ubuntu de Oracle traen reglas iptables que rechazan lo que no sea SSH
sudo iptables -I INPUT -p udp --dport 51820 -j ACCEPT
sudo netfilter-persistent save

sudo systemctl enable --now wg-quick@wg0
sudo wg show
```

```ini
# exitlag-jorge.conf  (para el colega: misma plantilla con amigo.key y Address 10.77.0.3/32)
[Interface]
PrivateKey = <contenido de jorge.key>
Address = 10.77.0.2/32
MTU = 1380

[Peer]
PublicKey = <contenido de server.pub>
Endpoint = <IP_PUBLICA_VM_ORACLE>:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

```bash
# Windows (PowerShell), primero SIN túnel y luego CON el túnel activo
ping -n 100 <IP_PUBLICA_VM_ORACLE>
tracert -d <IP_PUBLICA_VM_ORACLE>
ping -n 100 10.77.0.1

# Linux
ping -c 100 <IP_PUBLICA_VM_ORACLE>
mtr -rwzc 100 <IP_PUBLICA_VM_ORACLE>
```

`AllowedIPs = 0.0.0.0/0` manda todo el tráfico por el túnel, que es lo más simple para medir. Si al colega le molesta para otras cosas, se puede limitar a los prefijos de `games.toml` cuando estén completos.

### Fases de implementación

| Fase | Título | Detalle | Alcance |
| --- | --- | --- | --- |
| 1 | MVP del túnel con una ruta | `proto` con framing, AEAD y tests; relay de egreso con NAT estable; cliente Windows con Wintun y Linux con TUN; rutas desde `games.toml`; modo descubrimiento. Se valida en el laboratorio y después en Oracle contra la línea base de la Fase 0. | Una ruta |
| 2 | Multipath, deduplicación y telemetría | Dos rutas por cliente, ventana de 128 bits con first-packet-wins, duplicación selectiva, sondas, EWMA, jitter RFC 3550 y pérdida en ventana móvil. TUI con `ratatui` que muestra por ruta RTT, jitter, pérdida, duplicados descartados y ruta activa. | Dos rutas |
| 3 | Encadenamiento SA ↔ EU y conmutación automática | Relay SA en modo tránsito, `hop` y flag CHAIN, selección de ruta por puntuación con histéresis, detección de ruta caída en 2 s y cambio sin cortar la sesión ni cambiar la IP de salida. | Escenario B |

## Riesgos y cuestiones abiertas

| Tema | Riesgo | Cómo se trata |
| --- | --- | --- |
| Destinos de Valorant y R6S | No hay lista pública de prefijos | Modo descubrimiento durante una partida real |
| CS2 | Valve ya optimiza la ruta con SDR | Medir en la Fase 0; puede que no mejore |
| Ruta del colega | Si su operadora ya va bien, el relay no aporta | Comparar ping directo y por relay antes de seguir |
| Anti-cheat | Cambios futuros de Vanguard o BattlEye | Solo Wintun y TUN; probar en la Fase 0 |
| PSK | Hay que repartir la clave al colega | Un fichero por usuario fuera de git; HKDF por sesión en la Fase 2 |
| Oracle | Falta de capacidad ARM y reclamación por inactividad | Usar AMD Micro si hace falta; uso regular o Pay-As-You-Go |
| Capacidad de la VM | La AMD Micro tiene 50 Mbps de red | Suficiente: el tráfico de dos jugadores es muy inferior |
