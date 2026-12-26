# ExitLag OSS

Alternativa open source a ExitLag: un túnel UDP multipath de baja latencia, con deduplicación de paquetes, compatible con los anti-cheats modernos.

Proyecto personal para jugar a **Valorant**, **CS2** y **Rainbow Six Siege** desde **Madrid** junto a un colega que juega desde **Argentina**, usando relays gratuitos de **Oracle Cloud Always Free** (región Spain Central, Madrid).

## Objetivos

- **Mejorar la ruta** entre el jugador y el servidor del juego cuando la operadora enruta mal, y reducir la pérdida de paquetes y el jitter mediante duplicación multipath y deduplicación *first-packet-wins*.
- **Compatibilidad con anti-cheat** (Riot Vanguard, BattlEye, EAC, FACEIT AC): captura de tráfico solo con interfaz TUN, **Wintun** en Windows y `/dev/net/tun` en Linux, sin WinDivert, drivers de filtrado propios ni hooks en el proceso del juego.
- **Selección de tráfico por destino**: solo las subredes de los servidores de juego entran al túnel (perfiles en `games.toml`, con modo descubrimiento para Valorant y R6S).
- **Infraestructura a coste cero**: relays en Oracle Cloud Always Free (1 VM en Europa, o 1 en Europa + 1 en Sudamérica para el escenario multipath del colega).
- **IP de salida estable**: solo el relay de egreso habla con el servidor del juego, así que cambiar de ruta no corta la sesión.
- **Implementación en Rust** (workspace Cargo con `tokio`), con cliente Windows/Linux y relay Linux.

## Estado actual

- ✅ Análisis técnico de ExitLag, anti-cheats, ecosistema open source y costes.
- ✅ Diseño técnico del MVP v0.1 (protocolo UDP custom, cliente, relay, laboratorio local y Fase 0 con WireGuard).
- ✅ Protocolo UDP v0.1 y relay de egreso (`crates/proto`, `crates/relay`).
- ✅ Cliente de una ruta para Windows (Wintun) y Linux (TUN), con perfil de Rainbow Six Siege para Europa (`crates/client`). Probado de extremo a extremo en Linux.
- ⏳ Pendiente: probar el cliente en Windows con R6S y BattlEye, y medir si el relay mejora la ruta directa.
- ⏳ Pendiente: multipath, duplicación de paquetes y claves por sesión (fase 2).

## Uso

```bash
# Relay (Linux). Sin --games-config solo reenvía a loopback.
exitlag-relay --listen 0.0.0.0:51821 --psk-file relay.psk --games-config games.toml

# Cliente
exitlag-client probe --relay 51.170.63.198:51821 --psk-file relay-v1.psk   # ¿contesta el relay?
exitlag-client bench --relay 51.170.63.198:51821 --psk-file relay-v1.psk   # directo contra relay
exitlag-client bench ... --json medida.json                                # además, resultado y muestras en JSON
exitlag-client up --game r6s --relay 51.170.63.198:51821 --psk-file relay-v1.psk   # jugar (administrador o root)
exitlag-client up --game r6s ... --dry-run                                 # ver las rutas sin aplicarlas
exitlag-client check-config --config configs/games.toml
exitlag-client discover --input captura.txt                                # destinos UDP de una captura
```

- El relay y el cliente deben usar **el mismo `games.toml`**: el cliente decide qué enruta y el relay qué permite.
- `up` captura por prefijo, así que también recibe tráfico ajeno al juego. Lo saca por la conexión normal (UDP, TCP y ping) y solo manda al relay el UDP del juego.
- Los rangos de Azure cambian cada semana: `scripts/update-azure-cidrs.py` los regenera.
- En Windows, copia `exitlag-client.exe`, `wintun.dll`, `games.toml` y `relay-v1.psk` junto a los `.bat` de [`dist/windows`](dist/windows). Las instrucciones están en `README-PRUEBA.txt`.

Compilación:

```bash
cargo test --workspace
cargo build --release --target x86_64-pc-windows-gnu -p exitlag-client
cargo build --release --target x86_64-unknown-linux-musl -p exitlag-relay
```

## Documentación

| Documento | Contenido |
| --- | --- |
| [docs/01-analisis-exitlag-y-arquitectura.md](docs/01-analisis-exitlag-y-arquitectura.md) | Cómo funciona ExitLag por dentro, captura por proceso y compatibilidad con anti-cheat, transporte/multipath/FEC, comparativa de proyectos open source, arquitectura MVP propuesta, viabilidad y costes (dic. 2026) y fuentes. |
| [docs/02-diseno-tecnico-mvp.md](docs/02-diseno-tecnico-mvp.md) | Diseño técnico del MVP: topología Madrid ↔ Argentina, protocolo UDP custom v0.1, cliente Windows/Linux con Wintun/TUN, relay para Oracle Cloud, workspace Rust, Fase 0 con WireGuard y riesgos. |
| [docs/03-formato-json-bench.md](docs/03-formato-json-bench.md) | Formato del JSON de `exitlag-client bench --json`, con ejemplo, para generar gráficas. |
