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
- ⏳ Pendiente: crear la VM de Oracle Cloud y ejecutar la **Fase 0** (prueba con WireGuard para medir la ruta real y comprobar la convivencia de Wintun con Vanguard y BattlEye).
- ⏳ Pendiente: implementación del código Rust (todavía no hay código).

## Documentación

| Documento | Contenido |
| --- | --- |
| [docs/01-analisis-exitlag-y-arquitectura.md](docs/01-analisis-exitlag-y-arquitectura.md) | Cómo funciona ExitLag por dentro, captura por proceso y compatibilidad con anti-cheat, transporte/multipath/FEC, comparativa de proyectos open source, arquitectura MVP propuesta, viabilidad y costes (dic. 2026) y fuentes. |
| [docs/02-diseno-tecnico-mvp.md](docs/02-diseno-tecnico-mvp.md) | Diseño técnico del MVP: topología Madrid ↔ Argentina, protocolo UDP custom v0.1, cliente Windows/Linux con Wintun/TUN, relay para Oracle Cloud, workspace Rust, Fase 0 con WireGuard y riesgos. |
