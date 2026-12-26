# Formato JSON de `exitlag-client bench`

`exitlag-client bench --json <fichero>` guarda la medida completa, con todas las muestras, para generar documentación y gráficas. La tabla en pantalla no cambia. En Windows, `bench-r6s.bat` lo hace siempre y crea `bench-r6s-AAAAMMDD-HHMMSS.json` en su carpeta.

```bash
exitlag-client bench --relay 51.170.63.198:51821 --psk-file relay-v1.psk --json medida.json
```

- UTF-8 sin BOM, con sangría. Si el fichero existe, se sustituye.
- La carpeta tiene que existir; se comprueba antes de medir.
- También se escribe si el relay no contesta, aunque la orden termine con error.
- No contiene la PSK ni la IP del equipo. Sí contiene la dirección del relay.
- La hora del nombre que pone `bench-r6s.bat` es la local; `timestamp` va en UTC.

## Campos

Los tiempos están en milisegundos, con tres decimales como máximo.

| Campo | Tipo | Contenido |
| --- | --- | --- |
| `schema_version` | entero | Versión del formato, ahora `1`. Sube si hay un cambio incompatible; añadir campos no lo es |
| `tool`, `tool_version` | texto | Programa y versión |
| `timestamp` | texto | Inicio de la medida, ISO 8601 en UTC |
| `relay` | texto | `ip:puerto` del relay |
| `parameters` | objeto | `count`, `interval_ms`, `timeout_ms` |
| `probe` | objeto | Sondas PROBE, solo el tramo equipo → relay: `stats`, `samples` y `jitter_rfc3550_ms` |
| `targets[]` | lista | Un elemento por destino |

Cada elemento de `targets`:

| Campo | Contenido |
| --- | --- |
| `target` | `ip:puerto` |
| `name` | Descripción si es un destino por defecto; si no, `null` |
| `protocol` | `dns`, `ntp` o `echo`, según el puerto |
| `probe` | Copia de `probe.stats`. Las sondas se hacen una vez y son comunes a todos los destinos |
| `direct`, `relay` | Cada ruta de extremo a extremo: `stats` y `samples` |
| `delta` | Relay menos directo: `avg_ms`, `p95_ms`, `jitter_ms`. En negativo, el relay es mejor |

`stats`:

| Campo | Contenido |
| --- | --- |
| `sent`, `received`, `lost`, `loss_pct` | Enviadas, recibidas a tiempo, perdidas y porcentaje de pérdida |
| `min_ms`, `avg_ms`, `median_ms`, `max_ms` | Mínimo, media, mediana y máximo |
| `p95_ms` | Percentil 95, por rango más cercano |
| `jitter_ms` | Media de las diferencias absolutas entre respuestas consecutivas, sin contar las perdidas |

`samples[]`, en orden de envío:

| Campo | Contenido |
| --- | --- |
| `seq` | Posición, desde 0 |
| `sent_offset_ms` | Momento del envío, contado desde `timestamp`. Es comparable entre rutas y destinos |
| `rtt_ms` | Ida y vuelta, o `null` si se perdió o llegó después de `timeout_ms` |

## A tener en cuenta

- **`null` no es 0.** Sin respuestas, las estadísticas son `null`. El jitter necesita al menos dos respuestas, y `delta` necesita datos en las dos rutas.
- **Calentamiento.** Antes de `seq` 0 se envía por cada ruta una pregunta que no se cuenta ni se exporta. Por eso el primer `sent_offset_ms` de un destino no es 0.
- **Dos jitter en `probe`.** `stats.jitter_ms` usa la misma fórmula que las rutas. `jitter_rfc3550_ms` es el valor suavizado que muestra la tabla.
- **No sumes `probe` a `relay`.** `relay` ya es el recorrido completo: equipo → relay → destino y vuelta.

## Ejemplo

Cifras inventadas, con `--count 3` y un solo destino:

```json
{
  "schema_version": 1,
  "tool": "exitlag-client",
  "tool_version": "0.1.0",
  "timestamp": "2026-12-26T17:20:31.123Z",
  "relay": "51.170.63.198:51821",
  "parameters": { "count": 3, "interval_ms": 500, "timeout_ms": 1000 },
  "probe": {
    "stats": {
      "sent": 3, "received": 3, "lost": 0, "loss_pct": 0.0,
      "min_ms": 9.0, "avg_ms": 9.133, "median_ms": 9.1, "p95_ms": 9.3, "max_ms": 9.3,
      "jitter_ms": 0.25
    },
    "jitter_rfc3550_ms": 0.03,
    "samples": [
      { "seq": 0, "sent_offset_ms": 0.2, "rtt_ms": 9.1 },
      { "seq": 1, "sent_offset_ms": 501.1, "rtt_ms": 9.3 },
      { "seq": 2, "sent_offset_ms": 1001.0, "rtt_ms": 9.0 }
    ]
  },
  "targets": [
    {
      "target": "20.101.57.9:123",
      "name": "Azure West Europe (región de R6S), NTP",
      "protocol": "ntp",
      "probe": {
        "sent": 3, "received": 3, "lost": 0, "loss_pct": 0.0,
        "min_ms": 9.0, "avg_ms": 9.133, "median_ms": 9.1, "p95_ms": 9.3, "max_ms": 9.3,
        "jitter_ms": 0.25
      },
      "direct": {
        "stats": {
          "sent": 3, "received": 2, "lost": 1, "loss_pct": 33.333,
          "min_ms": 41.2, "avg_ms": 41.6, "median_ms": 41.6, "p95_ms": 42.0, "max_ms": 42.0,
          "jitter_ms": 0.8
        },
        "samples": [
          { "seq": 0, "sent_offset_ms": 501.3, "rtt_ms": 41.2 },
          { "seq": 1, "sent_offset_ms": 1001.2, "rtt_ms": null },
          { "seq": 2, "sent_offset_ms": 1501.4, "rtt_ms": 42.0 }
        ]
      },
      "relay": {
        "stats": {
          "sent": 3, "received": 3, "lost": 0, "loss_pct": 0.0,
          "min_ms": 38.4, "avg_ms": 38.633, "median_ms": 38.6, "p95_ms": 38.9, "max_ms": 38.9,
          "jitter_ms": 0.4
        },
        "samples": [
          { "seq": 0, "sent_offset_ms": 751.2, "rtt_ms": 38.4 },
          { "seq": 1, "sent_offset_ms": 1251.3, "rtt_ms": 38.9 },
          { "seq": 2, "sent_offset_ms": 1751.1, "rtt_ms": 38.6 }
        ]
      },
      "delta": { "avg_ms": -2.967, "p95_ms": -3.1, "jitter_ms": -0.4 }
    }
  ]
}
```

Para una gráfica temporal, usa `sent_offset_ms` en el eje X y `rtt_ms` en el Y, y deja un hueco en cada `null`.
