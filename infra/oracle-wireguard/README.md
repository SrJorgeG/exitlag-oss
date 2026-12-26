# Relay WireGuard en Oracle Cloud (Fase 0)

Scripts reproducibles para montar el relay WireGuard de la **Fase 0** en una VM Ubuntu 24.04 de Oracle Cloud (Always Free). Sirve para medir si pasar por Oracle Madrid mejora el ping de Jorge (Madrid) y de su colega (Argentina) hacia los servidores europeos de Valorant, CS2 y Rainbow Six Siege, y para comprobar que Wintun convive con Vanguard y BattlEye.

Referencias: issue [#1](https://github.com/SrJorgeG/exitlag-oss/issues/1) y [`docs/02-diseno-tecnico-mvp.md`](../../docs/02-diseno-tecnico-mvp.md) (secciones 4 y «Fase 0»).

> **Subred del túnel.** La VM de Madrid ya está desplegada con `10.88.0.0/24` (servidor `.1`, Jorge `.2`, colega `.3`), así que es el valor por defecto. La spec y el issue #1 mencionan `10.77.0.0/24`; si se prefiere esa, basta con `sudo ./setup-relay.sh --subnet 10.77.0.0/24`.

## Contenido

| Fichero | Para qué sirve |
| --- | --- |
| `setup-relay.sh` | Aprovisiona el relay: paquetes, sysctl, claves del servidor, `wg0`, iptables y servicio. Idempotente. |
| `add-peer.sh` | Da de alta un cliente (`nombre` + `IP/32`), recarga `wg0` en caliente y genera su `.conf`. |
| `99-exitlag-relay.conf` | Parámetros sysctl: `ip_forward`, `fq`, BBR y buffers `rmem`/`wmem`. |

## 1. Abrir el puerto en la Security List de Oracle

Oracle filtra en dos capas: la **Security List** de la VCN y las **iptables** de la imagen Ubuntu. El script abre la segunda; la primera se hace en la consola (o con la CLI de OCI):

1. **Networking → Virtual Cloud Networks →** tu VCN **→ Security Lists → Default Security List**.
2. **Add Ingress Rules**:
   - Source Type: CIDR · **Source CIDR:** `0.0.0.0/0`
   - IP Protocol: **UDP**
   - **Destination Port Range:** `51820-51825`

   Ojo: el rango va en **Destination** Port Range, no en Source.

Con la CLI de OCI, la regla equivalente se añade a la security list de la subred pública.

## 2. Aprovisionar el relay

Copia esta carpeta a la VM y ejecuta:

```bash
scp -r infra/oracle-wireguard ubuntu@<IP_PUBLICA_VM>:~
ssh ubuntu@<IP_PUBLICA_VM>
cd oracle-wireguard
sudo ./setup-relay.sh
```

`setup-relay.sh`:

1. detecta la interfaz pública por defecto (`--iface` para forzarla);
2. instala `wireguard` e `iptables-persistent` si faltan;
3. instala `99-exitlag-relay.conf` en `/etc/sysctl.d/` y lo aplica;
4. genera la clave del servidor en `/etc/wireguard/server.key` (modo 600) solo si no existe; si falta pero hay un `wg0.conf` previo, reutiliza su `PrivateKey`;
5. crea `/etc/wireguard/wg0.conf` con `Address = 10.88.0.1/24`, `ListenPort = 51820` y `MTU = 1380`; si ya existe, conserva los peers y el resto de directivas de `[Interface]` (`PostUp`, `Table`…) y, si algo cambia, guarda la versión anterior en `wg0.conf.bak` (modo 600);
6. inserta en iptables, **justo antes de la regla REJECT** de Oracle y sin tocar SSH:
   - `INPUT -p udp --dport 51820:51825 -j ACCEPT`
   - `FORWARD -i wg0 -j ACCEPT` y `FORWARD -o wg0 -j ACCEPT`
   - `POSTROUTING -t nat -s 10.88.0.0/24 -o <iface> -j MASQUERADE`
7. guarda las reglas con `netfilter-persistent save`;
8. activa `wg-quick@wg0` (si ya estaba activo, recarga con `wg syncconf` sin cortar túneles).

Opciones: `--subnet`, `--port`, `--mtu`, `--iface`, `--skip-install`.

- `--port` solo admite `51820-51825`, el rango que se abre en iptables y en la Security List.
- Los valores se guardan en `/etc/wireguard/exitlag-relay.env` y se reutilizan al reejecutar el script. Precedencia: opción > variable de entorno (`WG_SUBNET`, `WG_PORT`, `WG_MTU`, `WG_IFACE`) > valor guardado > valor por defecto.
- Si cambias el puerto, repite `add-peer.sh` con `--endpoint <IP_PUBLICA_VM>:<puerto>` para cada cliente y vuelve a entregar su `.conf`.

Comprobar:

```bash
sudo wg show
sysctl net.ipv4.ip_forward net.core.default_qdisc net.ipv4.tcp_congestion_control
sudo iptables -S INPUT
sudo iptables -S FORWARD
```

La regla UDP debe aparecer **antes** de la línea `REJECT`.

## 3. Añadir clientes

```bash
sudo ./add-peer.sh jorge-madrid 10.88.0.2/32 --endpoint <IP_PUBLICA_VM>:51820
sudo ./add-peer.sh colega-argentina 10.88.0.3/32 --endpoint <IP_PUBLICA_VM>:51820
```

- Las configuraciones quedan en `/etc/wireguard/clients/<nombre>.conf` (directorio 700, ficheros 600), junto con la clave privada del cliente. Con `--out-dir`, si el directorio ya existe no se cambian sus permisos: solo se avisa si otros usuarios pueden acceder a él.
- El endpoint se recuerda en `/etc/wireguard/clients/.endpoint`, así que en las siguientes altas se puede omitir `--endpoint`.
- El script **no imprime claves privadas**. `--print-config` muestra el `.conf` completo (con la clave privada) solo si se pide expresamente.
- Para recuperar un `.conf`, `scp` directo no sirve: el usuario `ubuntu` no puede leer `/etc/wireguard/clients`. Desde tu equipo (Linux, macOS o WSL) y **fuera del repositorio**:

  ```bash
  (umask 077; ssh ubuntu@<IP_PUBLICA_VM> 'sudo cat /etc/wireguard/clients/jorge-madrid.conf' > ~/jorge-madrid.conf)
  ```

  Entrégalo por un canal privado, nunca por el repositorio.
- Volver a ejecutar `add-peer.sh` con el mismo nombre reutiliza sus claves; si se cambia la IP, se actualiza el peer sin duplicarlo.

En Windows, instala [WireGuard](https://www.wireguard.com/install/), importa el `.conf` y activa el túnel.

## 4. Medir

```powershell
# Windows (PowerShell), SIN túnel: ruta directa hasta el relay (requiere abrir ICMP, ver abajo)
ping -n 100 <IP_PUBLICA_VM>
tracert -d <IP_PUBLICA_VM>

# CON el túnel activo: latencia hasta el relay a través de WireGuard
ping -n 100 10.88.0.1
```

- Con el túnel activo no uses el ping a la IP pública: con `AllowedIPs = 0.0.0.0/0` entra por el propio túnel y no mide la ruta directa.
- La Security List por defecto de Oracle no deja pasar ICMP echo, así que sin túnel el ping a la IP pública no responde. Para la línea base, usa el ping que muestra el juego sin túnel o añade una Ingress Rule de **ICMP tipo 8**.

Anota ping medio, jitter y pérdida, y el ping que muestra cada juego en partida.

## Seguridad

- Ninguna clave privada ni `.conf` de cliente debe entrar en git. Las claves viven solo en `/etc/wireguard` de la VM.
- `AllowedIPs = 0.0.0.0/0` en el cliente enruta todo su tráfico **IPv4** por el relay durante la prueba. IPv6 no va por el túnel: según el cliente, sale directamente por la conexión normal o queda bloqueado.
