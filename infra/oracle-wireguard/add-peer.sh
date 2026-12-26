#!/usr/bin/env bash
# add-peer.sh — da de alta (o actualiza) un cliente WireGuard en el relay wg0
# y genera su fichero .conf en un directorio privado.
#
# Uso:
#   sudo ./add-peer.sh <nombre> <10.88.0.x/32> --endpoint <IP_PUBLICA_O_DNS>[:puerto] [opciones]
#
# Opciones:
#   --endpoint HOST[:PUERTO]  Dirección pública del relay que usará el cliente (obligatoria
#                             salvo que exista /etc/wireguard/clients/.endpoint).
#   --out-dir DIR             Directorio de salida (por defecto /etc/wireguard/clients). Si no
#                             existe se crea con modo 700; si existe, no se tocan sus permisos.
#   --dns LISTA               DNS del cliente (por defecto "1.1.1.1, 8.8.8.8"; "none" para omitirlo).
#   --print-config            Muestra el .conf generado por stdout, INCLUIDA la clave privada.
#                             Úsalo solo en una terminal privada.
#
# Idempotente: si el cliente ya existe se reutilizan sus claves y no se duplica el peer.
# Por defecto nunca imprime claves privadas.

set -euo pipefail

WG_DIR=/etc/wireguard
WG_CONF="$WG_DIR/wg0.conf"
ENV_FILE="$WG_DIR/exitlag-relay.env"

OUT_DIR="$WG_DIR/clients"
ENDPOINT=""
DNS="1.1.1.1, 8.8.8.8"
PRINT_CONFIG=0

log() { printf '[add-peer] %s\n' "$*" >&2; }
die() { printf '[add-peer] ERROR: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

[[ $EUID -eq 0 ]] || die "ejecuta el script como root: sudo $0 ..."
[[ -f "$WG_CONF" ]] || die "no existe $WG_CONF; ejecuta antes setup-relay.sh"

if [[ -f "$ENV_FILE" ]]; then
  # shellcheck source=/dev/null
  source "$ENV_FILE"
fi
SUBNET="${WG_SUBNET:-10.88.0.0/24}"
PORT="${WG_PORT:-51820}"
MTU="${WG_MTU:-1380}"

positional=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --endpoint) ENDPOINT="${2:?falta valor para --endpoint}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:?falta valor para --out-dir}"; shift 2 ;;
    --dns) DNS="${2:?falta valor para --dns}"; shift 2 ;;
    --print-config) PRINT_CONFIG=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --*) die "opción desconocida: $1 (usa --help)" ;;
    *) positional+=("$1"); shift ;;
  esac
done

[[ ${#positional[@]} -eq 2 ]] || { usage >&2; die "se esperan <nombre> <ip/32>"; }
NAME="${positional[0]}"
CLIENT_CIDR="${positional[1]}"

[[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$ ]] || die "nombre inválido: usa letras, números, '-' o '_' (máx. 32)"
# Octeto 0-255 sin ceros a la izquierda (bash los interpretaría en octal).
OCTET='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
[[ "$CLIENT_CIDR" =~ ^($OCTET\.){3}$OCTET/32$ ]] || die "la IP debe ser válida, sin ceros a la izquierda y con máscara /32 (p. ej. ${SUBNET%0/24}2/32)"

CLIENT_IP="${CLIENT_CIDR%/32}"
PREFIX="${SUBNET%.*}"          # 10.88.0.0/24 -> 10.88.0
[[ "${CLIENT_IP%.*}" == "$PREFIX" ]] || die "$CLIENT_IP no pertenece a la subred $SUBNET"
host_octet="${CLIENT_IP##*.}"
(( host_octet >= 2 && host_octet <= 254 )) || die "el último octeto debe estar entre 2 y 254 (la .1 es el servidor)"

if [[ -z "$ENDPOINT" && -s "$OUT_DIR/.endpoint" ]]; then
  ENDPOINT=$(<"$OUT_DIR/.endpoint")
fi
[[ -n "$ENDPOINT" ]] || die "indica el endpoint público del relay con --endpoint <IP>:$PORT"
if [[ "$ENDPOINT" != *:* ]]; then
  ENDPOINT="$ENDPOINT:$PORT"
fi
[[ "$ENDPOINT" =~ ^[A-Za-z0-9.-]+:[0-9]{1,5}$ ]] || die "endpoint inválido: $ENDPOINT"

umask 077
if [[ ! -d "$OUT_DIR" ]]; then
  install -d -m 0700 "$OUT_DIR"
elif (( 8#$(stat -L -c '%a' "$OUT_DIR") & 8#077 )); then
  # No se cambian los permisos: podría ser un directorio del sistema (p. ej. /tmp).
  log "AVISO: $OUT_DIR es accesible por otros usuarios; mejor usa un directorio con modo 700"
fi

KEY="$OUT_DIR/$NAME.key"
PUB="$OUT_DIR/$NAME.pub"
CONF="$OUT_DIR/$NAME.conf"

KEY_WAS_NEW=0
if [[ -s "$KEY" ]]; then
  log "El cliente '$NAME' ya tiene claves; se reutilizan"
else
  wg genkey > "$KEY"
  KEY_WAS_NEW=1
  log "Claves generadas para '$NAME'"
fi
chmod 600 "$KEY"
wg pubkey < "$KEY" > "$PUB"
chmod 600 "$PUB"
CLIENT_PUB=$(<"$PUB")
[[ -s "$WG_DIR/server.pub" ]] || wg pubkey < "$WG_DIR/server.key" > "$WG_DIR/server.pub"
SERVER_PUB=$(<"$WG_DIR/server.pub")

# --- Comprobaciones de conflicto -------------------------------------------
# ¿La IP ya está asignada a otro peer con otra clave?
existing_pub_for_ip=$(wg show wg0 allowed-ips 2>/dev/null | awk -v ip="$CLIENT_CIDR" '{ for (i = 2; i <= NF; i++) if ($i == ip) { print $1; exit } }' || true)
if [[ -z "$existing_pub_for_ip" ]]; then
  existing_pub_for_ip=$(awk -v ip="$CLIENT_CIDR" '
    { sub(/#.*/, ""); gsub(/[[:space:]]/, "") }
    /^\[/ { if (hit) exit; pk = "" }
    /^PublicKey=/ { pk = substr($0, 11) }
    /^AllowedIPs=/ { n = split(substr($0, 12), ips, ","); for (i = 1; i <= n; i++) if (ips[i] == ip) hit = 1 }
    END { if (hit) print pk }' "$WG_CONF")
fi
if [[ -n "$existing_pub_for_ip" && "$existing_pub_for_ip" != "$CLIENT_PUB" ]]; then
  if (( KEY_WAS_NEW )); then
    rm -f "$KEY" "$PUB"
  fi
  die "$CLIENT_CIDR ya está asignada a otro peer"
fi

# ¿Este cliente (misma clave) tenía otra IP? Entonces se actualiza.
# --- Reescribir wg0.conf ------------------------------------------------------
# Se eliminan los bloques [Peer] cuyo comentario "# exitlag-peer: NAME" coincida
# o cuya PublicKey sea la de este cliente, y se añade el bloque actualizado al final.
tmp_conf=$(mktemp "$WG_DIR/.wg0.conf.XXXXXX")
trap 'rm -f "$tmp_conf"' EXIT
awk -v name="$NAME" -v pub="$CLIENT_PUB" '
  function flush() {
    if (in_peer && !drop) printf "%s", block
    block = ""; in_peer = 0; drop = 0
  }
  /^[[:space:]]*\[/ {
    flush()
    if ($0 ~ /^[[:space:]]*\[Peer\]/) { in_peer = 1; block = $0 "\n"; next }
  }
  in_peer {
    block = block $0 "\n"
    if ($0 ~ ("^[[:space:]]*#[[:space:]]*exitlag-peer:[[:space:]]*" name "[[:space:]]*$")) drop = 1
    if ($0 ~ /^[[:space:]]*PublicKey[[:space:]]*=/ ) { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); if (v == pub) drop = 1 }
    next
  }
  { print }
  END { flush() }
' "$WG_CONF" > "$tmp_conf"

# Quita líneas en blanco sobrantes al final y añade el peer.
sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$tmp_conf"
cat >> "$tmp_conf" <<EOF

[Peer]
# exitlag-peer: $NAME
PublicKey = $CLIENT_PUB
AllowedIPs = $CLIENT_CIDR
EOF
chmod 600 "$tmp_conf"
mv -f "$tmp_conf" "$WG_CONF"
trap - EXIT

# --- Recarga en caliente ------------------------------------------------------
if ip link show wg0 >/dev/null 2>&1; then
  # strip va aparte: dentro de <(...) un fallo pasaría inadvertido y syncconf borraría los peers.
  stripped=$(wg-quick strip wg0) || die "wg-quick strip wg0 ha fallado; no se recarga wg0"
  wg syncconf wg0 <(printf '%s\n' "$stripped")
  log "wg0 recargado con wg syncconf"
else
  log "wg0 no está levantado; la configuración se aplicará al arrancar wg-quick@wg0"
fi

# --- Configuración del cliente ------------------------------------------------
{
  echo "[Interface]"
  echo "PrivateKey = $(<"$KEY")"
  echo "Address = $CLIENT_CIDR"
  echo "MTU = $MTU"
  [[ "$DNS" == "none" ]] || echo "DNS = $DNS"
  echo
  echo "[Peer]"
  echo "PublicKey = $SERVER_PUB"
  echo "Endpoint = $ENDPOINT"
  echo "AllowedIPs = 0.0.0.0/0"
  echo "PersistentKeepalive = 25"
} > "$CONF"
chmod 600 "$CONF"
# Se recuerda el endpoint solo cuando el alta ha terminado bien.
printf '%s\n' "$ENDPOINT" > "$OUT_DIR/.endpoint"

log "Cliente '$NAME' ($CLIENT_CIDR) configurado."
log "Fichero de cliente: $CONF (permisos $(stat -c '%a' "$CONF")). Contiene la clave privada: entrégalo por un canal privado."
if (( PRINT_CONFIG )); then
  cat "$CONF"
fi
