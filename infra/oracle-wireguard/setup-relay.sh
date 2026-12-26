#!/usr/bin/env bash
# setup-relay.sh — aprovisiona un relay WireGuard de ExitLag OSS (Fase 0)
# en una VM Ubuntu 24.04 de Oracle Cloud. Idempotente: se puede ejecutar
# varias veces sin duplicar reglas ni regenerar claves.
#
# Uso (en la VM, como root o con sudo):
#   sudo ./setup-relay.sh [--subnet 10.88.0.0/24] [--port 51820] [--mtu 1380]
#                        [--iface IFACE] [--skip-install]
#
# Variables de entorno equivalentes: WG_SUBNET, WG_PORT, WG_MTU, WG_IFACE.
#
# No genera configuraciones de cliente: usa add-peer.sh para añadir a Jorge
# y al colega. Las claves privadas se quedan en /etc/wireguard (modo 600).

set -euo pipefail

WG_DIR=/etc/wireguard
WG_CONF="$WG_DIR/wg0.conf"
SYSCTL_SRC_NAME=99-exitlag-relay.conf
SYSCTL_DST=/etc/sysctl.d/99-exitlag-relay.conf
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

SUBNET="${WG_SUBNET:-10.88.0.0/24}"
PORT="${WG_PORT:-51820}"
MTU="${WG_MTU:-1380}"
IFACE="${WG_IFACE:-}"
SKIP_INSTALL=0
# Rango UDP que se abre en INPUT (coincide con la regla Ingress 51820-51825 de la Security List).
UDP_RANGE_START=51820
UDP_RANGE_END=51825

log()  { printf '[setup-relay] %s\n' "$*"; }
die()  { printf '[setup-relay] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --subnet) SUBNET="${2:?falta valor para --subnet}"; shift 2 ;;
    --port) PORT="${2:?falta valor para --port}"; shift 2 ;;
    --mtu) MTU="${2:?falta valor para --mtu}"; shift 2 ;;
    --iface) IFACE="${2:?falta valor para --iface}"; shift 2 ;;
    --skip-install) SKIP_INSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "opción desconocida: $1 (usa --help)" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "ejecuta el script como root: sudo $0"
[[ "$SUBNET" =~ ^([0-9]{1,3}\.){3}0/24$ ]] || die "--subnet debe ser una red /24 terminada en .0 (p. ej. 10.88.0.0/24)"
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1 && PORT <= 65535 )) || die "--port inválido: $PORT"
[[ "$MTU" =~ ^[0-9]+$ ]] && (( MTU >= 1280 && MTU <= 1420 )) || die "--mtu debe estar entre 1280 y 1420"

SERVER_ADDR="${SUBNET%0/24}1/24"

# ---------------------------------------------------------------------------
# 1. Interfaz pública por defecto
# ---------------------------------------------------------------------------
if [[ -z "$IFACE" ]]; then
  IFACE=$(ip -4 route show default | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
fi
[[ -n "$IFACE" ]] || die "no se pudo detectar la interfaz por defecto; pásala con --iface"
ip link show "$IFACE" >/dev/null 2>&1 || die "la interfaz $IFACE no existe"
log "Interfaz pública: $IFACE"

# ---------------------------------------------------------------------------
# 2. Paquetes
# ---------------------------------------------------------------------------
if (( SKIP_INSTALL )); then
  log "Instalación de paquetes omitida (--skip-install)"
else
  export DEBIAN_FRONTEND=noninteractive
  # iptables-persistent pregunta si guardar las reglas actuales: respondemos que no,
  # porque las guardamos nosotros al final con netfilter-persistent save.
  echo 'iptables-persistent iptables-persistent/autosave_v4 boolean false' | debconf-set-selections
  echo 'iptables-persistent iptables-persistent/autosave_v6 boolean false' | debconf-set-selections
  missing=()
  for pkg in wireguard iptables-persistent; do
    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed' || missing+=("$pkg")
  done
  if (( ${#missing[@]} )); then
    log "Instalando: ${missing[*]}"
    apt-get update -qq
    apt-get install -y -qq "${missing[@]}"
  else
    log "wireguard e iptables-persistent ya instalados"
  fi
fi
command -v wg >/dev/null || die "wg no está disponible; instala el paquete wireguard"

# ---------------------------------------------------------------------------
# 3. Tuning sysctl
# ---------------------------------------------------------------------------
[[ -f "$SCRIPT_DIR/$SYSCTL_SRC_NAME" ]] || die "falta $SCRIPT_DIR/$SYSCTL_SRC_NAME"
install -m 0644 "$SCRIPT_DIR/$SYSCTL_SRC_NAME" "$SYSCTL_DST"
modprobe tcp_bbr 2>/dev/null || true
sysctl -q -p "$SYSCTL_DST"
log "sysctl aplicado desde $SYSCTL_DST (ip_forward=$(sysctl -n net.ipv4.ip_forward), qdisc=$(sysctl -n net.core.default_qdisc), cc=$(sysctl -n net.ipv4.tcp_congestion_control))"

# ---------------------------------------------------------------------------
# 4. Claves del servidor (solo si no existen)
# ---------------------------------------------------------------------------
umask 077
install -d -m 0700 "$WG_DIR"
if [[ -s "$WG_DIR/server.key" ]]; then
  log "Clave del servidor ya existe; se conserva"
else
  wg genkey > "$WG_DIR/server.key"
  log "Clave del servidor generada"
fi
chmod 600 "$WG_DIR/server.key"
wg pubkey < "$WG_DIR/server.key" > "$WG_DIR/server.pub"
chmod 644 "$WG_DIR/server.pub"

# ---------------------------------------------------------------------------
# 5. wg0.conf
#    - Si no existe, se crea la sección [Interface].
#    - Si existe, se conservan los peers y solo se actualiza la sección
#      [Interface] (Address, ListenPort, MTU, PrivateKey), para que un cambio
#      de parámetros no borre a los clientes dados de alta.
# ---------------------------------------------------------------------------
write_interface_section() {
  cat <<EOF
[Interface]
Address = $SERVER_ADDR
ListenPort = $PORT
MTU = $MTU
PrivateKey = $(cat "$WG_DIR/server.key")
EOF
}

tmp_conf=$(mktemp "$WG_DIR/.wg0.conf.XXXXXX")
trap 'rm -f "$tmp_conf"' EXIT
if [[ -f "$WG_CONF" ]]; then
  {
    write_interface_section
    # Todo lo que hay desde el primer [Peer] en adelante se conserva tal cual.
    echo
    awk 'BEGIN { p = 0 } /^[[:space:]]*\[Peer\]/ { p = 1 } p { print }' "$WG_CONF"
  } > "$tmp_conf"
  log "wg0.conf ya existe; se conservan los peers"
else
  write_interface_section > "$tmp_conf"
  log "wg0.conf creado"
fi
chmod 600 "$tmp_conf"
mv -f "$tmp_conf" "$WG_CONF"
trap - EXIT

# Guarda la subred y la interfaz para que add-peer.sh las reutilice.
cat > "$WG_DIR/exitlag-relay.env" <<EOF
# Generado por setup-relay.sh. Lo lee add-peer.sh.
WG_SUBNET=$SUBNET
WG_PORT=$PORT
WG_MTU=$MTU
WG_IFACE=$IFACE
EOF
chmod 600 "$WG_DIR/exitlag-relay.env"

# ---------------------------------------------------------------------------
# 6. iptables
#    Las imágenes Ubuntu de Oracle terminan INPUT y FORWARD con una regla
#    REJECT. Insertamos nuestras reglas justo antes de ese REJECT y sin tocar
#    las reglas de SSH.
# ---------------------------------------------------------------------------
# Devuelve el número de línea de la primera regla REJECT/DROP incondicional de la cadena,
# o vacío si no hay.
reject_line() {
  iptables -S "$1" | awk -v chain="$1" '
    $1 == "-A" && $2 == chain {
      n++
      if ($0 ~ / -j (REJECT|DROP)( |$)/ && $0 !~ / (-s|-d|-p|-i|-o) / && $0 !~ /--dport/ && $0 !~ /-m (state|conntrack)/) { print n; exit }
    }'
}

# Posición (1-based) de la primera regla de la cadena que contiene el patrón, o vacío.
rule_line() {
  iptables -S "$1" | awk -v chain="$1" -v pat="$2" '
    $1 == "-A" && $2 == chain { n++; if (index($0, pat)) { print n; exit } }'
}

# insert_rule CADENA PATRON ARGS...
# Añade la regla justo antes del REJECT final si no existe. Si existe pero quedó
# detrás del REJECT (p. ej. añadida a mano con -A), la mueve delante.
insert_rule() {
  local chain=$1 pat=$2; shift 2
  local rej cur
  rej=$(reject_line "$chain")
  if iptables -C "$chain" "$@" 2>/dev/null; then
    cur=$(rule_line "$chain" "$pat")
    if [[ -n "$rej" && -n "$cur" ]] && (( cur > rej )); then
      iptables -D "$chain" "$@"
      rej=$(reject_line "$chain")
      iptables -I "$chain" "$rej" "$@"
      log "iptables: movida delante del REJECT en $chain: $*"
    fi
    return 0
  fi
  if [[ -n "$rej" ]]; then
    iptables -I "$chain" "$rej" "$@"
  else
    iptables -A "$chain" "$@"
  fi
  log "iptables: añadida regla en $chain: $*"
}

insert_rule INPUT "--dport $UDP_RANGE_START:$UDP_RANGE_END" -p udp -m udp --dport "$UDP_RANGE_START:$UDP_RANGE_END" -j ACCEPT
insert_rule FORWARD "-i wg0 -j ACCEPT" -i wg0 -j ACCEPT
insert_rule FORWARD "-o wg0 -j ACCEPT" -o wg0 -j ACCEPT

# NAT: la tabla nat no tiene REJECT, así que basta con añadir la regla si falta.
if iptables -t nat -C POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE 2>/dev/null; then
  :
else
  iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE
  log "iptables: añadida regla MASQUERADE para $SUBNET por $IFACE"
fi

if command -v netfilter-persistent >/dev/null; then
  netfilter-persistent save >/dev/null
  log "Reglas iptables guardadas con netfilter-persistent"
else
  log "AVISO: netfilter-persistent no está disponible; las reglas no sobrevivirán a un reinicio"
fi

# ---------------------------------------------------------------------------
# 7. Servicio
# ---------------------------------------------------------------------------
systemctl enable wg-quick@wg0 >/dev/null 2>&1 || true
if systemctl is-active --quiet wg-quick@wg0; then
  # Recarga en caliente sin cortar los túneles activos.
  wg syncconf wg0 <(wg-quick strip wg0)
  ip link set dev wg0 mtu "$MTU"
  log "wg0 recargado en caliente"
else
  systemctl start wg-quick@wg0
  log "wg0 arrancado"
fi

echo
log "Relay listo. Clave pública del servidor: $(cat "$WG_DIR/server.pub")"
wg show wg0 listen-port | sed 's/^/[setup-relay] Puerto de escucha: /'
log "Añade clientes con: sudo ./add-peer.sh <nombre> <10.88.0.x/32> --endpoint <IP_PUBLICA>:$PORT"
log "Recuerda abrir UDP $UDP_RANGE_START-$UDP_RANGE_END en la Security List de la VCN de Oracle."
