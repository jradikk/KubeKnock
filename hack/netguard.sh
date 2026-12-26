#!/usr/bin/env bash
# Dead man's switch for commands that change host networking.
#   netguard.sh start    snapshot routes and arm a two minute undo timer
#   netguard.sh cancel   check that the VM still has its network, then disarm
source "$(dirname "$0")/lib.sh"
DIR=/run/kubeknock-netguard UNIT=kubeknock-netguard
case "${1:-}" in
start)
  sudo systemctl stop $UNIT.timer 2>/dev/null || true
  sudo mkdir -p $DIR
  DEV=$(ip -4 route show default | awk '{print $5; exit}'); GW=$(ip -4 route show default | awk '{print $3; exit}')
  [ -n "$DEV" ] && [ -n "$GW" ] || die "no default route"
  { echo "DEV=$DEV"; echo "GW=$GW"; echo "ADDR=$(ip -4 -o addr show dev "$DEV" | awk '{print $4; exit}')"; } | sudo tee $DIR/env >/dev/null
  sudo tee $DIR/undo.sh >/dev/null <<'U'
#!/bin/sh
. /run/kubeknock-netguard/env
logger -t kubeknock-netguard "undo timer fired"
[ -x /usr/local/bin/k3s-killall.sh ] && [ -f /var/lib/kubeknock-test/owner.env ] && timeout 60 /usr/local/bin/k3s-killall.sh
ip link set "$DEV" up
ip addr replace "$ADDR" dev "$DEV"
ip route replace "$GW" dev "$DEV" scope link
ip route replace default via "$GW" dev "$DEV" metric 200
touch /run/kubeknock-netguard/fired
U
  sudo rm -f $DIR/fired
  sudo systemd-run --quiet --collect --unit=$UNIT --on-active=120 --timer-property=AccuracySec=1s /bin/sh $DIR/undo.sh
  log "armed, undo in 120 s";;
cancel)
  # shellcheck disable=SC1091
  GW=$(sudo sed -n 's/^GW=//p' $DIR/env)
  if ip route get "$GW" >/dev/null && curl -s -o /dev/null --retry 5 --retry-all-errors --max-time 15 https://proxy.golang.org/; then
    [ ! -e $DIR/fired ] || die "undo already fired"
    sudo systemctl stop $UNIT.timer; log "network is fine, disarmed"
  else die "VM network check failed; leaving the undo timer armed"; fi;;
*) die "usage: netguard.sh start|cancel";;
esac
