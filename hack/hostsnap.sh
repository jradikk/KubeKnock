#!/usr/bin/env bash
# Record host network state outside the pods, so that two snapshots can be compared.
#   hostsnap.sh save <dir>
#   hostsnap.sh diff <before> <after>    fails on any change, except that what belongs
#                                        to KubeKnock may be gone: tests uninstall it
# Rule bodies written by kube-proxy, the CNI and Istio change with every pod, so
# tables are compared by name, the random link-local address of the bridge cni0 is left out, and anything that names KubeKnock is listed in full.
source "$(dirname "$0")/lib.sh"
case "${1:-}" in
save)
  D=$2; mkdir -p "$D"
  sudo nft list tables 2>/dev/null | sort > "$D/nft-tables"
  { sudo nft list ruleset 2>/dev/null | grep -iE 'kubeknock|queue (num|to|flags)' || true; } > "$D/nft-kubeknock"
  ip -4 route show table all | grep -vE 'dev (veth|lxc|cali)' | sort > "$D/routes4"
  ip -6 route show table all | grep -vE 'dev (veth|lxc|cali)' | sed 's/ expires [0-9]*sec//; s/fe80::[0-9a-f:]* dev cni0/fe80::(random) dev cni0/' | sort > "$D/routes6"
  ip rule | sort > "$D/iprule"
  ip -br link | awk '{print $1}' | grep -vE '^(veth|lxc|cali)' | sort > "$D/links"
  { sudo bpftool -j prog 2>/dev/null | jq -r '.[]|"\(.type) \(.name)"' | grep -i 'kk_\|kubeknock' || true; } | sort > "$D/bpf-kubeknock"
  { sudo find /sys/fs/bpf -iname '*kubeknock*' 2>/dev/null || true; } > "$D/bpffs-kubeknock"
  { sudo find /etc/cni /opt/cni /var/lib/rancher/k3s/agent/etc/cni /var/lib/rancher/k3s/data/cni /var/lib/kubeknock /run/kubeknock -iname '*kubeknock*' 2>/dev/null || true; } | sort > "$D/files-kubeknock";;
diff)
  rc=0
  for f in "$2"/*; do n=$(basename "$f")
    case $n in
      *-kubeknock) new="$(comm -13 <(sort "$f") <(sort "$3/$n"))"; [ -z "$new" ] || { printf 'new in %s:\n%s\n' "$n" "$new"; rc=1; };;
      *) diff "$f" "$3/$n" || rc=1;;
    esac
  done
  [ $rc = 0 ] || exit 1
  log "no host changes between $2 and $3";;
*) die "usage: hostsnap.sh save <dir> | diff <before> <after>";;
esac
