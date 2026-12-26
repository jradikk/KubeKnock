#!/usr/bin/env bash
# Remove only the chains and rules that kube-proxy, the CNI, Cilium or Istio created
# through iptables-nft. A table is deleted only once it holds no other rule.
source "$(dirname "$0")/lib.sh"
OURS=${NFT_MATCH:-'KUBE-|CNI-|FLANNEL|CILIUM|ISTIO|istio'}
for fam in ip ip6; do
  for t in mangle nat filter raw; do
    sudo nft list table $fam $t >/dev/null 2>&1 || continue
    # Rules in base chains first, then the chains themselves.
    sudo nft -a list table $fam $t 2>/dev/null | awk -v re="$OURS" '/^\tchain /{c=$2} /# handle/ && $0 !~ /^\tchain/ && ($0 ~ re || c ~ re){print c, $NF}' |
      while read -r c h; do sudo nft delete rule $fam $t "$c" handle "$h" 2>/dev/null || true; done
    sudo nft -j list table $fam $t | jq -r '.nftables[].chain.name // empty' | { grep -E "$OURS" || true; } |
      while read -r c; do sudo nft delete chain $fam $t "$c" 2>/dev/null || true; done
    rules=$(sudo nft -j list table $fam $t | jq '[.nftables[]|select(.rule)]|length')
    [ "$rules" = 0 ] && sudo nft delete table $fam $t
  done
done
exit 0
