if ! nft list table inet security >/dev/null 2>&1; then
  modprobe nf_tables 2>/dev/null || /sbin/modprobe nf_tables 2>/dev/null || true
  for _nft_f in /etc/singctl/sec_block.nft /etc/sing-box/sec_block.nft; do
    if [ -f "$_nft_f" ] && nft -c -f "$_nft_f" >/dev/null 2>&1; then
      nft -f "$_nft_f" >/dev/null 2>&1 && break || true
    fi
  done
  if ! nft list table inet security >/dev/null 2>&1; then
    nft -f - <<'SINGCTL_NFT_EOF'
add table inet security
flush table inet security
table inet security {
    set blocklist_ip4_forever {
        type ipv4_addr
        flags interval
        auto-merge
        size 65535
    }
    set blocklist_ip6_forever {
        type ipv6_addr
        flags interval
        auto-merge
        size 65535
    }
    set blocklist_ip4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65535
        timeout 7d
    }
    set blocklist_ip6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65535
        timeout 7d
    }
    set whitelist_ip {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }
    }
    set whitelist_ip6 {
        type ipv6_addr
        flags interval
        auto-merge
    }
    chain input {
        type filter hook input priority 0; policy accept;
        ct state established,related counter accept
        iifname "lo" counter accept
        iifname "tailscale0" counter accept
        iifname "wg*" counter accept
        iifname "tun*" counter accept
        ip saddr @whitelist_ip counter accept
        ip6 saddr @whitelist_ip6 counter accept
        ip saddr @blocklist_ip4_forever log prefix "[NFT] Ban Forever IPv4 (listed): " counter drop
        ip6 saddr @blocklist_ip6_forever log prefix "[NFT] Ban Forever IPv6: " counter drop
        ip saddr @blocklist_ip4 log prefix "[NFT] Blocked IPv4 (listed): " counter drop
        ip6 saddr @blocklist_ip6 log prefix "[NFT] Blocked IPv6 (listed): " counter drop
    }
}
SINGCTL_NFT_EOF
  fi
  MASTER_IP=$(printf '%s' "${SSH_CLIENT:-}" | awk '{print $1}')
  if [ -n "$MASTER_IP" ]; then
    case "$MASTER_IP" in
      *:*) nft add element inet security whitelist_ip6 "{ $MASTER_IP }" 2>/dev/null || true ;;
      *) nft add element inet security whitelist_ip "{ $MASTER_IP }" 2>/dev/null || true ;;
    esac
  fi
fi
