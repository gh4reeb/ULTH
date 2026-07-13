#!/usr/bin/env bash
# ==============================================================================
# ULTH Network Module
# ==============================================================================
# Collects socket statistics, firewall rules, routing, DNS, ARP, and
# highlights suspicious listeners and outbound C2-like connections.
# ==============================================================================

scan_network() {
  section_header "Network Analysis"
  if [[ "${ULTH_SKIP_NETWORK}" == "true" ]]; then
    info "Network checks skipped by user"
    return 0
  fi
  collect_ss
  collect_netstat
  collect_lsof_network
  collect_iptables
  collect_nftables
  collect_ip_rules
  collect_ip_routes
  collect_dns
  collect_arp
  check_unexpected_listeners
  check_unexpected_outbound
}

# -----------------------------------------------------------------------------
# Data collection
# -----------------------------------------------------------------------------

collect_ss() {
  sub_header "Socket Statistics (ss)"
  if cmd_exists ss; then
    local ss_out
    ss_out="$(ss -tulpn 2>/dev/null)" || true
    {
      echo "  ss -tulpn:"
      echo "${ss_out}"
    } >> "${ULTH_CACHE_NETWORK}"
    debug "ss output collected"
  else
    debug "ss not available"
  fi
}

collect_netstat() {
  sub_header "Netstat Output"
  if cmd_exists netstat; then
    local ns_out
    ns_out="$(netstat -tulpn 2>/dev/null)" || true
    {
      echo "  netstat -tulpn:"
      echo "${ns_out}"
    } >> "${ULTH_CACHE_NETWORK}"
    debug "netstat output collected"
  else
    debug "netstat not available"
  fi
}

collect_lsof_network() {
  sub_header "Network Connections (lsof)"
  if cmd_exists lsof; then
    local lf_out
    lf_out="$(lsof -i -n -P 2>/dev/null | head -100)" || true
    {
      echo "  lsof -i:"
      echo "${lf_out}"
    } >> "${ULTH_CACHE_NETWORK}"
    debug "lsof network output collected"
  else
    debug "lsof not available"
  fi
}

collect_iptables() {
  sub_header "IPTables Rules"
  if cmd_exists iptables; then
    local ipt_out
    ipt_out="$(iptables -L -n -v 2>/dev/null)" || true
    {
      echo "  iptables -L -n -v:"
      echo "${ipt_out}"
    } >> "${ULTH_CACHE_NETWORK}"
    if echo "${ipt_out}" | grep -qiE '(ACCEPT.*0\.0\.0\.0/0|REDIRECT|DNAT|SNAT|MASQUERADE)'; then
      local suspicious
      suspicious="$(echo "${ipt_out}" | grep -iE '(REDIRECT|DNAT|SNAT|MASQUERADE)')" || true
      add_finding "MEDIUM" "Medium" "Network" \
        "Notable iptables NAT/redirect rules found" \
        "${suspicious}" \
        "NAT/redirect rules can be used for C2 tunneling or traffic hijacking." \
        "Verify these rules are authorized and part of your network design." \
        "T1090,T1571"
    fi
  else
    debug "iptables not available"
  fi
}

collect_nftables() {
  sub_header "NFTables Rules"
  if cmd_exists nft; then
    local nft_out
    nft_out="$(nft list ruleset 2>/dev/null)" || true
    {
      echo "  nft list ruleset:"
      echo "${nft_out}"
    } >> "${ULTH_CACHE_NETWORK}"
    debug "nftables output collected"
  else
    debug "nft not available"
  fi
}

collect_ip_rules() {
  sub_header "IP Rules"
  if cmd_exists ip; then
    local ipr_out
    ipr_out="$(ip rule list 2>/dev/null)" || true
    {
      echo "  ip rule list:"
      echo "${ipr_out}"
    } >> "${ULTH_CACHE_NETWORK}"
    if echo "${ipr_out}" | grep -qiE '(tunnel|redirect|nat|fwmark)'; then
      add_finding "MEDIUM" "Medium" "Network" \
        "Notable IP routing rules found" \
        "${ipr_out}" \
        "Custom routing rules can be used for traffic redirection or tunneling." \
        "Verify these rules are intentional." \
        "T1090,T1571"
    fi
  else
    debug "ip command not available"
  fi
}

collect_ip_routes() {
  sub_header "IP Routes"
  if cmd_exists ip; then
    local iproute_out
    iproute_out="$(ip route show 2>/dev/null)" || true
    {
      echo "  ip route show:"
      echo "${iproute_out}"
    } >> "${ULTH_CACHE_NETWORK}"
    if echo "${iproute_out}" | grep -qiE '(tun|tap|wg|vxlan|gre)'; then
      add_finding "LOW" "Low" "Network" \
        "Tunnel/VXLAN routes detected" \
        "${iproute_out}" \
        "Tunnel interfaces may indicate VPNs or covert tunnels." \
        "Verify tunnel interfaces are authorized." \
        "T1090,T1572"
    fi
  else
    debug "ip command not available"
  fi
}

collect_dns() {
  sub_header "DNS Configuration"
  local dns_files=("/etc/resolv.conf" "/etc/hosts")
  local file
  for file in "${dns_files[@]}"; do
    if [[ -f "${file}" ]]; then
      {
        echo "  ${file}:"
        cat "${file}"
      } >> "${ULTH_CACHE_NETWORK}"
    fi
  done
  if [[ -f /etc/resolv.conf ]]; then
    local ns
    while IFS= read -r ns; do
      [[ -z "${ns}" ]] && continue
      case "${ns}" in
        8.8.8.8|8.8.4.4|1.1.1.1|1.0.0.1|9.9.9.9|127.0.0.1|::1)
          debug "Known or local DNS: ${ns}"
          ;;
        *)
          if [[ "${ns}" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.) ]]; then
            debug "Private DNS server: ${ns}"
          else
            add_finding "LOW" "Low" "Network" \
              "Unusual DNS server configured: ${ns}" \
              "Not a common public DNS." \
              "Verify this DNS server is authorized and not hijacked." \
              "T1071.004"
          fi
          ;;
      esac
    done < <(grep '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}')
  fi
}

collect_arp() {
  sub_header "ARP Table"
  if cmd_exists ip; then
    local arp_out
    arp_out="$(ip neigh show 2>/dev/null)" || true
    {
      echo "  ARP table:"
      echo "${arp_out}"
    } >> "${ULTH_CACHE_NETWORK}"
  elif cmd_exists arp; then
    local arp_out
    arp_out="$(arp -a 2>/dev/null)" || true
    {
      echo "  ARP table:"
      echo "${arp_out}"
    } >> "${ULTH_CACHE_NETWORK}"
  fi
}

# -----------------------------------------------------------------------------
# IoC checks
# -----------------------------------------------------------------------------

check_unexpected_listeners() {
  sub_header "Unexpected Listening Ports"
  if ! cmd_exists ss; then
    debug "ss not available — skipping listener check"
    return 0
  fi
  local suspicious_ports=(4444 5555 6666 6667 7777 8888 9999 31337 12345 23456 55555 1337)
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    local port
    for port in "${suspicious_ports[@]}"; do
      if echo "${line}" | grep -q ":${port} "; then
        add_finding "HIGH" "High" "Network" \
          "Suspicious port listening: ${port}" \
          "${line}" \
          "These ports are commonly used by backdoors and C2." \
          "Identify the process and verify it is legitimate. Block the port if not." \
          "T1571"
        break
      fi
    done
  done < <(ss -tlnp 2>/dev/null | awk 'NR>1 {print $4, $6}')
}

check_unexpected_outbound() {
  sub_header "Unexpected Outbound Connections"
  if ! cmd_exists ss; then
    debug "ss not available — skipping outbound check"
    return 0
  fi
  local c2_ports=(4444 5555 6666 6667 7777 8888 9999 31337 12345 23456)
  local line
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    local port
    for port in "${c2_ports[@]}"; do
      if echo "${line}" | grep -q ":${port} "; then
        add_finding "CRITICAL" "High" "Network" \
          "Possible C2 connection on port ${port}" \
          "${line}" \
          "Outbound connections to known C2 ports strongly indicate compromise." \
          "Immediately investigate and block the destination IP. Preserve evidence." \
          "T1071.001"
        break
      fi
    done
  done < <(ss -tnp state established 2>/dev/null | awk 'NR>1 {print $5, $6}')
}

export -f scan_network
