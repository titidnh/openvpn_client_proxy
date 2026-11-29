#!/bin/bash

# ===========================================================================
# vpn-dns-up.sh - OpenVPN hook (--up / --route-up) for DNS_FROM_VPN
#
# Extracts the DNS servers pushed by the VPN server (foreign_option_<n>
# variables: "dhcp-option DNS <ip>") and writes them to $VPN_PUSHED_DNS_FILE,
# one IP per line, so that the supervisor switches dnsmasq over to them
# (apply_vpn_pushed_dns, lib/dns_runtime.sh).
#
# Two execution contexts:
#   - --up       : as root, BEFORE the privilege drop (--user vpn)
#   - --route-up : as user vpn, AFTER the drop. SIGUSR1 reconnects with
#                  --persist-tun replay --route-up but NOT --up:
#                  start_openvpn_local (scripts/start.sh) therefore pre-creates
#                  the target file owned by vpn:vpn (mode 664), writable in
#                  both contexts.
#
# A server that pushes no dhcp-option DNS does not modify the file
# (the supervisor keeps DNS_SERVER_1/2 as fallback upstreams).
#
# Author: Vibe Code (2026 improvement)
# License: MIT
# ===========================================================================

# No set -e: a malformed pushed option must not fail the hook (OpenVPN would
# treat a non-zero return code as a fatal error).
set -uo pipefail

file="${VPN_PUSHED_DNS_FILE:-/run/vpn-pushed-dns}"

# Select the "dhcp-option DNS <ip>" entries. "dhcp-option DOMAIN ..." entries
# are ignored. foreign_option_1..n are contiguous: stop at the first missing
# one (guardrail: 100 options max).
servers=""
count=0
idx=1
while [ "$idx" -le 100 ]; do
    opt="foreign_option_${idx}"
    opt_val="${!opt:-}"
    [ -n "$opt_val" ] || break

    if [[ "$opt_val" =~ ^dhcp-option[[:space:]]+DNS[[:space:]]+([^[:space:]]+)$ ]]; then
        ip="${BASH_REMATCH[1]}"
        # Minimal validation: dotted IPv4 or IPv6 (contains ':'). A stray
        # value must never end up in a server= line of dnsmasq.
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$ip" == *:* ]]; then
            # Deduplication + cap: an abnormally long push must not flood
            # the file.
            if ! grep -qx -- "$ip" <<< "$servers"; then
                if [ -n "$servers" ]; then
                    servers+=$'\n'
                fi
                servers+="$ip"
                count=$((count + 1))
                [ "$count" -ge 8 ] && break
            fi
        fi
    fi

    idx=$((idx + 1))
done

# Write: atomicity via tmp+mv if the directory is writable (--up hook as
# root); direct write otherwise (--route-up hook as user vpn: the pre-created
# vpn:vpn file stays writable, not the /run directory). The reader
# (supervisor) tolerates a transient partial read.
if [ -n "$servers" ]; then
    if touch "${file}.tmp.$$" 2>/dev/null; then
        printf '%s\n' "$servers" > "${file}.tmp.$$"
        mv -f "${file}.tmp.$$" "$file"
    else
        printf '%s\n' "$servers" > "$file"
    fi
fi

exit 0
