#!/bin/bash
# ============================================================================
# lib/firewall.sh - Firewall rule management (iptables/ip6tables)
# ============================================================================
# This module handles all firewall configuration including:
# - IPv4/IPv6 iptables rules
# - Kill switch and DNS leak prevention
# - Early lockdown at startup (no ACCEPT-by-default window)
# - Port 853 (DoT) firewall rules (idempotent)
# - Return routes configuration
#
# NOTE: this file must contain only ONE definition of each function
# (regression C3: three concatenated copies existed before; in Bash the
# last definition silently overwrites the previous ones).
# ============================================================================

# ===========================================================================
# Helpers for IPv6 support - wrapper around ip6tables
# ===========================================================================

# ip6tables wrapper: return code FAITHFUL to ip6tables (R5). The old
# version swallowed errors and broke the existence tests (-C):
# "ipt6 -C ... || ipt6 -A ..." never added the rule.
# If ip6tables does not exist or if IPv6 is absent from the kernel, return 0
# without doing anything (no IPv6 to protect in that case) but warn once.
IPT6_WARNED=0
ipt6() {
    if ! command -v ip6tables &>/dev/null; then
        return 0
    fi

    # B4: the old version did "if ip6tables ...; then return 0; fi;
    # local rc=$?" - but $? after a false "if" is 0, so rc was ALWAYS
    # 0 and ipt6 never reported a failure (the -C tests gave false
    # positives, the IPv6 853 rules were never added).
    local rc=0
    ip6tables "$@" 2>/dev/null || rc=$?
    [ "$rc" -eq 0 ] && return 0

    # ip6tables absent from the kernel: systematic failure, warn only once
    if ! ip6tables -L -n >/dev/null 2>&1; then
        if [ "$IPT6_WARNED" -eq 0 ]; then
            IPT6_WARNED=1
            log_json WARN "ipt6" "ip6tables unusable on this kernel - IPv6 rules not enforced"
        fi
        return 0
    fi
    return "$rc"
}

# Fail-closed variant: to use for critical commands (DROP policies). If
# ip6tables is usable but the command fails, we log an ERROR and return 1
# so that the caller stops the startup (H4).
ipt6_must() {
    ipt6 "$@" || {
        log_json ERROR "ipt6" "ip6tables critical command failed" "cmd=$*"
        return 1
    }
    return 0
}


# ===========================================================================
# DoT (DNS over TLS) - Firewall port 853 rules
# ===========================================================================

# S1: firewall mode. 0 = bootstrap (no tunnel, proxy services
# stopped: DNS/DoT allowed outward to resolve the remotes and
# start unbound). 1 = final kill switch (set by setup_iptables): all
# DNS/DoT must go through the tunnel.
FW_TUNNEL_ONLY="${FW_TUNNEL_ONLY:-0}"

ipt_add_853() {
    local ip="$1"
    # S1: after setup_iptables, DoT traffic already goes through the
    # "-o tun+/tap+/wg+ -j ACCEPT" rules. A 853 rule WITHOUT an interface would
    # let unbound reach the DoT server via eth0 (real IP) as soon as the tunnel
    # drops: do not add anything in this mode. EXCEPTION DNS_BYPASS_VPN: DoT is
    # deliberately pinned outside the tunnel (local DNS), the rule
    # remains necessary after an unbound restart under kill switch.
    if [ "${FW_TUNNEL_ONLY:-0}" = "1" ] && ! dns_bypass_enabled; then
        return 0
    fi
    # Idempotent: check (-C) before adding (-A), otherwise each DoT refresh
    # stacks duplicate rules (regression C3).
    if [[ "$ip" =~ : ]]; then
        ipt6 -C OUTPUT -p tcp -d "$ip" --dport 853 -j ACCEPT 2>/dev/null ||
            ipt6 -A OUTPUT -p tcp -d "$ip" --dport 853 -j ACCEPT
    else
        iptables -C OUTPUT -p tcp -d "$ip" --dport 853 -j ACCEPT 2>/dev/null ||
            iptables -A OUTPUT -p tcp -d "$ip" --dport 853 -j ACCEPT
    fi
}

ipt_del_853() {
    local ip="$1"

    if [[ "$ip" =~ : ]]; then
        ipt6 -D OUTPUT -p tcp -d "$ip" --dport 853 -j ACCEPT 2>/dev/null || true
    else
        iptables -D OUTPUT -p tcp -d "$ip" --dport 853 -j ACCEPT 2>/dev/null || true
    fi
}

# S1: re-opens the bootstrap DNS (53 to DNS_SERVER_1/2, all
# interfaces) at the start of a full supervisor restart cycle.
# The final kill switch (setup_iptables) only allows DNS via the tunnel;
# but a full cycle restarts dnsmasq/unbound BEFORE the VPN. At this point
# Privoxy/tinyproxy are stopped: no client request can leak.
# setup_iptables closes these rules again (flush) before restarting the proxy.
# Usage: firewall_open_bootstrap_dns
firewall_open_bootstrap_dns() {
    FW_TUNNEL_ONLY=0

    local dns p
    for dns in "${DNS_SERVER_1:-}" "${DNS_SERVER_2:-}"; do
        [[ "$dns" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        for p in udp tcp; do
            iptables -C OUTPUT -p "$p" -d "$dns" --dport 53 -j ACCEPT 2>/dev/null ||
                iptables -A OUTPUT -p "$p" -d "$dns" --dport 53 -j ACCEPT
        done
    done

    log_json INFO "firewall" \
        "bootstrap DNS re-opened for restart cycle (proxy stopped)"
}

# ===========================================================================
# VPN bypass for local DNS (DNS_BYPASS_VPN=true)
#
# By default (false), all upstream DNS goes through the tunnel (S1): historical
# behavior, no leak. With a LOCAL resolver (ISP box DNS, LAN Pi-hole...),
# the tunnel cannot reach it: DNS_BYPASS_VPN=true pins these
# servers outside the tunnel, for DNS_SERVER_1/2 (53) in classic mode as
# well as for DoT/DoH servers (853/443) - ACCEPT rules per destination (without
# interface restriction) and host routes via the physical gateway, otherwise
# redirect-gateway / the VPN /1 routes swallow the DNS traffic.
#
# Accepted trade-off: these queries leave via the local network (in clear
# in classic mode) and stay functional with the tunnel down. Enable
# only with a local-network DNS, never with a public DNS.
# ===========================================================================

# Usage: dns_bypass_enabled
dns_bypass_enabled() {
    [ "${DNS_BYPASS_VPN:-false}" = "true" ]
}

# IPs to pin outside the tunnel: DNS_SERVER_1/2 in classic mode, otherwise the
# resolved IPs of the DoT/DoH servers (runtime variable + persistent cache
# DOT_IP_MAP_FILE, filled at bootstrap and after each refresh).
# Usage: dns_bypass_ips
dns_bypass_ips() {
    if [ "${ENABLE_DOT:-false}" = "true" ]; then
        {
            printf '%s\n' ${DOT_RESOLVED_IPS:-}
            [ -f "${DOT_IP_MAP_FILE:-}" ] &&
                cut -d= -f2- "${DOT_IP_MAP_FILE}" 2>/dev/null
        } | awk 'NF'
    else
        printf '%s\n' ${DNS_SERVER_1:-} ${DNS_SERVER_2:-} | awk 'NF'
    fi
}

# DoT/DoH port of a resolved IP: read from DOT_FORWARD_ADDRS_FILE
# ("forward-addr: ip@port#host", 853 for tls://, 443 for https://).
# Usage: _dns_bypass_dot_port <ip> <default_port>
_dns_bypass_dot_port() {
    local ip="$1" default_port="$2" line
    [ -f "${DOT_FORWARD_ADDRS_FILE:-}" ] || { printf '%s\n' "$default_port"; return 0; }
    line=$(grep -F "${ip}@" "${DOT_FORWARD_ADDRS_FILE}" 2>/dev/null | head -1 || true)
    line="${line#*@}"
    line="${line%%#*}"
    if [ -n "$line" ] && [ "$line" != "$ip" ]; then
        printf '%s\n' "$line"
    else
        printf '%s\n' "$default_port"
    fi
}

# Bypass ACCEPT rules, idempotent (-C before -A). Without interface
# restriction: the local DNS stays reachable via the physical network even if
# the tunnel drops (that is the point of the bypass, not an accidental leak).
# To be called AFTER the setup_iptables / setup_ip6tables flush.
# Usage: dns_bypass_allow_firewall
dns_bypass_allow_firewall() {
    dns_bypass_enabled || return 0

    local ip port added=0 proto
    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        if [ "${ENABLE_DOT:-false}" = "true" ]; then
            port=$(_dns_bypass_dot_port "$ip" 853)
            if [[ "$ip" =~ : ]]; then
                ipt6 -C OUTPUT -p tcp -d "$ip" --dport "$port" -j ACCEPT 2>/dev/null ||
                    ipt6 -A OUTPUT -p tcp -d "$ip" --dport "$port" -j ACCEPT
            else
                iptables -C OUTPUT -p tcp -d "$ip" --dport "$port" -j ACCEPT 2>/dev/null ||
                    iptables -A OUTPUT -p tcp -d "$ip" --dport "$port" -j ACCEPT
            fi
        else
            # Classic DNS: 53 in IPv4 only (DNS_SERVER_* are valid IPv4)
            [[ "$ip" =~ : ]] && continue
            for proto in udp tcp; do
                iptables -C OUTPUT -p "$proto" -d "$ip" --dport 53 -j ACCEPT 2>/dev/null ||
                    iptables -A OUTPUT -p "$proto" -d "$ip" --dport 53 -j ACCEPT
            done
        fi
        added=$((added + 1))
    done < <(dns_bypass_ips)

    if [ "$added" -gt 0 ]; then
        log_json INFO "dns_bypass" \
            "DNS upstream pinned outside the VPN tunnel (DNS_BYPASS_VPN=true)" \
            "servers=${added}" \
            "mode=$( [ "${ENABLE_DOT:-false}" = "true" ] && printf dot || printf classic )"
    else
        log_json WARN "dns_bypass" \
            "DNS_BYPASS_VPN=true but no DNS server found to pin"
    fi
    return 0
}

# Host routes to the pinned DNS servers via the physical gateway.
# Without them, redirect-gateway (OpenVPN) or the 0.0.0.0/1+128.0.0.0/1
# routes (WireGuard) send the DNS queries INTO the tunnel where the local resolver
# is unreachable. Idempotent (ip route replace): callable again at each
# tunnel return or DoT IP refresh. IPv4 fallback gateway read from
# the startup snapshot (a redirect-gateway without def1 removes the
# physical default route, snapshot_default_route).
# Usage: dns_bypass_install_routes
dns_bypass_install_routes() {
    dns_bypass_enabled || return 0

    local phys_iface gw="" gw6="" ip ok=0
    phys_iface=$(get_physical_iface)
    phys_iface="${phys_iface:-eth0}"

    gw=$(ip -4 route show dev "$phys_iface" 2>/dev/null |
        awk '/^default/{print $3; exit}')
    [ -n "$gw" ] || gw=$(cat /tmp/.default_gw 2>/dev/null || true)
    gw6=$(ip -6 route show dev "$phys_iface" 2>/dev/null |
        awk '/^default/{print $3; exit}')

    if [ -z "$gw" ] && [ -z "$gw6" ]; then
        log_json WARN "dns_bypass" \
            "no physical gateway found - DNS bypass routes not installed" \
            "iface=${phys_iface}"
        return 1
    fi

    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        if [[ "$ip" =~ : ]]; then
            [ -n "$gw6" ] || continue
            ip -6 route replace "$ip" via "$gw6" dev "$phys_iface" 2>/dev/null || true
        else
            [ -n "$gw" ] || continue
            ip route replace "${ip}/32" via "$gw" dev "$phys_iface" 2>/dev/null || true
        fi
        ok=$((ok + 1))
    done < <(dns_bypass_ips)

    [ "$ok" -gt 0 ] && log_json INFO "dns_bypass" \
        "DNS bypass host routes installed" \
        "iface=${phys_iface}" "gw=${gw:-v6}" "servers=${ok}"
    return 0
}

# S5: true if the container has real IPv6 connectivity (global address).
# Usage: ipv6_in_use
ipv6_in_use() {
    [ -f /proc/net/if_inet6 ] || return 1
    ip -6 addr show scope global 2>/dev/null | grep -q 'inet6'
}

# S5: true if ip6tables is installed AND usable on this kernel.
# Usage: ip6tables_usable
ip6tables_usable() {
    command -v ip6tables >/dev/null 2>&1 && ip6tables -L -n >/dev/null 2>&1
}

# S3: the proxy (Privoxy, run under user PROXY_RUN_USER) must not
# serve as a pivot towards private networks: tailnet (100.64.0.0/10),
# Docker host, neighboring containers, local services (dnsmasq, unbound,
# metrics). Only local DNS (127.0.0.1:53) remains allowed.
# Can be disabled with PROXY_ALLOW_PRIVATE_NETWORKS=true.
PROXY_PRIVATE_NETS_V4="127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16"
PROXY_PRIVATE_NETS_V6="::1/128 fc00::/7 fe80::/10"

# Usage: setup_proxy_egress_filter   (to be called AFTER the setup_iptables flush)
setup_proxy_egress_filter() {
    if [ "${PROXY_ALLOW_PRIVATE_NETWORKS:-false}" = "true" ]; then
        log_json WARN "proxy_egress" \
            "PROXY_ALLOW_PRIVATE_NETWORKS=true - proxy clients can reach private networks"
        return 0
    fi

    local user="${PROXY_RUN_USER:-webproxy}"
    local net

    iptables -N PROXY_EGRESS 2>/dev/null || iptables -F PROXY_EGRESS
    iptables -A PROXY_EGRESS -d 127.0.0.1 -p udp --dport 53 -j RETURN
    iptables -A PROXY_EGRESS -d 127.0.0.1 -p tcp --dport 53 -j RETURN
    for net in $PROXY_PRIVATE_NETS_V4; do
        iptables -A PROXY_EGRESS -d "$net" -j REJECT
    done

    # NEW only: Privoxy's responses to its clients (Docker
    # network) are ESTABLISHED and must not be blocked.
    if ! iptables -I OUTPUT 1 -m owner --uid-owner "$user" \
            -m conntrack --ctstate NEW -j PROXY_EGRESS; then
        log_json ERROR "proxy_egress" \
            "cannot install owner-match rule (xt_owner missing?)" \
            "hint=set PROXY_ALLOW_PRIVATE_NETWORKS=true to start without this protection"
        return 1
    fi

    log_json INFO "proxy_egress" \
        "proxy egress to private networks blocked" "user=${user}"
}

# Usage: setup_proxy_egress_filter_v6   (to be called AFTER the setup_ip6tables flush)
setup_proxy_egress_filter_v6() {
    [ "${PROXY_ALLOW_PRIVATE_NETWORKS:-false}" = "true" ] && return 0

    local user="${PROXY_RUN_USER:-webproxy}"
    local net

    ipt6 -N PROXY_EGRESS 2>/dev/null || ipt6 -F PROXY_EGRESS
    ipt6 -A PROXY_EGRESS -d ::1 -p udp --dport 53 -j RETURN
    ipt6 -A PROXY_EGRESS -d ::1 -p tcp --dport 53 -j RETURN
    for net in $PROXY_PRIVATE_NETS_V6; do
        ipt6 -A PROXY_EGRESS -d "$net" -j REJECT
    done
    ipt6 -I OUTPUT 1 -m owner --uid-owner "$user" \
        -m conntrack --ctstate NEW -j PROXY_EGRESS
}

# ===========================================================================
# Early lockdown: to be called as early as possible at startup (before the
# blocklist/dnsmasq/unbound phase). Without it, the container runs with the
# default ACCEPT policy and the blocklist downloads leave
# with the real IP of the physical network (leak window, H5).
# Outbound tcp/443 stays temporarily allowed (blocklist downloads before the
# tunnel exists). setup_iptables removes this
# bootstrap as soon as the full kill switch is in place.
# ===========================================================================
firewall_early_lockdown() {
    log_json INFO "firewall_early_lockdown" "Applying early DROP policies"

    # sec. 4-6 (H4): if a DROP policy cannot be set (module
    # missing, CAP_NET_ADMIN absent), the container would run in ACCEPT
    # by default WITHOUT kill switch and without error. Explicit failure.
    if ! iptables -P INPUT DROP || ! iptables -P FORWARD DROP || ! iptables -P OUTPUT DROP; then
        log_json ERROR "firewall_early_lockdown" \
            "cannot set DROP policies - kill switch impossible on this kernel" \
            "hint=run with NET_ADMIN capability and iptables support"
        return 1
    fi
    iptables -F
    iptables -X
    iptables -t nat -F

    iptables -A INPUT -i lo -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    # DNS bootstrap (VPN/DoT hostname resolution)
    local dns
    for dns in "${DNS_SERVER_1:-}" "${DNS_SERVER_2:-}"; do
        [[ "$dns" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        iptables -A OUTPUT -p udp -d "$dns" --dport 53 -j ACCEPT
        iptables -A OUTPUT -p tcp -d "$dns" --dport 53 -j ACCEPT
    done

    # Blocklist downloads (before the tunnel), only if needed.
    # The real-IP capture only opens 1.1.1.1 on 443 (sec. 4-5: the old
    # rule let tcp/443 out to ANY destination by default).
    if [ "${COLLECT_REAL_IP:-false}" = "true" ]; then
        iptables -A OUTPUT -p tcp -d 1.1.1.1 --dport 443 -j ACCEPT
    fi
    if [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ]; then
        iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT
    fi

    # R2/R6: resolve the VPN remote IPs NOW, while the bootstrap DNS
    # (53 to DNS_SERVER_*) is still allowed. In DoT mode these
    # ACCEPTs disappear at the final lockdown: resolving afterwards would fail
    # and trigger the port fallback (breach). ALL IPs are
    # kept (DNS round-robin, R6): on reconnect OpenVPN will be able to
    # reach any of them.
    # 3.1: several remotes can share a hostname (multi-remote
    # same server) - resolve each hostname ONLY ONCE (on a silent DNS,
    # each resolution costs several seconds).
    declare -A RESOLVE_CACHE
    # 3.1-v5: DO NOT call via a process substitution (< <(...)) -
    # the subshell would lose the cache write. We fill the cache in
    # the parent shell, then read RESOLVE_CACHE directly.
    resolve_cached() {
        local host="$1"
        [ -n "${RESOLVE_CACHE[$host]+set}" ] ||
            RESOLVE_CACHE[$host]="$(resolve_vpn_ips "$host" "$DNS_SERVER_1" "$DNS_SERVER_2" 2>/dev/null || true)"
        return 0
    }
    if [ "${VPN_TYPE:-openvpn}" = "wireguard" ]; then
        local wg_host wg_port wg_ip
        while read -r wg_host wg_port; do
            [ -n "${wg_host:-}" ] || continue
            wg_host="${wg_host#[}"
            wg_host="${wg_host%]}"
            [ -n "${wg_port:-}" ] || wg_port=51820
            if [[ "$wg_host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$wg_host" =~ : ]]; then
                VPN_REMOTE_IPS="$VPN_REMOTE_IPS $wg_host|${wg_port}|udp"
            else
                resolve_cached "$wg_host"
                while read -r wg_ip; do
                    [ -n "${wg_ip:-}" ] || continue
                    VPN_REMOTE_IPS="$VPN_REMOTE_IPS $wg_ip|${wg_port}|udp"
                done <<< "${RESOLVE_CACHE[$wg_host]}"
            fi
        done < <(get_wireguard_endpoint "${VPN_DIR}/wg0.conf")
    else
        local r_host r_port r_proto r_ip
        while read -r r_host r_port r_proto; do
            [ -n "${r_host:-}" ] || continue
            if [[ "$r_host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$r_host" =~ : ]]; then
                VPN_REMOTE_IPS="$VPN_REMOTE_IPS $r_host|$r_port|$r_proto"
            else
                resolve_cached "$r_host"
                while read -r r_ip; do
                    [ -n "${r_ip:-}" ] || continue
                    VPN_REMOTE_IPS="$VPN_REMOTE_IPS $r_ip|$r_port|$r_proto"
                done <<< "${RESOLVE_CACHE[$r_host]}"
            fi
        done < <(parse_vpn_remotes "$VPN_CONF")
    fi
    export VPN_REMOTE_IPS="${VPN_REMOTE_IPS# }"
    # v8: export the hostname -> resolved IPs map so that OpenVPN
    # uses EXACTLY the IPs allowed by the firewall. Otherwise OpenVPN
    # re-resolves the hostname at startup and may get another IP
    # from the DNS round-robin -> blocked by the kill switch (write UDPv4:
    # Operation not permitted).
    local map_host map_ips remote_map=""
    for map_host in "${!RESOLVE_CACHE[@]}"; do
        map_ips=""
        local m_ip
        for m_ip in ${RESOLVE_CACHE[$map_host]}; do
            map_ips="${map_ips},${m_ip}"
        done
        map_ips="${map_ips#,}"
        [ -n "$map_ips" ] && remote_map="$remote_map $map_host=$map_ips"
    done
    [ -n "$remote_map" ] && export VPN_REMOTE_MAP="${remote_map# }"

    if [ -n "$VPN_REMOTE_IPS" ]; then
        log_json INFO "firewall_early_lockdown" \
            "VPN remotes resolved during bootstrap" \
            "endpoints=$(echo $VPN_REMOTE_IPS | wc -w)"
    else
        # Diagnostic: distinguish "missing/empty file" from "silent DNS
        # resolution" - otherwise the user does not know what to fix.
        local diag_conf="${VPN_CONF:-$DEFAULT_VPN_CONF}"
        local diag_hosts=""
        local dh
        while read -r dh; do
            [ -n "${dh:-}" ] && diag_hosts="${diag_hosts} ${dh}"
        done < <(parse_vpn_remotes "$diag_conf" 2>/dev/null | awk '{print $1}' | sort -u)
        if [ ! -f "$diag_conf" ]; then
            log_json ERROR "firewall_early_lockdown" \
                "no VPN remote resolved during bootstrap - config file not found" \
                "conf=${diag_conf}" \
                "hint=mount your vpn.conf at /vpn/vpn.conf (compose: ./data:/vpn:ro)"
        elif [ -z "$diag_hosts" ]; then
            log_json ERROR "firewall_early_lockdown" \
                "no VPN remote resolved during bootstrap - no remote directive found" \
                "conf=${diag_conf}" \
                "hint=the config has no remote/connection line, nothing to pin"
        else
            log_json ERROR "firewall_early_lockdown" \
                "no VPN remote resolved during bootstrap - DNS resolution failed" \
                "conf=${diag_conf}" "hostnames=${diag_hosts# }" \
                "dns=${DNS_SERVER_1:-none},${DNS_SERVER_2:-none}" \
                "hint=check upstream DNS reachability, or use a remote IP directly in the .ovpn"
        fi
    fi

    # S5: IPv6 active but ip6tables unusable = all IPv6 traffic
    # would bypass the VPN with the real IPv6. Explicit failure (fail-closed).
    if ipv6_in_use && ! ip6tables_usable; then
        log_json ERROR "firewall_early_lockdown" \
            "IPv6 is active but ip6tables is unusable - refusing to start (IPv6 would bypass the VPN)" \
            "hint=add sysctl net.ipv6.conf.all.disable_ipv6=1 or load the ip6_tables kernel module"
        return 1
    fi
    ipt6_must -P INPUT DROP || return 1
    ipt6_must -P FORWARD DROP || return 1
    ipt6_must -P OUTPUT DROP || return 1
    ipt6 -A INPUT -i lo -j ACCEPT
    ipt6 -A OUTPUT -o lo -j ACCEPT
    ipt6 -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    # Same condition as in IPv4: outbound 443 only for the blocklists.
    if [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ]; then
        ipt6 -A OUTPUT -p tcp --dport 443 -j ACCEPT
    fi

    log_json INFO "firewall_early_lockdown" "Early lockdown active (bootstrap: DNS + tcp/443)"
}

# Default physical interface (usually eth0, never tun/tap/wg)
# Usage: get_physical_iface
get_physical_iface() {
    ip route show default 2>/dev/null |
        grep -vE 'tun[0-9]*|tap[0-9]*|wg[0-9]*' |
        awk '{print $5; exit}'
}

# ===========================================================================
# IPv4 Firewall - Kill switch + DNS leak prevention
# ===========================================================================

# v10 ("frozen IPs" debt): periodic re-resolution of the VPN remotes.
# The firewall and the OpenVPN pinning freeze the IPs at bootstrap; if the
# provider changes IP during the container's lifetime, the connection
# fell into the kill switch until restart. This function:
# 1. re-resolves each hostname of VPN_REMOTE_MAP via the LOCAL DNS (127.0.0.1
#    in DoT mode, DNS_SERVER_* otherwise) - external port 53 is blocked after
#    the lockdown, we NEVER re-resolve to the outside in clear ;
# 2. adds the new iptables rules BEFORE removing the old ones
#    (zero interruption, same approach as dot_refresh) ;
# 3. updates VPN_REMOTE_IPS/VPN_REMOTE_MAP so that the next
#    (re)start of openvpn.sh pins exactly these IPs.
# Fail-safe: on resolution failure, the old IPs are
# KEPT (never fail-open). Return 1 = IPs changed, the
# supervisor must restart the VPN to re-pin the new map.
# Usage: refresh_vpn_remote_ips
refresh_vpn_remote_ips() {
    [ -n "${VPN_REMOTE_MAP:-}" ] || return 0

    local phys_iface
    phys_iface=$(get_physical_iface)
    phys_iface="${phys_iface:-eth0}"

    local old_map="$VPN_REMOTE_MAP"
    local new_map="" changed=0
    local entry host old_ips new_ips
    local ip rest port proto pp

    # Ports/protos per hostname, derived from the OLD endpoints (VPN_REMOTE_IPS
    # still only contains the old IPs at this point). The old step 1
    # compared the NEW IPs to VPN_REMOTE_IPS: the loop was a no-op,
    # no ACCEPT rule was added for the new remotes, and step 2
    # removed the old ones -> total kill switch on the new IPs.
    local ep_ip old_host old_entry
    local -A host_eps=()
    for old_entry in $old_map; do
        old_host="${old_entry%%=*}"
        host_eps[$old_host]=""
        for endpoint in ${VPN_REMOTE_IPS:-}; do
            ep_ip="${endpoint%%|*}"
            printf '%s\n' "${old_entry#*=}" | tr ',' '\n' | grep -qx "$ep_ip" || continue
            rest="${endpoint#*|}"
            port="${rest%%|*}"
            proto="${rest#*|}"
            case " ${host_eps[$old_host]} " in
                *" ${port}|${proto}"*) ;;
                *) host_eps[$old_host]="${host_eps[$old_host]} ${port}|${proto}" ;;
            esac
        done
    done

    for entry in $old_map; do
        host="${entry%%=*}"
        old_ips="${entry#*=}"
        [ -n "$host" ] && [ -n "$old_ips" ] || continue

        if [ "${ENABLE_DOT:-false}" = "true" ]; then
            new_ips=$(resolve_vpn_ips "$host" 127.0.0.1 2>/dev/null || true)
        else
            new_ips=$(resolve_vpn_ips "$host" "$DNS_SERVER_1" "$DNS_SERVER_2" 2>/dev/null || true)
        fi

        if [ -z "$(echo "$new_ips" | tr -d '[:space:]')" ]; then
            log_json WARN "vpn_remote_refresh" \
                "re-resolve failed - keeping old IPs" \
                "host=${host}"
            new_map="${new_map} ${entry}"
            continue
        fi

        local old_sorted new_sorted
        old_sorted=$(printf '%s\n' "$old_ips" | tr ',' '\n' | sort | tr '\n' ' ')
        new_sorted=$(printf '%s\n' "$new_ips" | sort | tr '\n' ' ')

        if [ "$old_sorted" = "$new_sorted" ]; then
            new_map="${new_map} ${entry}"
            continue
        fi

        log_json INFO "vpn_remote_refresh" \
            "VPN remote IPs changed - updating firewall" \
            "host=${host}" \
            "old=${old_ips}" \
            "new=$(echo "$new_ips" | paste -sd, -)"
        changed=1

        # 1. ADD the new rules first: each new IP inherits
        #    the ports/protos that the firewall allowed for the old
        #    IPs of the same hostname (host_eps).
        for ip in $(printf '%s\n' "$new_ips"); do
            for pp in ${host_eps[$host]:-}; do
                port="${pp%%|*}"
                proto="${pp#*|}"
                if [[ "$ip" =~ : ]]; then
                    ipt6 -A OUTPUT -o "$phys_iface" -d "$ip" -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null || true
                else
                    iptables -A OUTPUT -o "$phys_iface" -d "$ip" -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null || true
                fi
            done
        done

        local comma_ips=""
        for ip in $(printf '%s\n' "$new_ips"); do
            comma_ips="${comma_ips},${ip}"
        done
        new_map="${new_map} ${host}=${comma_ips#,}"
    done

    new_map="${new_map# }"
    [ -n "$new_map" ] && export VPN_REMOTE_MAP="$new_map"

    if [ "$changed" -eq 0 ]; then
        log_json DEBUG "vpn_remote_refresh" "VPN remote IPs unchanged"
        return 0
    fi

    # 2. Remove the old rules that are no longer in the new
    #    map (the new rules were added in step 1).
    local new_all=""
    for entry in $VPN_REMOTE_MAP; do
        new_all="${new_all}
${entry#*=}"
    done
    new_all=$(printf '%s\n' "$new_all" | tr ',' '\n' | sort -u)
    for entry in $old_map; do
        host="${entry%%=*}"
        for ip in $(printf '%s\n' "${entry#*=}" | tr ',' '\n'); do
            printf '%s\n' "$new_all" | grep -qx "$ip" && continue
            for pp in ${host_eps[$host]:-}; do
                port="${pp%%|*}"
                proto="${pp#*|}"
                if [[ "$ip" =~ : ]]; then
                    ipt6 -D OUTPUT -o "$phys_iface" -d "$ip" -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null || true
                else
                    iptables -D OUTPUT -o "$phys_iface" -d "$ip" -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null || true
                fi
            done
            log_json INFO "vpn_remote_refresh" \
                "removed stale VPN remote rule" \
                "ip=${ip}"
        done
    done

    # 3. Regenerate VPN_REMOTE_IPS (endpoints "ip|port|proto"): for each
    #    hostname of the new map, the ports/protos are those that the
    #    firewall allowed for the OLD IPs of the same hostname (host_eps,
    #    computed at the top of the function). A hostname whose IPs are unchanged
    #    keeps its endpoints as-is.
    local updated_eps=""
    for entry in $VPN_REMOTE_MAP; do
        host="${entry%%=*}"
        for ip in $(printf '%s\n' "${entry#*=}" | tr ',' '\n'); do
            for pp in ${host_eps[$host]:-}; do
                updated_eps="${updated_eps} ${ip}|${pp}"
            done
        done
    done
    export VPN_REMOTE_IPS="${updated_eps# }"

    log_json INFO "vpn_remote_refresh" \
        "VPN remote refresh complete" \
        "map=${VPN_REMOTE_MAP}" \
        "endpoints=$(echo ${VPN_REMOTE_IPS:-} | wc -w)"
    return 1
}


# ===========================================================================
# Extra input ports (EXTRA_INPUT_PORTS)
#
# Opt-in list of additional INPUT ports, comma-separated (e.g. "5335,8053").
# Each port is opened in INPUT, restricted to the Docker network subnet -
# the same posture as PROXY_PORT - so containers on the same Docker network
# can reach services sharing this container's network namespace (e.g. a
# recursive unbound bound to 0.0.0.0:5335). Empty by default: nothing is
# opened. Each entry must be a port 1-65535; invalid entries are logged
# (WARN) and skipped, so a typo does not take the VPN container down.
# ===========================================================================

# Validates EXTRA_INPUT_PORTS and echoes one valid port per line (stdout;
# log_json warnings go to stderr and never pollute the captured output).
# Word splitting on the expansion is intentional (spaces around commas
# are tolerated). Usage: extra_input_ports
extra_input_ports() {
    local entry
    local list="${EXTRA_INPUT_PORTS:-}"
    for entry in ${list//,/ }; do
        [ -n "$entry" ] || continue
        if ! [[ "$entry" =~ ^[0-9]+$ ]] || [ "$entry" -lt 1 ] ||
            [ "$entry" -gt 65535 ]; then
            log_json WARN "extra_input_ports" \
                "invalid port ignored" "value=${entry}" \
                "var=EXTRA_INPUT_PORTS"
            continue
        fi
        printf '%s\n' "$entry"
    done
}

# Idempotent (-C before -A, cf. regression C3): opens EXTRA_INPUT_PORTS in
# IPv4 INPUT from the Docker network subnet only. No-op without a Docker
# network. Usage: add_extra_input_rules_v4 <docker_network>
add_extra_input_rules_v4() {
    local docker_network="$1"
    [ -n "$docker_network" ] || return 0

    local port added=0
    while IFS= read -r port; do
        [ -n "$port" ] || continue
        iptables -C INPUT -s "$docker_network" -p udp --dport "$port" -j ACCEPT 2>/dev/null ||
            iptables -A INPUT -s "$docker_network" -p udp --dport "$port" -j ACCEPT
        iptables -C INPUT -s "$docker_network" -p tcp --dport "$port" -j ACCEPT 2>/dev/null ||
            iptables -A INPUT -s "$docker_network" -p tcp --dport "$port" -j ACCEPT
        added=$((added + 1))
    done < <(extra_input_ports)

    if [ "$added" -gt 0 ]; then
        log_json INFO "extra_input_ports" \
            "extra INPUT ports opened (Docker network only)" \
            "count=${added}"
    fi
}

# IPv6 counterpart (same EXTRA_INPUT_PORTS list). No-op without an IPv6
# Docker subnet. Usage: add_extra_input_rules_v6 <docker6_network>
add_extra_input_rules_v6() {
    local docker6_network="$1"
    [ -n "$docker6_network" ] || return 0

    local port added=0
    while IFS= read -r port; do
        [ -n "$port" ] || continue
        ipt6 -C INPUT -s "$docker6_network" -p udp --dport "$port" -j ACCEPT 2>/dev/null ||
            ipt6 -A INPUT -s "$docker6_network" -p udp --dport "$port" -j ACCEPT
        ipt6 -C INPUT -s "$docker6_network" -p tcp --dport "$port" -j ACCEPT 2>/dev/null ||
            ipt6 -A INPUT -s "$docker6_network" -p tcp --dport "$port" -j ACCEPT
        added=$((added + 1))
    done < <(extra_input_ports)

    if [ "$added" -gt 0 ]; then
        log_json INFO "extra_input_ports" \
            "extra INPUT ports opened (Docker network only, IPv6)" \
            "count=${added}"
    fi
}


setup_iptables() {
    log_json INFO "setup_iptables" "Configuring IPv4 firewall"

    local docker_network
    docker_network=$(
        ip -o addr show dev eth0 2>/dev/null |
            awk '$3=="inet"{print $4}' || true
    )

    get_vpn_port_proto "$VPN_CONF"

    iptables -F
    iptables -X
    iptables -t nat -F

    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT DROP

    # S1: final kill switch. NO DNS (53) or DoT (853) rule without
    # interface: DNS only leaves via the tunnel (the -o tun+/tap+/
    # wg+ rules below). If the tunnel drops, DNS fails instead of leaking via
    # eth0 with the real IP. The VPN remotes are already pinned by IP, the
    # reconnect needs no DNS. ipt_add_853 becomes a no-op.
    FW_TUNNEL_ONLY=1

    # S3: forbid the proxy from reaching private networks (after the flush).
    if ! setup_proxy_egress_filter; then
        FW_FAILED=1
        return 1
    fi

    # INPUT
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -i lo -j ACCEPT

    if [ -n "$docker_network" ]; then
        iptables -A INPUT -s "$docker_network" -p tcp --dport "$PROXY_PORT" -j ACCEPT
    fi

    # External proxy access (if explicitly enabled)
    if [ "${ALLOW_EXTERNAL_PROXY_ACCESS:-false}" = "true" ]; then
        iptables -A INPUT -p tcp --dport "$PROXY_PORT" -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
        log_json INFO "setup_iptables" \
            "Proxy port open to external access" \
            "port=${PROXY_PORT}"
    else
        log_json INFO "setup_iptables" \
            "Proxy port restricted to Docker network only" \
            "port=${PROXY_PORT}"
    fi

    # Extra input ports (opt-in): services sharing the network namespace
    add_extra_input_rules_v4 "$docker_network"

    # Prometheus metrics: opt-in network access. By default the endpoint listens
    # on loopback inside the container (docker exec / 127.0.0.1 mapping) and
    # NO INPUT rule is opened. With METRICS_BIND != 127.0.0.1
    # (e.g. 0.0.0.0 for a Prometheus scrape from the LAN), we open the
    # listen port in INPUT - exposure remains under the explicit
    # control of the user (see README "Prometheus Metrics").
    if [ "${ENABLE_METRICS:-false}" = "true" ] &&
       [ "${METRICS_BIND:-127.0.0.1}" != "127.0.0.1" ]; then
        iptables -A INPUT -p tcp --dport "${METRICS_PORT:-9100}" -j ACCEPT
        log_json WARN "setup_iptables" \
            "metrics endpoint reachable from the network (explicit opt-in)" \
            "bind=${METRICS_BIND}" "port=${METRICS_PORT:-9100}"
    fi

    # FORWARD
    iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i lo -j ACCEPT

    if [ -n "$docker_network" ]; then
        iptables -A FORWARD -s "$docker_network" -j ACCEPT
        iptables -A FORWARD -d "$docker_network" -j ACCEPT
    fi

    iptables -A FORWARD -i tailscale+ -o tun+ -j ACCEPT
    iptables -A FORWARD -i tailscale+ -o tap+ -j ACCEPT
    iptables -A FORWARD -i tailscale+ -o wg+ -j ACCEPT
    iptables -A FORWARD -i tun+ -o tailscale+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i tap+ -o tailscale+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i wg+ -o tailscale+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    # NetBird: the default kernel interface is wt0 - same rules as
    # Tailscale (flows from the mesh to the tunnel only, the
    # return goes through conntrack ESTABLISHED,RELATED).
    iptables -A FORWARD -i wt+ -o tun+ -j ACCEPT
    iptables -A FORWARD -i wt+ -o tap+ -j ACCEPT
    iptables -A FORWARD -i wt+ -o wg+ -j ACCEPT
    iptables -A FORWARD -i tun+ -o wt+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i tap+ -o wt+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i wg+ -o wt+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    # OUTPUT - allowed interfaces
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT
    iptables -A OUTPUT -o tun+ -j ACCEPT
    iptables -A OUTPUT -o tap+ -j ACCEPT
    iptables -A OUTPUT -o wg+ -j ACCEPT
    iptables -A OUTPUT -o tailscale+ -j ACCEPT
    iptables -A OUTPUT -o wt+ -j ACCEPT

    if [ -n "$docker_network" ]; then
        iptables -A OUTPUT -d "$docker_network" -j ACCEPT
    fi

    # Proxy responses (allow replies back when external access enabled)
    if [ "${ALLOW_EXTERNAL_PROXY_ACCESS:-false}" = "true" ]; then
        iptables -A OUTPUT -p tcp --sport "$PROXY_PORT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        log_json INFO "setup_iptables" \
            "Proxy response traffic allowed via eth0" \
            "port=${PROXY_PORT}"
    fi

    # Metrics: local output to the endpoint (configurable METRICS_PORT)
    iptables -A OUTPUT -p tcp -d 127.0.0.1 --dport "${METRICS_PORT:-9100}" -j ACCEPT

    # Local DNS
    iptables -A OUTPUT -p udp -d 127.0.0.1 --dport 53 -j ACCEPT
    iptables -A OUTPUT -p tcp -d 127.0.0.1 --dport 53 -j ACCEPT
    iptables -A OUTPUT -p udp -d 127.0.0.1 --dport 5053 -j ACCEPT
    iptables -A OUTPUT -p tcp -d 127.0.0.1 --dport 5053 -j ACCEPT

    # S1: upstream DNS (classic mode) and DoT (853) go only through
    # the tunnel via the "-o tun+/tap+/wg+ -j ACCEPT" rules above. No
    # 53/853 rule per destination here.
    if [ "${ENABLE_DOT:-false}" = "true" ]; then
        # External DNS kill switch.
        iptables -A OUTPUT -p udp ! -d 127.0.0.0/8 --dport 53 -j DROP
        iptables -A OUTPUT -p tcp ! -d 127.0.0.0/8 --dport 53 -j DROP

        log_json INFO "setup_iptables" \
            "DoT DNS leak prevention: external port 53 blocked"
    fi
    log_json INFO "setup_iptables" \
        "DNS/DoT upstream allowed through the VPN tunnel only"

    # DNS_BYPASS_VPN=true: local DNS servers pinned outside the tunnel
    # (ACCEPT rules per destination + host routes). No-op otherwise.
    dns_bypass_allow_firewall
    dns_bypass_install_routes

    # Remove the bootstrap tcp/443 rule added by firewall_early_lockdown
    # (the targeted VPN rules and the tun interface take over).
    iptables -D OUTPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null || true

    # Internal Docker DNS.
    if grep -Fq "127.0.0.11" "$RESOLV_CONF" 2>/dev/null; then
        iptables -A OUTPUT -d 127.0.0.11 -j ACCEPT
        iptables -A OUTPUT -p udp -d 127.0.0.11 --dport 53 -j ACCEPT
        iptables -A OUTPUT -p tcp -d 127.0.0.11 --dport 53 -j ACCEPT
    fi

    # VPN Configuration - rules targeted per remote (C2/R2/R6): the IPs were
    # resolved during the bootstrap (firewall_early_lockdown) and stored
    # in VPN_REMOTE_IPS in the form "ip|port|proto". Resolving here would be
    # too late in DoT mode (external port 53 blocked). No port fallback:
    # if no rule is added, we fail closed (fail-closed).
    local phys_iface
    phys_iface=$(get_physical_iface)
    phys_iface="${phys_iface:-eth0}"

    local endpoint rest r_ip r_port r_proto
    local rule_added=0
    for endpoint in ${VPN_REMOTE_IPS:-}; do
        rest="${endpoint#*|}"
        r_ip="${endpoint%%|*}"
        r_port="${rest%%|*}"
        r_proto="${rest#*|}"
        [ -n "$r_ip" ] && [ -n "$r_port" ] && [ -n "$r_proto" ] || continue

        if [[ "$r_ip" =~ : ]]; then
            if ipt6 -A OUTPUT -o "$phys_iface" -d "$r_ip" -p "$r_proto" --dport "$r_port" -j ACCEPT; then
                rule_added=$((rule_added + 1))
            else
                log_json ERROR "setup_iptables" \
                    "failed to add IPv6 VPN remote rule" \
                    "ip=${r_ip}" "proto=${r_proto}" "port=${r_port}"
            fi
        else
            if iptables -A OUTPUT -o "$phys_iface" -d "$r_ip" -p "$r_proto" --dport "$r_port" -j ACCEPT; then
                rule_added=$((rule_added + 1))
                log_json INFO "setup_iptables" \
                    "VPN remote allowed" \
                    "iface=${phys_iface}" "ip=${r_ip}" "proto=${r_proto}" "port=${r_port}"
            else
                log_json ERROR "setup_iptables" \
                    "failed to add VPN remote rule" \
                    "iface=${phys_iface}" "ip=${r_ip}" "proto=${r_proto}" "port=${r_port}"
            fi
        fi
    done

    if [ "$rule_added" -eq 0 ]; then
        log_json ERROR "setup_iptables" \
            "no VPN remote rule could be added - failing closed" \
            "endpoints=${VPN_REMOTE_IPS:-none}"
        FW_FAILED=1
        return 1
    fi

    if [ "${VPN_TYPE:-openvpn}" = "wireguard" ]; then
        iptables -A OUTPUT -o wg+ -j ACCEPT
        iptables -t nat -A POSTROUTING -o wg+ -j MASQUERADE
        log_json INFO "setup_iptables" "WireGuard firewall rules configured" \
            "remotes=${rule_added}"
    else
        iptables -t nat -A POSTROUTING -o tun+ -j MASQUERADE
        iptables -t nat -A POSTROUTING -o tap+ -j MASQUERADE
        log_json INFO "setup_iptables" "OpenVPN firewall rules configured" \
            "vpn_proto=${VPN_PROTO}" \
            "vpn_port=${VPN_PORT}" \
            "remotes=${rule_added}"
    fi

    log_json INFO "setup_iptables" \
        "IPv4 configured - kill switch active" \
        "vpn_proto=${VPN_PROTO}" \
        "vpn_port=${VPN_PORT}"
}

# ===========================================================================
# IPv6 Firewall - Kill switch + DNS leak prevention
# ===========================================================================

setup_ip6tables() {
    log_json INFO "setup_ip6tables" "Configuring IPv6 firewall"

    # S5: fail-closed (see firewall_early_lockdown).
    if ipv6_in_use && ! ip6tables_usable; then
        log_json ERROR "setup_ip6tables" \
            "IPv6 is active but ip6tables is unusable - refusing to continue (IPv6 would bypass the VPN)" \
            "hint=add sysctl net.ipv6.conf.all.disable_ipv6=1 or load the ip6_tables kernel module"
        return 1
    fi

    if ! command_exists ip6tables; then
        log_json WARN "setup_ip6tables" \
            "ip6tables not installed, skipping"
        return 0
    fi

    if [ ! -f /proc/net/if_inet6 ]; then
        log_json WARN "setup_ip6tables" \
            "IPv6 not available, skipping"
        return 0
    fi

    local docker6_network
    local phys_iface_v6
    phys_iface_v6=$(get_physical_iface)
    phys_iface_v6="${phys_iface_v6:-eth0}"

    docker6_network=$(
        ip -o addr show dev eth0 2>/dev/null |
            awk '$3=="inet6"{print $4; exit}' || true
    )

    ipt6 -F
    ipt6 -X
    ipt6 -t nat -F

    ipt6_must -P INPUT DROP || return 1
    ipt6_must -P FORWARD DROP || return 1
    ipt6_must -P OUTPUT DROP || return 1

    # S3: same proxy egress filter as in IPv4.
    setup_proxy_egress_filter_v6

    ipt6 -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A INPUT -p icmpv6 -j ACCEPT
    ipt6 -A INPUT -i lo -j ACCEPT

    if [ -n "$docker6_network" ]; then
        ipt6 -A INPUT -s "$docker6_network" -p tcp --dport "$PROXY_PORT" -j ACCEPT
    fi

    # External proxy access (if explicitly enabled)
    if [ "${ALLOW_EXTERNAL_PROXY_ACCESS:-false}" = "true" ]; then
        ipt6 -A INPUT -p tcp --dport "$PROXY_PORT" -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
    fi

    # Extra input ports (opt-in): services sharing the network namespace
    add_extra_input_rules_v6 "$docker6_network"

    ipt6 -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A FORWARD -p icmpv6 -j ACCEPT
    ipt6 -A FORWARD -i lo -j ACCEPT

    if [ -n "$docker6_network" ]; then
        ipt6 -A FORWARD -s "$docker6_network" -j ACCEPT
        ipt6 -A FORWARD -d "$docker6_network" -j ACCEPT
    fi

    ipt6 -A FORWARD -i tailscale+ -o tun+ -j ACCEPT
    ipt6 -A FORWARD -i tailscale+ -o tap+ -j ACCEPT
    ipt6 -A FORWARD -i tailscale+ -o wg+ -j ACCEPT
    ipt6 -A FORWARD -i tun+ -o tailscale+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A FORWARD -i tap+ -o tailscale+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A FORWARD -i wg+ -o tailscale+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    # NetBird (interface wt0) - see IPv4 rules.
    ipt6 -A FORWARD -i wt+ -o tun+ -j ACCEPT
    ipt6 -A FORWARD -i wt+ -o tap+ -j ACCEPT
    ipt6 -A FORWARD -i wt+ -o wg+ -j ACCEPT
    ipt6 -A FORWARD -i tun+ -o wt+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A FORWARD -i tap+ -o wt+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A FORWARD -i wg+ -o wt+ \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    ipt6 -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt6 -A OUTPUT -o lo -j ACCEPT
    ipt6 -A OUTPUT -o tun+ -j ACCEPT
    ipt6 -A OUTPUT -o tap+ -j ACCEPT
    ipt6 -A OUTPUT -o tailscale+ -j ACCEPT
    ipt6 -A OUTPUT -o wt+ -j ACCEPT
    ipt6 -A OUTPUT -o wg+ -j ACCEPT

    if [ -n "$docker6_network" ]; then
        ipt6 -A OUTPUT -d "$docker6_network" -j ACCEPT
    fi

    # Proxy responses (allow replies back when external access enabled)
    if [ "${ALLOW_EXTERNAL_PROXY_ACCESS:-false}" = "true" ]; then
        ipt6 -A OUTPUT -p tcp --sport "$PROXY_PORT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    fi

    # Metrics: local output to the endpoint (configurable METRICS_PORT)
    ipt6 -A OUTPUT -p tcp -d ::1 --dport "${METRICS_PORT:-9100}" -j ACCEPT

    ipt6 -A OUTPUT -p udp -d ::1 --dport 53 -j ACCEPT
    ipt6 -A OUTPUT -p tcp -d ::1 --dport 53 -j ACCEPT
    ipt6 -A OUTPUT -p udp -d ::1 --dport 5053 -j ACCEPT
    ipt6 -A OUTPUT -p tcp -d ::1 --dport 5053 -j ACCEPT

    if [ "${ENABLE_DOT:-false}" = "true" ]; then
        ipt6 -A OUTPUT -p udp ! -d ::1 --dport 53 -j DROP 2>/dev/null || true
        ipt6 -A OUTPUT -p tcp ! -d ::1 --dport 53 -j DROP 2>/dev/null || true

        log_json INFO "setup_ip6tables" \
            "DoT DNS leak prevention: IPv6 port 53 blocked"
    fi
    # S1: no upstream DNS rule per destination - IPv6 DNS goes
    # only through the tunnel (the -o tun+/tap+/wg+ rules above).

    # B4: the IPv6 remote rules were added by setup_iptables
    # (VPN_REMOTE_IPS loop) BUT the "ipt6 -F" at the top of this function
    # flushes them. Re-add the IPv6 endpoints from the pre-resolved list.
    local endpoint rest6 r6_ip r6_port r6_proto
    for endpoint in ${VPN_REMOTE_IPS:-}; do
        rest6="${endpoint#*|}"
        r6_ip="${endpoint%%|*}"
        r6_port="${rest6%%|*}"
        r6_proto="${rest6#*|}"
        [[ "$r6_ip" =~ : ]] || continue
        ipt6 -A OUTPUT -o "$phys_iface_v6" -d "$r6_ip" -p "$r6_proto" --dport "$r6_port" -j ACCEPT
    done

    # DNS_BYPASS_VPN=true: IPv6 ACCEPT rules for the DoT servers pinned
    # outside the tunnel (the ipt6 -F above flushed those of setup_iptables).
    dns_bypass_allow_firewall

    ipt6 -t nat -A POSTROUTING -o tun+ -j MASQUERADE
    ipt6 -t nat -A POSTROUTING -o tap+ -j MASQUERADE
    ipt6 -t nat -A POSTROUTING -o wg+ -j MASQUERADE

    log_json INFO "setup_ip6tables" \
        "IPv6 configured - kill switch active"
}

# ===========================================================================
# Advanced proxy routing - force proxy responses via physical interface
# ===========================================================================

setup_proxy_routing() {
    if [ "${ALLOW_EXTERNAL_PROXY_ACCESS:-false}" != "true" ]; then
        log_json INFO "setup_proxy_routing" \
            "Skipped - ALLOW_EXTERNAL_PROXY_ACCESS is not true"
        return 0
    fi

    log_json INFO "setup_proxy_routing" \
        "Configuring proxy routing to force responses via physical interface"

    # Track proxy client connections in conntrack and mark response packets.
    # Using CONNMARK is more reliable than only matching source port in OUTPUT.
    if ! iptables -t mangle -C PREROUTING -p tcp --dport "$PROXY_PORT" -j CONNMARK --set-mark 0x1 2>/dev/null; then
        iptables -t mangle -A PREROUTING -p tcp --dport "$PROXY_PORT" -j CONNMARK --set-mark 0x1
    fi

    # Restore packet mark from connection mark for locally generated responses.
    if ! iptables -t mangle -C OUTPUT -m connmark --mark 0x1 -j MARK --set-mark 0x1 2>/dev/null; then
        iptables -t mangle -A OUTPUT -m connmark --mark 0x1 -j MARK --set-mark 0x1
    fi

    # Fallback: directly mark packets emitted from proxy port.
    if ! iptables -t mangle -C OUTPUT -p tcp --sport "$PROXY_PORT" -j MARK --set-mark 0x1 2>/dev/null; then
        iptables -t mangle -A OUTPUT -p tcp --sport "$PROXY_PORT" -j MARK --set-mark 0x1
    fi

    # Create a new routing table for marked traffic
    # Use table 100 (avoid conflicts with default tables 0-252)
    # Ensure the rt_tables directory and file exist. Read-only rootfs: the
    # writes are best-effort - the routing commands below
    # use the table NUMBER (100), the name "proxy_rt" is only a
    # readability comfort for the operator, its absence changes nothing.
    mkdir -p /etc/iproute2 2>/dev/null || true
    touch /etc/iproute2/rt_tables 2>/dev/null || true
    
    if ! grep -q "^100" /etc/iproute2/rt_tables 2>/dev/null; then
        echo "100 proxy_rt" >> /etc/iproute2/rt_tables 2>/dev/null || true
    fi

    # Get the main gateway and interface (usually eth0)
    local main_gateway
    local main_iface
    main_gateway=$(ip route show | grep "^default" | grep -v "tun\|tap\|wg" | awk '{print $3}' | head -1)
    main_iface=$(ip route show | grep "^default" | grep -v "tun\|tap\|wg" | awk '{print $5}' | head -1)

    if [ -z "$main_gateway" ] || [ -z "$main_iface" ]; then
        log_json WARN "setup_proxy_routing" \
            "Could not determine main gateway or interface - skipping advanced routing"
        return 0
    fi

    # Keep proxy routing table in sync with current gateway/interface.
    ip route replace default via "$main_gateway" dev "$main_iface" table 100 2>/dev/null || true

    # Route marked packets via proxy routing table with high priority
    # so it wins over source-based rules (e.g. table 10).
    if ! ip rule show | grep -q "pref 100 .*fwmark 0x1 .*lookup proxy_rt\|pref 100 .*fwmark 0x1 .*lookup 100"; then
        ip rule add pref 100 fwmark 0x1 lookup 100 2>/dev/null || true
    fi

    log_json INFO "setup_proxy_routing" \
        "Proxy routing configured - connmark + fwmark policy active" \
        "gateway=${main_gateway}" \
        "interface=${main_iface}" \
        "mark=0x1" \
        "table=100"
}

# ===========================================================================
# Return routes configuration
# ===========================================================================

setup_return_routes() {
    log_json INFO "setup_return_routes" "Configuring return routes"

    local iface gw gw6 ips ip6s ip

    iface=$(
        ip route 2>/dev/null |
            awk '/^default/{print $5; exit}'
    )

    if [ -z "$iface" ]; then
        log_json WARN "setup_return_routes" \
            "no default interface found, skipping"
        return 0
    fi

    gw=$(
        ip -4 route show dev "$iface" 2>/dev/null |
            awk '/default/{print $3; exit}'
    )

    gw6=$(
        ip -6 route show dev "$iface" 2>/dev/null |
            awk '/default/{print $3; exit}'
    )

    ips=$(
        ip -4 addr show dev "$iface" 2>/dev/null |
            awk -F'[ /]+' '/inet /{print $3}'
    )

    ip6s=$(
        ip -6 addr show dev "$iface" 2>/dev/null |
            awk -F'[ /]+' '/inet6.*global/{print $3}'
    )

    for ip in $ips; do
        if ! ip -4 rule show table 10 2>/dev/null | grep -q "$ip"; then
            ip rule add from "$ip" lookup 10 2>/dev/null || true
        fi

        # NB: no "iptables -A INPUT -d $ip -j ACCEPT": this rule
        # accepted ANY packet addressed to the container from any
        # source, cancelling INPUT DROP and ALLOW_EXTERNAL_PROXY_ACCESS. The
        # legitimate packets (conntrack ESTABLISHED,RELATED) already pass.
    done

    if [ -n "$gw" ]; then
        if ! ip -4 route show table 10 2>/dev/null | grep -q "default"; then
            ip route add default via "$gw" table 10 2>/dev/null || true
        fi
    fi

    local ip6
    for ip6 in $ip6s; do
        if ! ip -6 rule show table 10 2>/dev/null | grep -q "$ip6"; then
            ip -6 rule add from "$ip6" lookup 10 2>/dev/null || true
        fi
        # No INPUT -d $ip6 ACCEPT rule (see IPv4 loop above).
    done

    if [ -n "$gw6" ]; then
        if ! ip -6 route show table 10 2>/dev/null | grep -q "default"; then
            ip -6 route add default via "$gw6" table 10 2>/dev/null || true
        fi
    fi

    log_json INFO "setup_return_routes" \
        "return routes configured" \
        "iface=${iface}"

    # DNS_BYPASS_VPN=true: re-assert the host routes of the local DNS
    # servers - the tunnel has just installed its default routes (redirect-gateway
    # or 0.0.0.0/1+128.0.0.0/1), the DNS routes must stay via eth0.
    # Idempotent; also called after each VPN restart.
    dns_bypass_install_routes
}

# ===========================================================================
# Cleanup routes on restart
# ===========================================================================

cleanup_routes_on_restart() {
    local tun_dev

    tun_dev=$(find_vpn_interface || true)

    if [ -n "$tun_dev" ] &&
        ip link show "$tun_dev" >/dev/null 2>&1; then

        log_json DEBUG "supervisor" \
            "cleaning up TUN device" \
            "dev=$tun_dev"

        timeout 3 ip addr flush dev "$tun_dev" 2>/dev/null || true
    fi

    # NB: NEVER delete the "default" route: on point-to-point networks
    # the physical default is "default via 0.0.0.0 dev eth0"
    # and the old "ip route del default via 0.0.0.0" deleted it. Nothing
    # restores it afterwards in the namespace (Docker only sets it at
    # container creation) -> container ENETUNREACH forever
    # (OpenVPN "Network unreachable", dnsmasq "upstream DNS not responding").
    # The tunnel's /1 routes are removed by OpenVPN itself on a clean
    # shutdown; the dels below only target leftovers of a crash
    # (this function is only called after the VPN has been killed and awaited).
    timeout 3 ip route del 0.0.0.0/1 2>/dev/null || true
    timeout 3 ip route del 128.0.0.0/1 2>/dev/null || true
    # Clean up WireGuard routes
    timeout 3 ip route del 0.0.0.0/1 dev wg0 2>/dev/null || true
    timeout 3 ip route del 128.0.0.0/1 dev wg0 2>/dev/null || true

    # Tripwire: if the physical default route has disappeared (previous bug,
    # manual manipulation), nothing will leave the container anymore. Docker only
    # sets it at container creation: restore it from the gateway
    # memorized at startup (v10 analysis, section 2 - "still useful").
    if ! ip route show default 2>/dev/null | grep -q .; then
        local saved_gw saved_iface
        saved_gw=$(cat /tmp/.default_gw 2>/dev/null || true)
        saved_iface=$(cat /tmp/.default_iface 2>/dev/null || true)
        if [ -n "$saved_gw" ] && [ -n "$saved_iface" ]; then
            if ip route replace default via "$saved_gw" dev "$saved_iface" 2>/dev/null; then
                log_json WARN "cleanup_routes_on_restart" \
                    "default route was missing - restored from startup snapshot" \
                    "gw=${saved_gw}" "iface=${saved_iface}"
            else
                log_json ERROR "cleanup_routes_on_restart" \
                    "no default route left and restore failed - external network unreachable" \
                    "gw=${saved_gw}" "iface=${saved_iface}"
            fi
        else
            log_json ERROR "cleanup_routes_on_restart" \
                "no default route left in container - external network unreachable" \
                "hint=no startup gateway snapshot found (/tmp/.default_gw)"
        fi
    fi
}

# Memorizes the physical default route (to be called once at startup,
# before any VPN) so it can be restored if it disappears.
# Usage: snapshot_default_route
snapshot_default_route() {
    local gw iface
    gw=$(ip route show 2>/dev/null | grep "^default" |
        grep -v "tun\|tap\|wg" | awk '{print $3}' | head -1)
    iface=$(ip route show 2>/dev/null | grep "^default" |
        grep -v "tun\|tap\|wg" | awk '{print $5}' | head -1)
    [ -n "$gw" ] && [ -n "$iface" ] || return 0
    echo "$gw" > /tmp/.default_gw
    echo "$iface" > /tmp/.default_iface
    log_json DEBUG "firewall" \
        "default route snapshot saved" \
        "gw=${gw}" "iface=${iface}"
}
