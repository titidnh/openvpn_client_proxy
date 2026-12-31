#!/bin/bash

# ===========================================================================
# openvpn.sh - OpenVPN startup script
# 
# This script starts OpenVPN with the specified configuration.
# It is designed to be called by the main supervisor (start.sh).
# 
# Author: Vibe Code (2026 improvement)
# License: MIT
# Version: 3.3.0
# ===========================================================================

set -euo pipefail

# Load common functions
source "/usr/local/lib/common.sh"

# Initialize the environment
init_environment

# ===========================================================================
# Configuration
# ===========================================================================

# OpenVPN configuration directory and file. VPN_CONF is selected and
# preflighted by init_environment, while the --cd directory keeps relative
# certificate and auth paths anchored to the mounted profile.
conf="${VPN_CONF:-${DEFAULT_VPN_DIR}/vpn.conf}"
dir="$(dirname "$conf")"

# Check that the configuration file exists
if [ ! -f "$conf" ]; then
    log_json ERROR "openvpn.sh" \
        "Configuration file not found" \
        "expected=${conf}"
    exit 1
fi

# Check that the directory exists
if [ ! -d "$dir" ]; then
    log_json ERROR "openvpn.sh" \
        "Configuration directory not found" \
        "expected=${dir}"
    exit 1
fi

# Check that OpenVPN is installed
if ! command_exists openvpn; then
    log_json ERROR "openvpn.sh" "openvpn command not found"
    exit 1
fi

# ===========================================================================
# Execution
# ===========================================================================

# v8: if the firewall has resolved the remotes (VPN_REMOTE_MAP, "host=ip1,ip2 ..."),
# write a config WHERE the remote host lines are replaced by the resolved
# IPs - OpenVPN must NOT re-resolve the hostname, otherwise it may get
# another IP from the DNS round-robin, blocked by the kill switch.
if [ -n "${VPN_REMOTE_MAP:-}" ]; then
    # /vpn is often mounted read-only (ro volume) - the resolved config is
    # written to a tmpfs (memory), NEVER to /tmp: docker-compose.yml mounts a
    # named persistent volume on /tmp, and the copied config embeds the
    # inline secrets (<key>, <auth-user-pass>).
    # umask 077: the file is created with mode 600 (no 644 window).
    # --cd stays on $dir for the relative certificates/keys of the original
    # config.
    umask 077
    resolved_conf="$(mktemp /dev/shm/vpn.resolved.XXXXXX 2>/dev/null \
        || mktemp /run/vpn.resolved.XXXXXX 2>/dev/null \
        || mktemp /tmp/vpn.resolved.XXXXXX)"
    awk -v map="${VPN_REMOTE_MAP}" '
        BEGIN {
            n = split(map, m, " ")
            for (i = 1; i <= n; i++) {
                split(m[i], kv, "=")
                hosts[kv[1]] = kv[2]
            }
        }
        # v8-3.2: same cleanup as parse_vpn_remotes (UTF-8 BOM, CR) -
        # otherwise a remote on the first line with a BOM is not rewritten and
        # OpenVPN re-resolves the hostname (unauthorized IP, kill switch).
        { sub(/^\xef\xbb\xbf/, ""); sub(/\r$/, "") }
        {
            if ($1 == "remote" && ($2 in hosts)) {
                port = ($3 ~ /^[0-9]+$/) ? $3 : ""
                proto = ($4 != "") ? $4 : ""
                np = split(hosts[$2], ips, ",")
                for (j = 1; j <= np; j++) {
                    line = "remote " ips[j]
                    if (port != "") line = line " " port
                    if (proto != "") line = line " " proto
                    print line
                }
                next
            }
            if ($1 == "remote" && $2 !~ /^[0-9.]+$/ && ($2 in hosts) == 0)
                left = $2
            print
        }
        END {
            if (left)
                print "WARN: remote hostname not pinned by VPN_REMOTE_MAP: " left > "/dev/stderr"
        }
    ' "$conf" > "$resolved_conf" || true
    if [ -s "$resolved_conf" ]; then
        chmod 600 "$resolved_conf"
        log_json INFO "openvpn.sh" \
            "using firewall-resolved remotes config" \
            "map=${VPN_REMOTE_MAP}"
        conf="$resolved_conf"
    else
        log_json WARN "openvpn.sh" "resolved config generation failed - using original"
    fi
fi

# R1 (security review 2026-10): otherwise openvpn runs as root for its entire
# life, while it processes options pushed by the VPN server
# (routes, dhcp-option, up/down scripts). --user/--group drop privileges
# once the tun device is created; --persist-tun/--persist-key allow SIGUSR1
# reconnects without re-opening /dev/net/tun (impossible as non-root).
# Explicit opt-out: OPENVPN_DROP_PRIVILEGES=false
# (e.g. config with up/down scripts requiring root).
extra_flags=()
if [ "${OPENVPN_DROP_PRIVILEGES:-true}" = "true" ]; then
    extra_flags+=(--user vpn --group vpn --persist-tun --persist-key)
    log_json INFO "openvpn.sh" \
        "privilege drop enabled - openvpn will run as vpn:vpn after tun setup"
fi

# DNS_FROM_VPN: capture the DNS dhcp-options pushed by the server.
# --up runs as root BEFORE the privilege drop; --route-up covers SIGUSR1
# reconnects (--persist-tun replays route-up, not up) and runs as user vpn -
# start_openvpn_local (start.sh) pre-creates the target file as vpn:vpn.
# The hook captures ONLY the DNS dhcp-options (routing/script options remain
# ignored: script-security 2 is required for external hooks but no other
# hook is declared here).
if [ "${DNS_FROM_VPN:-false}" = "true" ]; then
    extra_flags+=(--script-security 2
                  --up /usr/local/bin/vpn-dns-up.sh
                  --route-up /usr/local/bin/vpn-dns-up.sh)
    log_json INFO "openvpn.sh" \
        "DNS_FROM_VPN enabled - pushed dhcp-option DNS servers will be captured" \
        "file=${VPN_PUSHED_DNS_FILE}"
fi

log_json INFO "openvpn.sh" \
    "Starting OpenVPN" \
    "config=${conf}" \
    "dir=${dir}"

exec openvpn --cd "$dir" --config "$conf" "${extra_flags[@]}"
