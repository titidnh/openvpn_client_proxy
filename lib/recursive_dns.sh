#!/bin/bash
# ============================================================================
# lib/recursive_dns.sh - Recursive validating resolver (second unbound)
# ============================================================================
# Opt-in (ENABLE_DNS_RECURSIVE=true): runs an INDEPENDENT unbound instance
# that resolves recursively from the DNS root servers with STRICT DNSSEC
# validation, on RECURSIVE_DNS_PORT (default 5335), usable from the Docker
# network (and from the LAN behind a published port +
# ALLOW_EXTERNAL_RECURSIVE_ACCESS=true). It shares nothing with the DoT
# instance: own config file, own RFC 5011 anchor file, own PID slot - the
# two features can run together (ENABLE_DOT=true + ENABLE_DNS_RECURSIVE=true).
#
# Security posture (in depth):
# 1. unbound ACL: refuse by default; only loopback + RECURSIVE_DNS_ALLOWED_NETS
#    are allowed (an accidentally Internet-exposed published port does not
#    make this an open resolver / amplification DDoS source).
# 2. Container firewall: INPUT restricted to the Docker network subnet (same
#    posture as PROXY_PORT); fully open only with the explicit
#    ALLOW_EXTERNAL_RECURSIVE_ACCESS=true (cf. add_recursive_dns_input_rules_v4).
# 3. Recursion egress follows the kill switch: root/TLD/auth servers are only
#    reachable through the VPN tunnel (no DNS_BYPASS_VPN variant here - the
#    point of this container is that the whole stack exits via the tunnel).
# 4. DNSSEC: strict validation, never disabled. RFC 5011 auto-anchor when the
#    anchor file can be provisioned; static KSK-2024 trust anchor as
#    fail-closed fallback otherwise.
# ============================================================================

# true only when the user opted in. Usage: recursive_dns_enabled
recursive_dns_enabled() {
    [ "${ENABLE_DNS_RECURSIVE:-false}" = "true" ]
}

# Validates RECURSIVE_DNS_ALLOWED_NETS and echoes one valid net per line
# (stdout; log_json warnings go to stderr and never pollute the captured
# output). A bare IP is treated as a /32. Usage: recursive_allowed_nets
recursive_allowed_nets() {
    local entry ip prefix
    local list="${RECURSIVE_DNS_ALLOWED_NETS:-}"

    for entry in ${list//,/ }; do
        [ -n "$entry" ] || continue

        ip="${entry%/*}"
        prefix="${entry#*/}"
        [ "$prefix" = "$entry" ] && prefix="32"

        if ! [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] ||
           [ "$((10#${BASH_REMATCH[1]}))" -gt 255 ] ||
           [ "$((10#${BASH_REMATCH[2]}))" -gt 255 ] ||
           [ "$((10#${BASH_REMATCH[3]}))" -gt 255 ] ||
           [ "$((10#${BASH_REMATCH[4]}))" -gt 255 ] ||
           ! [[ "$prefix" =~ ^[0-9]+$ ]] ||
           [ "$prefix" -lt 0 ] || [ "$prefix" -gt 32 ]; then
            log_json WARN "recursive_allowed_nets" \
                "invalid network ignored" "value=${entry}" \
                "var=RECURSIVE_DNS_ALLOWED_NETS"
            continue
        fi

        printf '%s/%s\n' "$ip" "$prefix"
    done
}

# Writes the IPv4 root hints (the instance runs with do-ip6: no, like the
# DoT resolver). /run is tmpfs: the file is regenerated at every startup
# (read-only rootfs support). Source: InterNIC named.root, verified
# 2026-11-12 (root zone version 2026111201). Usage:
# write_recursive_root_hints <file>
write_recursive_root_hints() {
    local hints_file="$1"

    cat > "$hints_file" <<'EOF'
; Root name servers (InterNIC named.root) - IPv4 only:
; this instance runs with do-ip6: no (same posture as the DoT resolver).
.                        3600000      NS    A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
.                        3600000      NS    B.ROOT-SERVERS.NET.
B.ROOT-SERVERS.NET.      3600000      A     170.247.170.2
.                        3600000      NS    C.ROOT-SERVERS.NET.
C.ROOT-SERVERS.NET.      3600000      A     192.33.4.12
.                        3600000      NS    D.ROOT-SERVERS.NET.
D.ROOT-SERVERS.NET.      3600000      A     199.7.91.13
.                        3600000      NS    E.ROOT-SERVERS.NET.
E.ROOT-SERVERS.NET.      3600000      A     192.203.230.10
.                        3600000      NS    F.ROOT-SERVERS.NET.
F.ROOT-SERVERS.NET.      3600000      A     192.5.5.241
.                        3600000      NS    G.ROOT-SERVERS.NET.
G.ROOT-SERVERS.NET.      3600000      A     192.112.36.4
.                        3600000      NS    H.ROOT-SERVERS.NET.
H.ROOT-SERVERS.NET.      3600000      A     198.97.190.53
.                        3600000      NS    I.ROOT-SERVERS.NET.
I.ROOT-SERVERS.NET.      3600000      A     192.36.148.17
.                        3600000      NS    J.ROOT-SERVERS.NET.
J.ROOT-SERVERS.NET.      3600000      A     192.58.128.30
.                        3600000      NS    K.ROOT-SERVERS.NET.
K.ROOT-SERVERS.NET.      3600000      A     193.0.14.129
.                        3600000      NS    L.ROOT-SERVERS.NET.
L.ROOT-SERVERS.NET.      3600000      A     199.7.83.42
.                        3600000      NS    M.ROOT-SERVERS.NET.
M.ROOT-SERVERS.NET.      3600000      A     202.12.27.33
EOF
}

# Generates the recursive unbound config. Returns 1 (config NOT installed,
# nothing started) when the feature is disabled, unbound is missing or
# unbound-checkconf rejects the file: the caller then skips the start
# without taking the rest of the stack down. Usage:
# configure_unbound_recursive
configure_unbound_recursive() {
    recursive_dns_enabled || return 1

    if ! command_exists unbound; then
        log_json ERROR "configure_unbound_recursive" \
            "unbound binary not found - recursive resolver disabled"
        return 1
    fi

    local port="${RECURSIVE_DNS_PORT:-$DEFAULT_RECURSIVE_DNS_PORT}"

    if ! [[ "$port" =~ ^[0-9]+$ ]] ||
       [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        log_json ERROR "configure_unbound_recursive" \
            "invalid RECURSIVE_DNS_PORT" "value=${port}"
        return 1
    fi

    # Field debugging knob (0-5): the supervisor regenerates the config on
    # every in-place restart, so manual edits never survive; raise this
    # temporarily to trace validation/upstream issues in docker logs.
    local verbosity="${RECURSIVE_DNS_VERBOSITY:-1}"

    # Read-only rootfs: the generated config and root hints live in /run
    # (tmpfs), the RFC 5011 anchor in the /var/lib/unbound volume. /etc is
    # never written.
    local conf_dir
    conf_dir=$(dirname "$UNBOUND_RECURSIVE_CONF")

    mkdir -p "$conf_dir" /var/lib/unbound 2>/dev/null || true
    chmod 0755 "$conf_dir" 2>/dev/null || true
    chown -R unbound:unbound "$conf_dir" 2>/dev/null || true

    # Own RFC 5011 anchor file, NEVER shared with the DoT instance: two
    # processes updating the same auto-trust-anchor-file would race.
    local anchor="${RECURSIVE_ANCHOR_FILE:-/var/lib/unbound/root-recursive.key}"
    local anchor_mode="static"

    unbound-anchor -a "$anchor" 2>/dev/null || true

    # A usable RFC 5011 anchor contains DNSKEY records. When unbound-anchor
    # cannot fetch the root DNSKEY (observed behind VPN tunnels: the big
    # DNSKEY reply never arrives), it still exits 0 having written its
    # builtin DS bootstrap placeholder. A DS-only file must not be treated
    # as a provisioned RFC 5011 anchor: only DNSKEY content upgrades to
    # RFC 5011 mode, everything else falls back to the inline static
    # KSK-2024 DS so validation stays on (fail-closed, never insecure).
    if [ -f "$anchor" ] && grep -q " IN DNSKEY " "$anchor" 2>/dev/null; then
        # D2: chown AFTER unbound-anchor, otherwise root.key is created
        # root:root and unbound (user unbound) cannot update it (RFC 5011).
        chown unbound:unbound "$anchor" 2>/dev/null || true
        chmod 644 "$anchor" 2>/dev/null || true
        anchor_mode="rfc5011"
    else
        # Fail-closed fallback: validation MUST stay on even when the
        # anchor could not be provisioned with DNSKEYs (unbound-anchor
        # bootstrap failed or left its DS-only placeholder, read-only
        # rootfs without the unbound volume). Static KSK-2024 DS - manual
        # update needed at the next root KSK rollover (RFC 5011 takes
        # over as soon as a DNSKEY anchor can be provisioned).
        log_json WARN "configure_unbound_recursive" \
            "RFC 5011 anchor not provisionable (no DNSKEY) - using the static KSK-2024 trust anchor"
    fi

    local hints_file
    hints_file="${RECURSIVE_ROOT_HINTS_FILE:-${conf_dir}/root-recursive.hints}"

    write_recursive_root_hints "$hints_file" || return 1

    # ACL: loopback always allowed, then the configured nets (one per line).
    local acl="" net
    acl="    access-control: 127.0.0.0/8 allow"$'\n'

    while IFS= read -r net; do
        [ -n "$net" ] || continue
        acl="${acl}    access-control: ${net} allow"$'\n'
    done < <(recursive_allowed_nets)

    local conf_file
    conf_file=$(temp_file "unbound-recursive")

    cat > "$conf_file" <<EOF
server:
    # LAN service: binds all interfaces. Access is enforced by the ACL
    # below + the container firewall (INPUT restricted to the Docker
    # network, cf. add_recursive_dns_input_rules_v4).
    interface: 0.0.0.0
    port: ${port}
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes

    verbosity: ${verbosity}
    logfile: ""

    hide-identity: yes
    hide-version: yes
    use-caps-for-id: no

    # Tunnel-safe EDNS: advertise 1232 so upstream replies never need IP
    # fragmentation. The VPN tunnel's effective MTU is below 1500 and
    # fragmented DNSSEC answers (root DNSKEY RRset) are routinely lost,
    # which makes the validator SERVFAIL everything. 1232 is the DNS
    # flag day recommendation.
    edns-buffer-size: 1232

    # Access control: refuse by default; the most specific net wins.
    access-control: 0.0.0.0/0 refuse
${acl}
    # Full recursion from the DNS root (no forward-zone: the upstream is
    # the Internet itself). Egress follows the container kill switch:
    # queries leave only through the VPN tunnel.
    root-hints: ${hints_file}

    # DNSSEC: strict validation, never disabled (bogus data -> SERVFAIL).
    val-permissive-mode: no
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-algo-downgrade: yes
    harden-referral-path: yes
    aggressive-nsec: yes
    qname-minimisation: yes

    harden-glue: yes
    minimal-responses: yes
    unwanted-reply-threshold: 10000000

    cache-min-ttl: 60
    cache-max-ttl: 86400
    prefetch: yes
    prefetch-key: yes
    serve-expired: yes
    serve-expired-ttl: 3600
    serve-expired-client-timeout: 1800
EOF

    if [ "$anchor_mode" = "rfc5011" ]; then
        echo "    auto-trust-anchor-file: ${anchor}" >> "$conf_file"
    else
        echo "    trust-anchor: \". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\"" \
            >> "$conf_file"
    fi

    if [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ] &&
        [ -s "$DNS_BLOCKLIST_COMPILED_UNBOUND" ]; then

        echo "    include: \"${DNS_BLOCKLIST_COMPILED_UNBOUND}\"" \
            >> "$conf_file"

        log_json INFO "configure_unbound_recursive" \
            "ad/tracking DNS blocking active" \
            "file=${DNS_BLOCKLIST_COMPILED_UNBOUND}"
    fi

    if command_exists unbound-checkconf; then
        if ! unbound-checkconf "$conf_file" \
            >/tmp/unbound-recursive.checkconf 2>&1; then

            log_json ERROR "configure_unbound_recursive" \
                "unbound config test failed"

            cat /tmp/unbound-recursive.checkconf >&2 || true

            rm -f "$conf_file"
            return 1
        fi
    else
        log_json WARN "configure_unbound_recursive" \
            "unbound-checkconf not found - skipping syntax check"
    fi

    mv -f "$conf_file" "$UNBOUND_RECURSIVE_CONF" 2>/dev/null || true
    chmod 0644 "$UNBOUND_RECURSIVE_CONF" 2>/dev/null || true
    chown unbound:unbound "$UNBOUND_RECURSIVE_CONF" 2>/dev/null || true

    # Readable by unbound after the privilege drop
    chmod 0644 "$hints_file" 2>/dev/null || true
    chown unbound:unbound "$hints_file" 2>/dev/null || true

    log_json INFO "configure_unbound_recursive" \
        "config written" \
        "port=${port}" \
        "anchor=${anchor_mode}" \
        "allowed_nets=${RECURSIVE_DNS_ALLOWED_NETS:-default}" \
        "external_access=${ALLOW_EXTERNAL_RECURSIVE_ACCESS:-false}"
}

# Starts the recursive instance. Returns 0 (no-op) when the feature is
# disabled; non-zero on a startup failure WITHOUT touching the other
# services (auxiliary service by design). Usage: start_unbound_recursive
start_unbound_recursive() {
    recursive_dns_enabled || return 0

    if ! command_exists unbound; then
        log_json ERROR "start_unbound_recursive" \
            "unbound binary not found"
        return 1
    fi

    if ! configure_unbound_recursive; then
        log_json WARN "start_unbound_recursive" \
            "recursive resolver not started (see errors above) - other services continue"
        return 1
    fi

    # Targeted cleanup: NEVER a broad "pkill unbound" here, it would also
    # kill the DoT instance (same binary, different config).
    pkill -9 -f "^unbound -d -c ${UNBOUND_RECURSIVE_CONF}" 2>/dev/null || true
    sleep 1

    unbound -d -c "$UNBOUND_RECURSIVE_CONF" &
    SERVICE_PIDS[unbound_recursive]=$!

    # Only wait for the port to LISTEN: full resolution depends on the VPN
    # tunnel (kill switch: recursion egress only through tun+/tap+/wg+),
    # which is not necessarily up yet at this point - a dig test here
    # would produce false negatives during startup.
    local port="${RECURSIVE_DNS_PORT:-$DEFAULT_RECURSIVE_DNS_PORT}"
    local bound=0
    local i

    for i in $(seq 1 10); do
        if ! kill -0 "${SERVICE_PIDS[unbound_recursive]}" 2>/dev/null; then
            log_json WARN "start_unbound_recursive" \
                "recursive unbound exited during startup" \
                "pid=${SERVICE_PIDS[unbound_recursive]}"
            return 1
        fi

        if nc -z -w 1 127.0.0.1 "$port" >/dev/null 2>&1; then
            bound=1
            break
        fi

        sleep 1
    done

    if [ "$bound" -eq 1 ]; then
        log_json INFO "start_unbound_recursive" \
            "recursive resolver listening (root recursion, DNSSEC strict)" \
            "pid=${SERVICE_PIDS[unbound_recursive]}" \
            "port=${port}"
    else
        log_json WARN "start_unbound_recursive" \
            "recursive unbound not listening after startup window" \
            "pid=${SERVICE_PIDS[unbound_recursive]:-unknown}"
        return 1
    fi

    return 0
}

# Keepalive helper: restarts the recursive instance in place when its
# process died. The VPN stack is NOT restarted because of it (unlike the
# DoT unbound, the container's own resolution does not depend on it).
# Usage: restart_unbound_recursive_if_needed
restart_unbound_recursive_if_needed() {
    recursive_dns_enabled || return 0

    if is_process_running "${SERVICE_PIDS[unbound_recursive]:-0}"; then
        return 0
    fi

    log_json WARN "supervisor" \
        "recursive unbound died - restarting in place (VPN stack unaffected)"

    kill_if_running "${SERVICE_PIDS[unbound_recursive]:-0}"
    SERVICE_PIDS[unbound_recursive]=0

    if ! start_unbound_recursive; then
        log_json ERROR "supervisor" \
            "recursive resolver restart failed (will be retried on the next keepalive cycle)"
        return 1
    fi

    log_json INFO "supervisor" \
        "recursive unbound restarted" \
        "pid=${SERVICE_PIDS[unbound_recursive]}"

    return 0
}
