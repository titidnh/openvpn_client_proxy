#!/bin/bash

# ===========================================================================
# start.sh - thin orchestrator
# ===========================================================================

source "/usr/local/lib/common.sh"
source "/usr/local/lib/firewall.sh"
source "/usr/local/lib/dns_runtime.sh"
source "/usr/local/lib/dns_blocklist.sh"
source "/usr/local/lib/dot.sh"
source "/usr/local/lib/recursive_dns.sh"
source "/usr/local/lib/wireguard.sh"
source "/usr/local/lib/supervisor.sh"
source "/usr/local/lib/selftest.sh"

# ===========================================================================
# Prometheus metrics
# ===========================================================================

update_metrics() {
    local vpn_up="${METRIC_VPN_UP:-0}"
    local restart_count="${METRIC_RESTART_COUNT:-0}"
    local dot_active="${METRIC_DOT_ACTIVE:-0}"
    local start_ts="${METRIC_START_TS:-$(date +%s)}"
    local last_restart_ts="${METRIC_LAST_RESTART_TS:-0}"

    printf '%s\n' "$vpn_up" \
        > "${METRICS_DIR}/metric_vpn_up" 2>/dev/null || true

    printf '%s\n' "$restart_count" \
        > "${METRICS_DIR}/metric_restart_count" 2>/dev/null || true

    printf '%s\n' "$dot_active" \
        > "${METRICS_DIR}/metric_dot_active" 2>/dev/null || true

    printf '%s\n' "$start_ts" \
        > "${METRICS_DIR}/metric_start_ts" 2>/dev/null || true

    printf '%s\n' "$last_restart_ts" \
        > "${METRICS_DIR}/metric_last_restart_ts" 2>/dev/null || true
}

start_metrics() {
    [ "${ENABLE_METRICS:-false}" = "true" ] || return 0

    if ! command_exists nc; then
        log_json WARN "start_metrics" \
            "nc not available - metrics disabled"
        return 0
    fi

    mkdir -p "$METRICS_DIR"

    # Configurable listen port and address (METRICS_PORT / METRICS_BIND).
    # Default: loopback only (127.0.0.1:9100), the endpoint is never
    # reachable from outside the container. METRICS_BIND=0.0.0.0 is an
    # EXPLICIT opt-in to scrape from the LAN (Prometheus): it exposes the
    # VPN state to the whole network, to be reserved for a trusted network,
    # and must come with a port mapping in docker-compose.
    # The firewall (setup_iptables) only opens INPUT if bind != loopback.
    local bind="${METRICS_BIND:-127.0.0.1}"
    local port="${METRICS_PORT:-9100}"

    # R4: QUOTED heredoc - the content must not be evaluated at generation
    # time. METRICS_DIR is injected via printf, not by shell interpolation.
    {
        printf '#!/bin/sh\nMETRICS_DIR=%s\n' "$(printf "%q" "${METRICS_DIR}")"
        cat <<'HANDLER'

# Consume the HTTP request (up to the empty line) before responding.
# Without this, socat closes the socket with unread data -> the client
# gets a RST and socat logs "read(...): Connection reset by peer" on
# EVERY scrape (permanent loop noise in docker logs). A silent client
# (immediate EOF, nc fallback) exits the loop cleanly.
CR=$(printf '\r')
while IFS= read -r line; do
    line=${line%"$CR"}
    [ -n "$line" ] || break
done

vpn_up=$(cat "$METRICS_DIR/metric_vpn_up" 2>/dev/null || echo 0)
restart_total=$(cat "$METRICS_DIR/metric_restart_count" 2>/dev/null || echo 0)
dot_active=$(cat "$METRICS_DIR/metric_dot_active" 2>/dev/null || echo 0)
start_ts=$(cat "$METRICS_DIR/metric_start_ts" 2>/dev/null || echo 0)
last_restart=$(cat "$METRICS_DIR/metric_last_restart_ts" 2>/dev/null || echo 0)

now=$(date +%s)
uptime_s=$((now - start_ts))

body="# HELP vpn_up VPN tunnel status (1=up 0=down)
# TYPE vpn_up gauge
vpn_up ${vpn_up}
# HELP vpn_restart_total Total supervisor restart cycles
# TYPE vpn_restart_total counter
vpn_restart_total ${restart_total}
# HELP dot_active DNS-over-TLS active
# TYPE dot_active gauge
dot_active ${dot_active}
# HELP process_uptime_seconds Container uptime in seconds
# TYPE process_uptime_seconds gauge
process_uptime_seconds ${uptime_s}
# HELP last_restart_timestamp_seconds Epoch of last supervisor restart
# TYPE last_restart_timestamp_seconds gauge
last_restart_timestamp_seconds ${last_restart}
"

len=${#body}

printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$len" "$body"
HANDLER
    } > /tmp/metrics_handler.sh

    chmod +x /tmp/metrics_handler.sh

    update_metrics

    if command_exists socat; then
        # -T 30: per-connection idle timeout - a client that never sends
        # its request does not keep a socat fork alive.
        socat -T 30 \
            TCP-LISTEN:"$port",bind="$bind",reuseaddr,fork \
            EXEC:/tmp/metrics_handler.sh &

        SERVICE_PIDS["metrics"]=$!
    else
        (
            while true; do
                nc -l "$bind" "$port" \
                    < <(/tmp/metrics_handler.sh) \
                    2>/dev/null || sleep 1
            done
        ) &

        SERVICE_PIDS["metrics"]=$!

        log_json WARN "start_metrics" \
            "socat not found, using nc fallback (one request at a time)"
    fi

    log_json INFO "start_metrics" \
        "metrics endpoint started" \
        "pid=${SERVICE_PIDS["metrics"]}" \
        "addr=${bind}:${port}"
}

# ===========================================================================
# Capabilities
# ===========================================================================

# S4: the old implementation called prctl(PR_CAPBSET_DROP) in a python3
# CHILD process: only that process lost its capabilities, then exited.
# Supervisor and daemons kept everything - the function never did anything.
# Capability reduction is now done at the container level (cap_drop / cap_add
# in docker-compose, see README).
drop_capabilities() {
    [ "${DROP_CAPS:-false}" = "true" ] || return 0

    log_json WARN "drop_caps" \
        "DROP_CAPS is deprecated and has no effect - use cap_drop/cap_add in docker-compose (see README)"
}

# ===========================================================================
# Proxy
# ===========================================================================

# NOTE: configure_privoxy_auth() is defined in lib/common.sh - it generates
# the runtime config (/run/privoxy.config) from the image config without
# ever modifying /etc (read-only rootfs support).

start_privoxy() {
    log_json INFO "start_privoxy" \
        "Starting Privoxy"

    configure_privoxy_auth

    # S3/S7: Privoxy parses untrusted web content - do not leave it running
    # as root. It drops its privileges after binding the port. The UID is
    # also used by the PROXY_EGRESS iptables filter (setup_proxy_egress_filter).
    /usr/sbin/privoxy \
        --no-daemon \
        --user "${PROXY_RUN_USER:-webproxy}" \
        "$PRIVOXY_CONF" &

    SERVICE_PIDS["privoxy"]=$!

    # H4: verify that the daemon really started (invalid config = a process
    # that dies immediately). Non-zero return for fail-closed.
    sleep_wait 1
    if ! is_process_running "${SERVICE_PIDS["privoxy"]}"; then
        log_json ERROR "start_privoxy" "privoxy died immediately (invalid config?)"
        return 1
    fi
}

start_nginx_auth() {
    # C5: nginx is a reverse proxy - it handles neither CONNECT nor the 407
    # code. Proxy clients send "Proxy-Authorization" and expect "407",
    # never "Authorization"/"401". We use tinyproxy (native BasicAuth,
    # native CONNECT, correct 407 responses) as the authenticating frontend
    # in front of Privoxy. The function name is kept for compatibility.
    log_json INFO "start_nginx_auth" \
        "Starting authenticated proxy frontend (tinyproxy)"

    local user="${PROXY_USER:-}"
    local pass="${PROXY_PASS:-}"

    [ -n "$user" ] && [ -n "$pass" ] || return 0

    if ! command_exists tinyproxy; then
        # Fail-closed: without an authenticating frontend, the proxy must NOT
        # stay silent (Privoxy only listens on 127.0.0.1:PORT+1) nor expose
        # an unprotected port. We stop the supervisor with an error.
        log_json ERROR "start_nginx_auth" \
            "tinyproxy not found - cannot start authenticated proxy" \
            "hint=install tinyproxy in the image"
        return 1
    fi

    # B2: tinyproxy BasicAuth almost only accepts [A-Za-z0-9._-]
    # (tested 1.11.1: s3cr3t! p@ss a$b x:y a%b a&b a+b a=b a/b a,b a;b
    # a'b a"b a(b) a?b a~b <accented char> -> "Syntax error", the daemon
    # refuses to start).
    # Validate the exact charset and fail explicitly rather than letting the
    # daemon die in a loop.
    if ! [[ "$user" =~ ^[A-Za-z0-9._-]{1,64}$ ]] ||
       ! [[ "$pass" =~ ^[A-Za-z0-9._-]{1,128}$ ]]; then
        log_json ERROR "start_nginx_auth" \
            "PROXY_USER/PROXY_PASS must only contain [A-Za-z0-9._-] (tinyproxy BasicAuth limit)" \
            "hint=change the password or use a different auth frontend (squid/3proxy)"
        return 1
    fi

    local privoxy_internal_port=$((PROXY_PORT + 1))

    # Wait for Privoxy (internal backend) to listen
    local i
    for i in 1 2 3 4 5; do
        if nc -z -w 1 127.0.0.1 "$privoxy_internal_port" >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done

    mkdir -p /var/log/tinyproxy /run/tinyproxy
    chown tinyproxy:tinyproxy /var/log/tinyproxy /run/tinyproxy 2>/dev/null || true

    # Read-only rootfs: the generated config (contains the plaintext
    # password) lives in /run (tmpfs), never in /etc.
    local tiny_conf=/run/tinyproxy/tinyproxy_auth.conf

    # umask 077: the config contains the plaintext password.
    umask 077
    cat > "$tiny_conf" <<TINYCONF
Port ${PROXY_PORT}
Listen 0.0.0.0
Timeout 600
User tinyproxy
Group tinyproxy
MaxClients 100
DisableViaHeader Yes
LogLevel Critical
BasicAuth ${user} ${pass}
Upstream http 127.0.0.1:${privoxy_internal_port}
TINYCONF
    umask 022

    # NB: no "Allow" directive - in tinyproxy a single Allow directive is
    # enough to deny ANY unlisted address (non-loopback Docker clients would
    # get a 403 even with good credentials). Network filtering is done by
    # iptables (ALLOW_EXTERNAL_PROXY_ACCESS).
    # -d: foreground, otherwise tinyproxy daemonizes and $! would be the PID
    # of the already-exited parent (R1a).
    tinyproxy -d -c "$tiny_conf" &
    SERVICE_PIDS["nginx"]=$!

    # B2: liveness probe - tinyproxy dies immediately on a rejected config
    # (invalid BasicAuth, port in use). Without this probe the supervisor
    # would loop on "auth proxy died".
    sleep_wait 1
    if ! is_process_running "${SERVICE_PIDS["nginx"]}"; then
        log_json ERROR "start_nginx_auth" \
            "tinyproxy died immediately (invalid config or port in use)"
        return 1
    fi

    log_json INFO "start_nginx_auth" \
        "started" \
        "pid=${SERVICE_PIDS["nginx"]}" \
        "frontend=0.0.0.0:${PROXY_PORT} (tinyproxy, BasicAuth)" \
        "backend=127.0.0.1:${privoxy_internal_port}"
}
# ===========================================================================
# VPN
# ===========================================================================

start_vpn_service() {
    case "$VPN_TYPE_SELECTED" in
        openvpn)
            start_openvpn_local
            ;;
        wireguard)
            start_wireguard_local
            ;;
        *)
            log_json ERROR "start_vpn_service" \
                "Unknown VPN type" \
                "type=${VPN_TYPE_SELECTED}"
            return 1
            ;;
    esac
}

start_openvpn_local() {
    log_json INFO "start_openvpn" \
        "Starting OpenVPN"

    /usr/local/bin/openvpn.sh &

# DNS_FROM_VPN: pre-create the empty target file owned by vpn:vpn
# (mode 664). OpenVPN's --route-up hook runs AFTER the privilege drop
# (--user vpn) and /run is not writable by vpn: without pre-creation a
# SIGUSR1 reconnect could not update the pushed DNS. Cleared at every VPN
# (re)start so the DNS of a previous connection are never applied.
    if [ "${DNS_FROM_VPN:-false}" = "true" ]; then
        local dns_file="${VPN_PUSHED_DNS_FILE:-/run/vpn-pushed-dns}"
        mkdir -p "$(dirname "$dns_file")" 2>/dev/null || true
        rm -f "$dns_file"
        : > "$dns_file"
        chown vpn:vpn "$dns_file" 2>/dev/null || true
        chmod 664 "$dns_file" 2>/dev/null || true
    fi

    SERVICE_PIDS["vpn"]=$!
}

start_wireguard_local() {
    if start_wireguard; then
        # The wg0 tunnel has no daemon process: the supervisor must check
        # the interface (find_vpn_interface) and the handshake
        # (wireguard_handshake_ok), not a PID (C4-2). A sentinel process is
        # still kept for SERVICE_PIDS compatibility.
        sleep infinity &
        SERVICE_PIDS["vpn"]=$!
        log_json INFO "start_wireguard" "sentinel pid=${SERVICE_PIDS[vpn]} (supervision via interface/handshake)"
    else
        SERVICE_PIDS["vpn"]=0
        return 1
    fi
}

check_vpn_routing() {
    command_exists ip || return 0
    if ! vpn_tunnel_ready; then
        return 1
    fi
    # WireGuard: the interface can exist without an active handshake - without
    # a handshake the tunnel routes nothing (C4-2).
    if [ "${VPN_TYPE_SELECTED:-openvpn}" = "wireguard" ]; then
        wireguard_handshake_ok || return 1
    fi
    return 0
}

restart_vpn_service() {
    log_json WARN "supervisor" \
        "restarting VPN (${VPN_TYPE_SELECTED})" \
        "pid=${SERVICE_PIDS["vpn"]:-unknown}"

    kill_if_running "${SERVICE_PIDS["vpn"]}"

    if [ -n "${SERVICE_PIDS["vpn"]}" ]; then
        wait "${SERVICE_PIDS["vpn"]}" 2>/dev/null || true
    fi

    SERVICE_PIDS["vpn"]=0

    cleanup_routes_on_restart
    start_vpn_service

    # An OpenVPN reconnect (TLS, config pull, tun setup) easily takes 5-15 s;
    # with a 5 s window the supervisor declared failure while the reconnect
    # was still in progress and relaunched the whole stack for nothing.
    # Same window as wait_for_vpn_tunnel at startup.
    local i

    for i in $(seq 1 30); do
        sleep 1

        if check_vpn_routing; then
            log_json INFO "supervisor" \
                "VPN routing restored" \
                "pid=${SERVICE_PIDS["vpn"]}"

            return 0
        fi
    done

    log_json ERROR "supervisor" \
        "VPN routing still not functional after restart (${VPN_TYPE_SELECTED})"

    return 1
}

# ===========================================================================
# Healthcheck
# ===========================================================================

run_service_healthcheck() {
    local log_file="/tmp/healthcheck.log"
    local healthcheck_in_progress="/tmp/healthcheck_in_progress"
    local max_retries=3
    local retry=0
    local success=0

    # Mark that healthcheck is in progress to prevent supervisor from removing sentinel
    touch "$healthcheck_in_progress"

    while [ "$retry" -lt "$max_retries" ]; do
        if /usr/local/bin/healthcheck.sh \
            >"$log_file" 2>&1; then

            success=1
            break
        fi

        retry=$((retry + 1))

        log_json WARN "supervisor" \
            "healthcheck failed (attempt ${retry}/${max_retries}) - retrying in 5s"

        sleep 5
    done

    # Clear the flag that healthcheck is in progress
    rm -f "$healthcheck_in_progress"

    if [ "$success" -eq 0 ]; then
        cat "$log_file" >&2 || true

        log_json WARN "supervisor" \
            "healthcheck failed after ${max_retries} retries - restarting services"

        rm -f "$VPN_HEALTHY_FILE"

        METRIC_VPN_UP=0

        return 1
    fi

    return 0
}

# Real public IP of the physical network, captured in phase 0 (tunnel down).
# Anti-leak reference: if the public IP via the tunnel equals this IP, the
# tunnel routes nothing (C6).
capture_real_ip() {
    # Optional (section 4-5): the request reveals the real IP to a third party on
    # every startup - disabled by default. Without a reference, IP leak
    # detection (public == real IP) is disabled (logged as WARN).
    if [ "${COLLECT_REAL_IP:-false}" != "true" ]; then
        # 3.6: staying silent would make the deactivation invisible - single INFO
        log_json INFO "capture_real_ip" \
            "leak detection disabled - COLLECT_REAL_IP=false"
        REAL_IP=""
        return 0
    fi

    if ! command_exists curl; then
        REAL_IP=""
        return 0
    fi

    # Endpoint WITHOUT DNS (the lockdown emptied Docker's NAT 127.0.0.11, so
    # resolving api.ipify.org would fail). 1.1.1.1 answers directly.
    REAL_IP=$(
        timeout 10 curl -fsS --max-time 8 "https://1.1.1.1/cdn-cgi/trace" 2>/dev/null |
            awk -F= '$1=="ip"{print $2}' || true
    )

    if [ -n "$REAL_IP" ]; then
        log_json INFO "capture_real_ip" \
            "host public IP memorized (leak reference)" \
            "ip=${REAL_IP}"
    else
        # Without a reference, leak detection (public IP == real IP) is
        # silently disabled: this must be reported, not ignored.
        log_json WARN "capture_real_ip" \
            "could not capture host public IP - leak detection disabled"
    fi
}

check_vpn_ip() {
    log_json INFO "check_vpn_ip" \
        "Checking VPN public IP"

    if ! command_exists curl; then
        log_json WARN "check_vpn_ip" \
            "curl not available - cannot verify tunnel egress"
        return 1
    fi

    local proxy_port
    proxy_port=$(get_privoxy_port)

    if ! nc -z -w 3 127.0.0.1 "$proxy_port" >/dev/null 2>&1; then
        log_json WARN "check_vpn_ip" \
            "privoxy not listening on ${proxy_port} - tunnel egress unverifiable"
        return 1
    fi

    local public_ip
    # Privoxy's internal port does NOT require auth: it is useless (and
    # dangerous, cf M6) to embed PROXY_USER/PROXY_PASS there.
    local proxy_url="http://127.0.0.1:${proxy_port}"

    public_ip=$(
        curl \
            -fsS \
            --max-time 20 \
            --retry 3 \
            --retry-delay 2 \
            --proxy "$proxy_url" \
            "https://api.ipify.org" \
            2>/dev/null || true
    )

    if [ -z "$public_ip" ]; then
        log_json ERROR "check_vpn_ip" \
            "no public IP via proxy - tunnel not operational"
        return 1
    fi

    if [ -n "${REAL_IP:-}" ] && [ "$public_ip" = "$REAL_IP" ]; then
        log_json ERROR "check_vpn_ip" \
            "LEAK DETECTED: public IP via tunnel equals host IP" \
            "public_ip=${public_ip}" "real_ip=${REAL_IP}"
        return 1
    fi

    log_json INFO "check_vpn_ip" \
        "public IP via VPN confirmed" \
        "ip=${public_ip}"

    METRIC_VPN_UP=1
    return 0
}

# ===========================================================================
# Tailscale
# ===========================================================================

tailscale_has_state() {
    [ -s /var/lib/tailscale/tailscaled.state ]
}

tailscale_can_advertise_exit_node() {
    local ipv4_forward
    local ipv6_forward

    ipv4_forward=$(
        cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0
    )

    ipv6_forward=$(
        cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || echo 0
    )

    [ "$ipv4_forward" = "1" ] &&
        [ "$ipv6_forward" = "1" ]
}

build_tailscale_up_flags() {
    local up_flags="${TAILSCALE_FLAGS:-}"

    if [ "${TAILSCALE_ACCEPT_ROUTES:-false}" = "true" ]; then
        up_flags="$up_flags --accept-routes"
    fi

    if [ -n "${TAILSCALE_HOSTNAME:-}" ]; then
        up_flags="$up_flags --hostname=${TAILSCALE_HOSTNAME}"
    fi

    if [ "${TAILSCALE_ADVERTISE_EXIT_NODE:-false}" = "true" ]; then
        if tailscale_can_advertise_exit_node; then
            up_flags="$up_flags --advertise-exit-node"
        else
            log_json WARN "start_tailscale" \
                "exit-node advertisement requested but forwarding sysctls are disabled" \
                "required=net.ipv4.ip_forward=1,net.ipv6.conf.all.forwarding=1"
        fi
    fi

    printf '%s\n' "$up_flags"
}

run_tailscale_up_async() {
    local up_flags="$1"

    log_json INFO "start_tailscale" \
        "running 'tailscale up'"

    (
        # shellcheck disable=SC2086
        ts_cli up \
            --accept-dns=false \
            $up_flags \
            > /var/log/tailscale-up.log 2>&1
    ) &
}

start_tailscale() {
    log_json INFO "start_tailscale" \
        "Starting Tailscale"

    [ "${ENABLE_TAILSCALE:-false}" = "true" ] || return 0

    # v12: idempotent - the keepalive may call start_tailscale deferred;
    # never start a second tailscaled.
    if [ "${SERVICE_PIDS[tailscaled]:-0}" -ne 0 ] && \
       is_process_running "${SERVICE_PIDS[tailscaled]}"; then
        log_json DEBUG "start_tailscale" \
            "tailscaled already running - skipping"
        return 0
    fi

    if ! command_exists tailscaled; then
        log_json WARN "start_tailscale" \
            "tailscaled not installed - skipping"
        return 0
    fi

    mkdir -p \
        /var/lib/tailscale \
        "$TAILSCALE_RUN_DIR" || true

    log_json INFO "start_tailscale" \
        "starting tailscaled"

    # Privacy: --no-logs-no-support stops tailscaled uploading debug logs to
    # log.tailscale.com (it also disclaims technical support). On by default;
    # TAILSCALE_NO_LOGS_NO_SUPPORT=false restores the upstream default.
    local tsd_flags=""

    if [ "${TAILSCALE_NO_LOGS_NO_SUPPORT:-true}" = "true" ]; then
        tsd_flags="--no-logs-no-support"
    fi

    # shellcheck disable=SC2086
    tailscaled \
        --state="/var/lib/tailscale/tailscaled.state" \
        --socket="$TAILSCALE_RUN_DIR/tailscaled.sock" \
        $tsd_flags \
        >/var/log/tailscaled.log 2>&1 &

    export TAILSCALE_SOCKET="$TAILSCALE_RUN_DIR/tailscaled.sock"
    SERVICE_PIDS["tailscaled"]=$!

    # M8: the tailscale CLI does NOT read TAILSCALE_SOCKET (a containerboot
    # variable); --socket is required on every invocation, otherwise the CLI
    # looks for /var/run/tailscale/tailscaled.sock and cannot reach the daemon.
    ts_cli() { tailscale --socket="$TAILSCALE_RUN_DIR/tailscaled.sock" "$@"; }

    local waited=0

    until ts_cli status >/dev/null 2>&1 ||
        [ "$waited" -ge 20 ]; do

        sleep_wait 1
        waited=$((waited + 1))
    done

    if ! ts_cli status >/dev/null 2>&1; then
        log_json WARN "start_tailscale" \
            "tailscale daemon socket not ready after wait window"
    fi

    local up_flags
    up_flags=$(build_tailscale_up_flags)

    if [ -n "${TAILSCALE_AUTHKEY:-}" ]; then
        # M6: the tailscale CLI does NOT read TS_AUTHKEY (a containerboot
        # variable, confirmed by cmd/tailscale/cli/up.go). Only --auth-key=<key>
        # or --auth-key=file:/path exist. We write the key to a 0600 file (never
        # on the command line, where it is visible in ps) and pass file: to the CLI.
        local authkey_file=/run/tailscale_authkey
        umask 077
        printf '%s' "$TAILSCALE_AUTHKEY" > "$authkey_file"
        umask 022
        (
            # shellcheck disable=SC2086
            ts_cli up --accept-dns=false --auth-key="file:${authkey_file}" $up_flags \
                > /var/log/tailscale-up.log 2>&1
            rm -f "$authkey_file"
        ) &
        return 0
    fi

    if tailscale_has_state; then
        log_json INFO "start_tailscale" \
            "existing tailscale state detected - refreshing settings without authkey"

        run_tailscale_up_async "$up_flags"

        return 0
    fi

    log_json WARN "start_tailscale" \
        "no authkey and no persisted state - skipping 'tailscale up'"
}

# ===========================================================================
# NetBird
# ===========================================================================

netbird_has_state() {
    [ -s "${NETBIRD_DATA_DIR:-/var/lib/netbird}/store.json" ] ||
        [ -s /etc/netbird/config.json ]
}

build_netbird_up_flags() {
    local up_flags="${NETBIRD_FLAGS:-}"

    if [ -n "${NETBIRD_MANAGEMENT_URL:-}" ]; then
        up_flags="$up_flags --management-url=${NETBIRD_MANAGEMENT_URL}"
    fi

    # Post-quantum ML-KEM key exchange (experimental upstream feature).
    # NETBIRD_PQ_MLKEM=true appends --enable-pq-mlkem;
    # NETBIRD_PQ_MLKEM_STRICT=true additionally appends --pq-mlkem-strict
    # (no traffic to a peer until the post-quantum key is established).
    # Upstream: strict only applies while ML-KEM is enabled - warn and skip
    # rather than silently passing a dead flag.
    if [ "${NETBIRD_PQ_MLKEM:-false}" = "true" ]; then
        up_flags="$up_flags --enable-pq-mlkem"
    fi

    if [ "${NETBIRD_PQ_MLKEM_STRICT:-false}" = "true" ]; then
        if [ "${NETBIRD_PQ_MLKEM:-false}" = "true" ]; then
            up_flags="$up_flags --pq-mlkem-strict"
        else
            log_json WARN "start_netbird" \
                "NETBIRD_PQ_MLKEM_STRICT=true requires NETBIRD_PQ_MLKEM=true - strict flag ignored" \
                "hint=set NETBIRD_PQ_MLKEM=true as well"
        fi
    fi

    # DNS: dnsmasq is the single resolver of the container (DNS leak
    # protection, blocklist, kill switch). NetBird's DNS management takes
    # over /etc/resolv.conf and silently breaks Privoxy's own resolution
    # ("404 - No such Domain" on every proxied request) while dnsmasq still
    # answers explicit queries - the proxy healthcheck fails and the
    # supervisor restarts all services in a loop. Disable it by default;
    # NETBIRD_ACCEPT_DNS=true is the explicit opt-in for mesh DNS routes
    # configured in the NetBird management.
    if [ "${NETBIRD_ACCEPT_DNS:-false}" != "true" ]; then
        case "$up_flags" in
            *--disable-dns*) ;; # already requested via NETBIRD_FLAGS
            *) up_flags="$up_flags --disable-dns" ;;
        esac
    fi

    # Routing: everything goes through the VPN tunnel by design (kill
    # switch). NetBird client routes (network routes received from mesh
    # routing peers, e.g. a 0.0.0.0/0 exit node) would hijack the default
    # route away from the VPN interface and trip the healthcheck
    # ("routing is not active on tunnel interface"). Disable them by
    # default; NETBIRD_ACCEPT_CLIENT_ROUTES=true is the explicit opt-in.
    if [ "${NETBIRD_ACCEPT_CLIENT_ROUTES:-false}" != "true" ]; then
        case "$up_flags" in
            *--disable-client-routes*) ;; # already requested via NETBIRD_FLAGS
            *) up_flags="$up_flags --disable-client-routes" ;;
        esac
    fi

    printf '%s\n' "$up_flags"
}

start_netbird() {
    log_json INFO "start_netbird" \
        "Starting NetBird"

    [ "${ENABLE_NETBIRD:-false}" = "true" ] || return 0

    # Idempotent (cf start_tailscale): the keepalive may call start_netbird
    # deferred; never start a second daemon.
    if [ "${SERVICE_PIDS[netbird]:-0}" -ne 0 ] &&
       is_process_running "${SERVICE_PIDS[netbird]}"; then
        log_json DEBUG "start_netbird" \
            "netbird already running - skipping"
        return 0
    fi

    if ! command_exists netbird; then
        log_json WARN "start_netbird" \
            "netbird not installed - skipping"
        return 0
    fi

    if [ -z "${NETBIRD_SETUP_KEY:-}" ] && ! netbird_has_state; then
        log_json WARN "start_netbird" \
            "no setup key and no persisted state - skipping 'netbird up'"
        return 0
    fi

    mkdir -p \
        "${NETBIRD_DATA_DIR:-/var/lib/netbird}" \
        /etc/netbird || true

    local up_flags
    up_flags=$(build_netbird_up_flags)

    log_json INFO "start_netbird" \
        "starting netbird in foreground mode"

    # --foreground-mode: the daemon runs in the process itself (no system
    # service in a container), the supervisor tracks its PID. The setup key
    # and management URL are passed via the environment to the netbird process
    # only: the netbird CLI natively reads NB_SETUP_KEY / NB_MANAGEMENT_URL,
    # so the key never appears in ps.
    (
        if [ -n "${NETBIRD_SETUP_KEY:-}" ]; then
            export NB_SETUP_KEY="${NETBIRD_SETUP_KEY}"
        fi

        if [ -n "${NETBIRD_MANAGEMENT_URL:-}" ]; then
            export NB_MANAGEMENT_URL="${NETBIRD_MANAGEMENT_URL}"
        fi

        # shellcheck disable=SC2086
        exec netbird up --foreground-mode $up_flags
    ) >/var/log/netbird.log 2>&1 &

    SERVICE_PIDS["netbird"]=$!
}

# ===========================================================================
# Signals
# ===========================================================================

declare -g _CLEANUP_RUNNING=0

cleanup() {
    if [ "$_CLEANUP_RUNNING" -eq 0 ]; then
        log_json INFO "cleanup" \
            "Cleaning up services"
        _CLEANUP_RUNNING=1
    fi

    rm -f "$VPN_HEALTHY_FILE"

    local service

    for service in "${!SERVICE_PIDS[@]}"; do
        kill_if_running "${SERVICE_PIDS[$service]}"
    done

    local all_pids=""

    local pid
    for pid in "${SERVICE_PIDS[@]}"; do
        if [ -n "$pid" ] && [ "$pid" -ne 0 ]; then
            all_pids="$all_pids $pid"
        fi
    done

    if [ -n "$all_pids" ]; then
        # shellcheck disable=SC2086
        wait $all_pids 2>/dev/null || true
    fi

    log_json INFO "cleanup" \
        "All services stopped"

    _CLEANUP_RUNNING=0

    exit 0
}

trap cleanup INT TERM

# ===========================================================================
# Read-only filesystem (roadmap "Read-only filesystem")
# ===========================================================================

# With a read-only root filesystem (docker run --read-only / compose
# read_only: true), everything written at runtime must live in tmpfs:
# /run (generated dnsmasq/unbound/privoxy/tinyproxy configs,
# VPN_PUSHED_DNS_FILE, sockets), /tmp (state files), /var/tmp (metrics),
# /var/log (daemon logs). Fail early and clearly if an essential directory
# is read-only - otherwise the daemons would die later with opaque messages
# (cat/sed on an EROFS filesystem). /var/log is not fatal: only optional
# features (mesh VPN, daemon logs) write there.
# Usage: check_runtime_writability
check_runtime_writability() {
    local dir
    for dir in /run /tmp; do
        if ! touch "$dir/.rw-probe" 2>/dev/null; then
            log_json ERROR "check_runtime_writability" \
                "${dir} is not writable - runtime state cannot be created there" \
                "hint=with a read-only root filesystem, mount it as tmpfs: docker run --tmpfs ${dir} (or a tmpfs: entry in docker-compose) - see README 'Read-only Filesystem'"
            exit 1
        fi
        rm -f "$dir/.rw-probe"
    done

    for dir in /var/tmp /var/log; do
        if ! touch "$dir/.rw-probe" 2>/dev/null; then
            log_json WARN "check_runtime_writability" \
                "${dir} is not writable - metrics files (/var/tmp) and daemon logs (/var/log) need it - see README 'Read-only Filesystem'"
        else
            rm -f "$dir/.rw-probe"
        fi
    done

    log_json DEBUG "check_runtime_writability" \
        "runtime directories writable" \
        "rootfs_mode=$(awk '$2=="/"{print ($1~"rw")?"rw":"ro"}' /proc/mounts 2>/dev/null || echo '?')"
}

# ===========================================================================
# Entry point
# ===========================================================================

if ! init_environment; then
    exit 1
fi

if ! validate_startup; then
    exit 1
fi

check_runtime_writability

log_json INFO "start.sh" \
    "Starting openvpn_client_proxy" \
    "version=3.3.0"

mkdir -p "$METRICS_DIR"

supervise_all


