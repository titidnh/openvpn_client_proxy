#!/usr/bin/env bats
# Integration tests for core functionality

setup() {
    source "$(dirname "$BATS_TEST_FILENAME")"/../lib/common.sh
}

# Test: Common library is sourced
@test "common.sh module loads successfully" {
    declare -f init_environment >/dev/null || return 1
    declare -f validate_environment >/dev/null || return 1
    declare -f log_json >/dev/null || return 1
}

# Test: Environment initialization works
@test "init_environment populates required variables" {
    init_environment
    # Check core variables are set
    [ -n "${ENABLE_DNS_BLOCKLIST+x}" ]
    [ -n "${ENABLE_DOT+x}" ]
    [ -n "${PROXY_PORT+x}" ]
    [ -n "${DNS_SERVER_1+x}" ]
}

# Test: JSON logging works without errors (log_json writes to stderr)
@test "log_json emits a valid JSON line" {
    local err
    err=$(log_json INFO common-test "test message" "foo=bar" 2>&1 >/dev/null) || return 1

    printf '%s\n' "$err" | grep -q '"level":"INFO"'
    printf '%s\n' "$err" | grep -q '"component":"common-test"'
    printf '%s\n' "$err" | grep -q '"msg":"test message"'
    printf '%s\n' "$err" | grep -q '"foo": "bar"'
}

@test "log_json escapes special characters safely" {
    local err
    err=$(log_json ERROR common-test 'msg with "quotes" and \backslash' 2>&1 >/dev/null) || return 1

    printf '%s\n' "$err" | grep -q '"level":"ERROR"'
    printf '%s\n' "$err" | grep -Fq '"msg":"msg with \"quotes\" and \\backslash"'
}

@test "metrics variables are initialized safely under strict mode" {
    init_environment

    [ "${METRIC_VPN_UP:-0}" = "0" ]
    [ "${METRIC_RESTART_COUNT:-0}" = "0" ]
    [ "${METRIC_DOT_ACTIVE:-0}" = "0" ]
    [ "${METRIC_START_TS:-0}" -gt 0 ]
    [ "${METRIC_LAST_RESTART_TS:-0}" = "0" ]
}

@test "reconfigure_dnsmasq_to_unbound waits for clean shutdown before restart" {
    # The function lives in lib/dns_runtime.sh: paths and binaries are mocked
    # so as to touch neither /etc nor a real dnsmasq.
    source "$(dirname "$BATS_TEST_FILENAME")"/../lib/dns_runtime.sh
    init_environment
    export DNSMASQ_CONF="$BATS_TEST_TMPDIR/dnsmasq.conf"
    export RESOLV_CONF="$BATS_TEST_TMPDIR/resolv.conf"
    dnsmasq() { return 0; }
    nc() { return 0; }
    nslookup() { return 0; }
    export -f dnsmasq nc nslookup

    local child_pid
    sh -c 'sleep 30' </dev/null >/dev/null 2>&1 &
    child_pid=$!
    SERVICE_PIDS[dnsmasq]="$child_pid"

    run reconfigure_dnsmasq_to_unbound
    [ "$status" -eq 0 ]

    # The old dnsmasq must have been stopped cleanly (not just forgotten)
    if kill -0 "$child_pid" 2>/dev/null; then
        kill -9 "$child_pid" 2>/dev/null || true
        return 1
    fi
}

# Test: init_environment should remain non-fatal even with an invalid flag value.
@test "init_environment does not fail on invalid ENABLE_DNS_BLOCKLIST" {
    export ENABLE_DNS_BLOCKLIST="invalid"
    run init_environment
    [ "$status" -eq 0 ]
}

# Test: NetBird defaults are populated by init_environment
@test "init_environment populates NetBird variables" {
    init_environment

    [ "${ENABLE_NETBIRD:-}" = "false" ]
    [ -z "${NETBIRD_SETUP_KEY:-}" ]
    [ -z "${NETBIRD_MANAGEMENT_URL:-}" ]
    [ -z "${NETBIRD_FLAGS:-}" ]
    [ "${NETBIRD_DATA_DIR:-}" = "/var/lib/netbird" ]
    [ "${NETBIRD_ACCEPT_DNS:-}" = "false" ]
    [ "${NETBIRD_ACCEPT_CLIENT_ROUTES:-}" = "false" ]
    [ "${SERVICE_PIDS[netbird]:-0}" = "0" ]
}

# Test: ENABLE_NETBIRD is validated like the other feature flags
@test "validate_environment rejects an invalid ENABLE_NETBIRD" {
    init_environment
    ENABLE_NETBIRD="invalid"

    run validate_environment
    [ "$status" -ne 0 ]
}

# Test: metrics defaults are populated and loopback-only
@test "init_environment populates metrics variables (loopback default)" {
    init_environment

    [ "${ENABLE_METRICS:-}" = "false" ]
    [ "${METRICS_PORT:-}" = "9100" ]
    [ "${METRICS_BIND:-}" = "127.0.0.1" ]
}

# Test: METRICS_PORT / METRICS_BIND are validated when metrics are enabled
@test "validate_environment rejects invalid metrics port and bind" {
    init_environment
    ENABLE_METRICS="true"
    METRICS_PORT="not-a-port"

    run validate_environment
    [ "$status" -ne 0 ]

    METRICS_PORT="9100"
    METRICS_BIND="not-an-ip"

    run validate_environment
    [ "$status" -ne 0 ]
}

# Test: mesh privacy / post-quantum defaults are populated by init_environment
@test "init_environment populates mesh privacy and PQ variables" {
    init_environment

    [ "${TAILSCALE_NO_LOGS_NO_SUPPORT:-}" = "true" ]
    [ "${NETBIRD_PQ_MLKEM:-}" = "false" ]
    [ "${NETBIRD_PQ_MLKEM_STRICT:-}" = "false" ]
    [ "${NETBIRD_ACCEPT_DNS:-}" = "false" ]
    [ "${NETBIRD_ACCEPT_CLIENT_ROUTES:-}" = "false" ]
}

# Test: the new mesh booleans are validated like the other feature flags
@test "validate_environment rejects invalid mesh privacy and PQ booleans" {
    init_environment
    TAILSCALE_NO_LOGS_NO_SUPPORT="invalid"

    run validate_environment
    [ "$status" -ne 0 ]

    init_environment
    NETBIRD_PQ_MLKEM="invalid"

    run validate_environment
    [ "$status" -ne 0 ]

    init_environment
    NETBIRD_PQ_MLKEM_STRICT="invalid"

    run validate_environment
    [ "$status" -ne 0 ]

    init_environment
    NETBIRD_ACCEPT_DNS="invalid"

    run validate_environment
    [ "$status" -ne 0 ]

    init_environment
    NETBIRD_ACCEPT_CLIENT_ROUTES="invalid"

    run validate_environment
    [ "$status" -ne 0 ]
}
# Test: build_netbird_up_flags keeps dnsmasq the only resolver by default
@test "build_netbird_up_flags appends --disable-dns unless NETBIRD_ACCEPT_DNS=true" {
    # The function lives in scripts/start.sh; extract it without running the
    # entry point (sourcing start.sh would start the supervisor).
    eval "$(sed -n '/^build_netbird_up_flags()/,/^}/p' "$(dirname "$BATS_TEST_FILENAME")/../scripts/start.sh")"

    NETBIRD_FLAGS=""
    run build_netbird_up_flags
    [ "$status" -eq 0 ]
    printf '%s\n' "$output" | grep -q -- '--disable-dns'

    # Custom flags do not shadow the default
    NETBIRD_FLAGS="--extra-dns-labels vpc1"
    run build_netbird_up_flags
    printf '%s\n' "$output" | grep -q -- '--disable-dns'

    # No duplication when NETBIRD_FLAGS already carries the flag
    NETBIRD_FLAGS="--disable-dns"
    run build_netbird_up_flags
    [ "$(printf '%s\n' "$output" | grep -o -- '--disable-dns' | wc -l)" -eq 1 ]

    # Explicit opt-in: NetBird manages /etc/resolv.conf
    NETBIRD_ACCEPT_DNS="true"
    NETBIRD_FLAGS=""
    run build_netbird_up_flags
    ! printf '%s\n' "$output" | grep -q -- '--disable-dns'

    # Client routes follow the same policy
    NETBIRD_ACCEPT_DNS="false"
    NETBIRD_ACCEPT_CLIENT_ROUTES="false"
    NETBIRD_FLAGS=""
    run build_netbird_up_flags
    printf '%s\n' "$output" | grep -q -- '--disable-client-routes'

    NETBIRD_ACCEPT_CLIENT_ROUTES="true"
    run build_netbird_up_flags
    ! printf '%s\n' "$output" | grep -q -- '--disable-client-routes'

    # No duplication when NETBIRD_FLAGS already carries the flag
    NETBIRD_ACCEPT_CLIENT_ROUTES="false"
    NETBIRD_FLAGS="--disable-client-routes"
    run build_netbird_up_flags
    [ "$(printf '%s\n' "$output" | grep -o -- '--disable-client-routes' | wc -l)" -eq 1 ]
}

