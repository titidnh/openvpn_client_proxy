#!/usr/bin/env bats
# Tests for lib/recursive_dns.sh module
#
# Tests the optional recursive validating resolver (second unbound instance):
# 1. Feature flag and allowed-nets parsing (fail-closed filtering)
# 2. Strict DNSSEC recursive config generation (static + RFC 5011 anchors)
# 3. Port conflict validation (dnsmasq / DoT unbound / proxy / metrics)
# 4. Firewall INPUT rules (Docker subnet posture, explicit external opt-in)
# 5. Keepalive restart-in-place behaviour

setup() {
    export TEST_TMP=$(mktemp -d)
    export UNBOUND_RECURSIVE_CONF="$TEST_TMP/unbound-recursive.conf"
    export RECURSIVE_ANCHOR_FILE="$TEST_TMP/root-recursive.key"
    export RECURSIVE_ROOT_HINTS_FILE="$TEST_TMP/root-recursive.hints"
    export ENABLE_DNS_RECURSIVE="true"
    export RECURSIVE_DNS_PORT="5335"
    export RECURSIVE_DNS_ALLOWED_NETS="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    export ALLOW_EXTERNAL_RECURSIVE_ACCESS="false"
    export ENABLE_DOT="false"
    export ENABLE_DNS_BLOCKLIST="false"
    export PROXY_PORT="3128"
    export ENABLE_METRICS="false"

    # Source required libraries
    source "$(dirname "$BATS_TEST_FILENAME")/../lib/common.sh"
    source "$(dirname "$BATS_TEST_FILENAME")/../lib/firewall.sh"
    source "$(dirname "$BATS_TEST_FILENAME")/../lib/recursive_dns.sh"

    init_environment 2>/dev/null
}

teardown() {
    # Kill a background mock unbound started by a test (if any)
    if [ -n "${SERVICE_PIDS[unbound_recursive]:-}" ] &&
       [ "${SERVICE_PIDS[unbound_recursive]}" -gt 0 ] 2>/dev/null; then
        kill "${SERVICE_PIDS[unbound_recursive]}" 2>/dev/null || true
        wait "${SERVICE_PIDS[unbound_recursive]}" 2>/dev/null || true
    fi
    rm -rf "$TEST_TMP"
}

# ============================================================================
# Test Group 1: Module Loading
# ============================================================================

@test "recursive_dns module has all required functions" {
    declare -f recursive_dns_enabled >/dev/null || return 1
    declare -f recursive_allowed_nets >/dev/null || return 1
    declare -f write_recursive_root_hints >/dev/null || return 1
    declare -f configure_unbound_recursive >/dev/null || return 1
    declare -f start_unbound_recursive >/dev/null || return 1
    declare -f restart_unbound_recursive_if_needed >/dev/null || return 1
}

# ============================================================================
# Test Group 2: Feature flag and allowed networks
# ============================================================================

@test "recursive_dns_enabled only true when explicitly opted in" {
    ENABLE_DNS_RECURSIVE="true"
    recursive_dns_enabled
    ENABLE_DNS_RECURSIVE="false"
    ! recursive_dns_enabled
    unset ENABLE_DNS_RECURSIVE
    ! recursive_dns_enabled
}

@test "recursive_allowed_nets filters invalid entries and tolerates spaces" {
    RECURSIVE_DNS_ALLOWED_NETS="192.168.2.0/24, 10.0.0.0/8 ,bogus,300.1.1.1/24,10.0.0.9/40,1.2.3.4"
    local out
    out=$(recursive_allowed_nets 2>/dev/null)

    [ "$(printf '%s\n' "$out" | grep -c .)" = "3" ]
    grep -qx "192.168.2.0/24" <<<"$out"
    grep -qx "10.0.0.0/8" <<<"$out"
    grep -qx "1.2.3.4/32" <<<"$out"
    ! grep -q "bogus" <<<"$out"
    ! grep -q "300.1.1.1" <<<"$out"
    ! grep -q "/40" <<<"$out"
}

@test "recursive_allowed_nets defaults to the RFC 1918 ranges" {
    init_environment
    local out
    out=$(recursive_allowed_nets 2>/dev/null)

    [ "$(printf '%s\n' "$out" | grep -c .)" = "3" ]
    grep -qx "10.0.0.0/8" <<<"$out"
    grep -qx "172.16.0.0/12" <<<"$out"
    grep -qx "192.168.0.0/16" <<<"$out"
}

# ============================================================================
# Test Group 3: Config generation (strict recursive, DNSSEC always on)
# ============================================================================

# Mocks shared by the configure tests: unbound present in the test
# environment, anchor provisioning and syntax check under control.
mock_recursive_dependencies() {
    command_exists() {
        case "$1" in
            unbound|unbound-checkconf) return 0 ;;
            *) command -v "$1" >/dev/null 2>&1 ;;
        esac
    }
    # No-op anchor: file never appears -> static trust-anchor fallback
    unbound-anchor() { return 1; }
    unbound-checkconf() { return 0; }
}

@test "configure is a no-op when the feature is disabled" {
    ENABLE_DNS_RECURSIVE="false"

    run configure_unbound_recursive
    [ "$status" -ne 0 ]
    [ ! -f "$UNBOUND_RECURSIVE_CONF" ]
}

@test "configure refuses when the unbound binary is missing" {
    command_exists() { return 1; }

    run configure_unbound_recursive
    [ "$status" -ne 0 ]
    [ ! -f "$UNBOUND_RECURSIVE_CONF" ]
}

@test "generated config is a strict recursive resolver with DNSSEC always on" {
    mock_recursive_dependencies

    run configure_unbound_recursive
    [ "$status" -eq 0 ]
    [ -f "$UNBOUND_RECURSIVE_CONF" ]

    grep -q "interface: 0.0.0.0" "$UNBOUND_RECURSIVE_CONF"
    grep -q "port: 5335" "$UNBOUND_RECURSIVE_CONF"
    grep -q "do-ip6: no" "$UNBOUND_RECURSIVE_CONF"
    # Refuse-by-default ACL + loopback + configured nets
    grep -q "access-control: 0.0.0.0/0 refuse" "$UNBOUND_RECURSIVE_CONF"
    grep -q "access-control: 127.0.0.0/8 allow" "$UNBOUND_RECURSIVE_CONF"
    grep -q "access-control: 192.168.0.0/16 allow" "$UNBOUND_RECURSIVE_CONF"
    # Full recursion: root hints, NO forward-zone
    grep -q "root-hints:" "$UNBOUND_RECURSIVE_CONF"
    [ -s "$RECURSIVE_ROOT_HINTS_FILE" ]
    grep -q "A.ROOT-SERVERS.NET" "$RECURSIVE_ROOT_HINTS_FILE"
    ! grep -q "forward-zone" "$UNBOUND_RECURSIVE_CONF"
    # Strict DNSSEC, never permissive
    grep -q "val-permissive-mode: no" "$UNBOUND_RECURSIVE_CONF"
    grep -q "harden-dnssec-stripped: yes" "$UNBOUND_RECURSIVE_CONF"
    grep -q "qname-minimisation: yes" "$UNBOUND_RECURSIVE_CONF"
    # Tunnel-safe EDNS: no IP fragmentation behind the VPN tunnel
    grep -q "edns-buffer-size: 1232" "$UNBOUND_RECURSIVE_CONF"
    # Static KSK-2024 anchor fallback (unbound-anchor mock fails)
    grep -q 'trust-anchor: ". IN DS 38696' "$UNBOUND_RECURSIVE_CONF"
    ! grep -q "auto-trust-anchor-file" "$UNBOUND_RECURSIVE_CONF"
}

@test "generated config uses the RFC 5011 anchor when it can be provisioned" {
    mock_recursive_dependencies
    # Anchor provisioning succeeds: a real RFC 5011 anchor contains the
    # root DNSKEY records (NOT the DS bootstrap placeholder)
    unbound-anchor() {
        printf '. 172800 IN DNSKEY 257 3 8 AwEAAaMCKBJJ0d3AGCoZL3ih8b7Gb0TL8ouC8b8PkrYBhGVSPlhnCkb9E0dDcBaTAA2NFsa0DZKWYVjb2wLBbLraGGZZdDeNbeT1CpnBs0tBgLbUy1N3xKQaaLhXI4oTt4YzS77ycEAz5tVzBzSAXKrDkuMvxhBrpnNsUvnDSLlyAxyj1DG2vHcVDK7TSGvYNy6x4cJstjTQxKMH9Zba04XWk\n' > "$2"
        return 0
    }

    run configure_unbound_recursive
    [ "$status" -eq 0 ]
    [ -f "$UNBOUND_RECURSIVE_CONF" ]

    grep -q "auto-trust-anchor-file: $RECURSIVE_ANCHOR_FILE" "$UNBOUND_RECURSIVE_CONF"
    ! grep -q 'trust-anchor: ". IN DS' "$UNBOUND_RECURSIVE_CONF"
}

@test "generated config falls back to the static anchor when unbound-anchor left its DS placeholder" {
    mock_recursive_dependencies
    # Production bug (observed on vpnfr): unbound-anchor cannot fetch the
    # root DNSKEY (big reply lost behind the VPN tunnel) and exits 0 having
    # written its builtin DS bootstrap placeholder. A DS-only file must
    # never be treated as a provisioned RFC 5011 anchor: validation would
    # run without a usable anchor and SERVFAIL everything.
    unbound-anchor() {
        printf '. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n' > "$2"
        return 0
    }

    run configure_unbound_recursive
    [ "$status" -eq 0 ]

    ! grep -q "auto-trust-anchor-file" "$UNBOUND_RECURSIVE_CONF"
    grep -q 'trust-anchor: ". IN DS 38696' "$UNBOUND_RECURSIVE_CONF"
}

@test "generated config honors RECURSIVE_DNS_VERBOSITY for field debugging" {
    mock_recursive_dependencies
    RECURSIVE_DNS_VERBOSITY="3"

    run configure_unbound_recursive
    [ "$status" -eq 0 ]

    grep -q "verbosity: 3" "$UNBOUND_RECURSIVE_CONF"
}

@test "configure returns 1 when unbound-checkconf rejects the config" {
    mock_recursive_dependencies
    unbound-checkconf() { echo "syntax error" >&2; return 1; }

    run configure_unbound_recursive
    [ "$status" -ne 0 ]
    [ ! -f "$UNBOUND_RECURSIVE_CONF" ]
}

# ============================================================================
# Test Group 4: Port conflict validation (fail-closed)
# ============================================================================

@test "validate_environment rejects RECURSIVE_DNS_PORT conflicts" {
    init_environment
    ENABLE_DNS_RECURSIVE="true"

    RECURSIVE_DNS_PORT="53"
    run validate_environment
    [ "$status" -ne 0 ]

    RECURSIVE_DNS_PORT="5053"
    run validate_environment
    [ "$status" -ne 0 ]

    RECURSIVE_DNS_PORT="3128"
    run validate_environment
    [ "$status" -ne 0 ]

    RECURSIVE_DNS_PORT="3129"
    run validate_environment
    [ "$status" -ne 0 ]

    RECURSIVE_DNS_PORT="not-a-port"
    run validate_environment
    [ "$status" -ne 0 ]
}

@test "validate_environment accepts the default recursive setup" {
    init_environment
    ENABLE_DNS_RECURSIVE="true"
    RECURSIVE_DNS_PORT="5335"

    run validate_environment
    [ "$status" -eq 0 ]
}

# ============================================================================
# Test Group 5: Firewall INPUT rules (same posture as PROXY_PORT)
# ============================================================================

mock_iptables_log() {
    export TEST_IPTABLES_LOG="$TEST_TMP/iptables.log"
    > "$TEST_IPTABLES_LOG"
    iptables() {
        case "$1" in
            -C) grep -qF -- "iptables ${*:2}" "$TEST_IPTABLES_LOG" 2>/dev/null && return 0 || return 1 ;;
            -A) echo "iptables ${*:2}" >> "$TEST_IPTABLES_LOG"; return 0 ;;
        esac
        return 0
    }
    export -f iptables
}

@test "input rules open udp+tcp for the Docker network only by default" {
    mock_iptables_log

    add_recursive_dns_input_rules_v4 "172.17.0.0/16"

    [ "$(grep -c 'INPUT' "$TEST_IPTABLES_LOG")" = "2" ]
    grep -q -- '-s 172.17.0.0/16 -p udp --dport 5335 -j ACCEPT' "$TEST_IPTABLES_LOG"
    grep -q -- '-s 172.17.0.0/16 -p tcp --dport 5335 -j ACCEPT' "$TEST_IPTABLES_LOG"
    ! grep -q -- 'INPUT -p' "$TEST_IPTABLES_LOG"
}

@test "input rules add the unlimited external opt-in when explicitly enabled" {
    mock_iptables_log
    ALLOW_EXTERNAL_RECURSIVE_ACCESS="true"

    add_recursive_dns_input_rules_v4 "172.17.0.0/16"

    grep -q -- '-s 172.17.0.0/16 -p udp --dport 5335 -j ACCEPT' "$TEST_IPTABLES_LOG"
    grep -q -- '-p udp --dport 5335 -j ACCEPT' "$TEST_IPTABLES_LOG"
    grep -q -- '-p tcp --dport 5335 -j ACCEPT' "$TEST_IPTABLES_LOG"
}

@test "input rules are a no-op when the feature is disabled" {
    mock_iptables_log
    ENABLE_DNS_RECURSIVE="false"

    add_recursive_dns_input_rules_v4 "172.17.0.0/16"

    [ ! -s "$TEST_IPTABLES_LOG" ]
}

@test "input rules are idempotent - no duplicate rules" {
    mock_iptables_log

    add_recursive_dns_input_rules_v4 "172.17.0.0/16"
    local count_after_first
    count_after_first=$(grep -c 'INPUT' "$TEST_IPTABLES_LOG")
    [ "$count_after_first" = "2" ]

    # Second call: -C succeeds for every rule -> no duplicate -A
    add_recursive_dns_input_rules_v4 "172.17.0.0/16"
    local count_after_second
    count_after_second=$(grep -c 'INPUT' "$TEST_IPTABLES_LOG")
    [ "$count_after_second" = "2" ]
}

# ============================================================================
# Test Group 6: Startup and keepalive (restart in place)
# ============================================================================

mock_start_environment() {
    # Full start path under test: binary present, config valid, port
    # reachable immediately (nc mock), sleeps neutralised.
    command_exists() { return 0; }
    unbound-anchor() { return 1; }
    unbound-checkconf() { return 0; }
    unbound() {
        # exec + fd redirection: the mock never holds the test output
        # pipe (bats would hang on the capture) and self-terminates if
        # a teardown ever misses it.
        exec /bin/sleep 60 >/dev/null 2>&1
    }
    nc() { return 0; }
    sleep() { :; }
    export -f unbound nc
}

@test "start is a no-op when the feature is disabled" {
    ENABLE_DNS_RECURSIVE="false"
    mock_start_environment

    run start_unbound_recursive
    [ "$status" -eq 0 ]
    [ "${SERVICE_PIDS[unbound_recursive]:-0}" = "0" ]
    [ ! -f "$UNBOUND_RECURSIVE_CONF" ]
}

@test "start launches the recursive instance and waits for the port" {
    mock_start_environment

    run start_unbound_recursive
    [ "$status" -eq 0 ]
    [ -n "${SERVICE_PIDS[unbound_recursive]:-}" ]
    [ "${SERVICE_PIDS[unbound_recursive]}" -gt 0 ]
    is_process_running "${SERVICE_PIDS[unbound_recursive]}"
}

@test "keepalive does nothing while the instance is alive" {
    mock_start_environment
    start_unbound_recursive

    # is_process_running (real) says alive -> no restart, same pid kept
    run restart_unbound_recursive_if_needed
    [ "$status" -eq 0 ]
    is_process_running "${SERVICE_PIDS[unbound_recursive]}"
}

@test "keepalive restarts the instance in place when it died" {
    mock_start_environment
    start_unbound_recursive
    local first_pid="${SERVICE_PIDS[unbound_recursive]}"
    kill "$first_pid" 2>/dev/null || true
    wait "$first_pid" 2>/dev/null || true
    ! is_process_running "$first_pid"

    run restart_unbound_recursive_if_needed
    [ "$status" -eq 0 ]
    [ "${SERVICE_PIDS[unbound_recursive]}" != "$first_pid" ]
    is_process_running "${SERVICE_PIDS[unbound_recursive]}"
}
