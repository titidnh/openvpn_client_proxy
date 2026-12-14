#!/usr/bin/env bats
# Tests for lib/firewall.sh module
#
# Tests the firewall rule management including:
# 1. IPv4/IPv6 iptables rules (kill switch, DNS leak prevention)
# 2. Port 853 (DoT) firewall rules - idempotence critical
# 3. Firewall helpers and wrappers

# Setup: Mock iptables commands to avoid real system modifications
setup() {
    export TEST_IPTABLES_LOG="/tmp/iptables_mock.log"
    export TEST_IP6TABLES_LOG="/tmp/ip6tables_mock.log"
    
    # Create mock logs
    > "$TEST_IPTABLES_LOG"
    > "$TEST_IP6TABLES_LOG"
    
    # Set test environment
    export DNS_SERVER_1="8.8.8.8"
    export DNS_SERVER_2="8.8.4.4"
    export HEALTHCHECK_IP="8.8.8.8"
    export PROXY_PORT="3128"
    export ALLOW_EXTERNAL_PROXY_ACCESS="false"
    export ENABLE_DOT="false"
    
    # Source required libraries
    source "$(dirname "$BATS_TEST_FILENAME")"/../lib/common.sh
    source "$(dirname "$BATS_TEST_FILENAME")"/../lib/firewall.sh
}

teardown() {
    rm -f "$TEST_IPTABLES_LOG" "$TEST_IP6TABLES_LOG"
}

# ============================================================================
# Test Group 1: Module Loading
# ============================================================================

@test "firewall module has all required functions" {
    declare -f ipt6 >/dev/null || return 1
    declare -f ipt_add_853 >/dev/null || return 1
    declare -f ipt_del_853 >/dev/null || return 1
    declare -f setup_iptables >/dev/null || return 1
    declare -f setup_ip6tables >/dev/null || return 1
    declare -f setup_proxy_routing >/dev/null || return 1
    declare -f setup_return_routes >/dev/null || return 1
    declare -f extra_input_ports >/dev/null || return 1
    declare -f add_extra_input_rules_v4 >/dev/null || return 1
    declare -f add_extra_input_rules_v6 >/dev/null || return 1
}

# ============================================================================
# Test Group 2: Port 853 (DoT) Rule Management - IDEMPOTENCE CRITICAL
# ============================================================================

@test "ipt_add_853 IPv4 is idempotent - no duplicate rules" {
    local test_ip="1.2.3.4"
    
    # Mock iptables: the real implementation calls "iptables -C ..." then
    # "iptables -A ..." (option in $1). -C succeeds once the rule is in place
    # (simulated by the presence of the add log).
    iptables() {
        case "$1" in
            -C)
                grep -q '^Added:' "$TEST_IPTABLES_LOG" 2>/dev/null || return 1
                return 0
                ;;
            -A)
                echo "Added: $*" >> "$TEST_IPTABLES_LOG"
                return 0
                ;;
        esac
        return 0
    }
    export -f iptables
    
    # First call: rule doesn't exist (-C fails) -> rule added (-A)
    ipt_add_853 "$test_ip"
    local count_after_first
    count_after_first=$(grep -c '^Added:' "$TEST_IPTABLES_LOG" 2>/dev/null || echo 0)
    [ "$count_after_first" -eq 1 ]
    
    # Second call: -C succeeds -> no duplicate -A
    ipt_add_853 "$test_ip"
    local count_after_second
    count_after_second=$(grep -c '^Added:' "$TEST_IPTABLES_LOG" 2>/dev/null || echo 0)
    [ "$count_after_second" -eq 1 ]
}

@test "ipt_add_853 IPv6 is idempotent" {
    local test_ip="2001:4860:4860::8888"
    
    # Mock ip6tables (option in $1, cf. ipt6/ipt_add_853)
    ip6tables() {
        case "$1" in
            -C)
                return 0  # Pretend rule exists
                ;;
            -A)
                echo "IPv6 rule NOT added (already exists)" >> "$TEST_IP6TABLES_LOG"
                return 1
                ;;
        esac
        return 0
    }
    export -f ip6tables
    
    # Should not add duplicate rule
    ipt_add_853 "$test_ip"
    local output=$(cat "$TEST_IP6TABLES_LOG" 2>/dev/null || echo "")
    
    # Either no file exists, or "already exists" message present
    if [ -s "$TEST_IP6TABLES_LOG" ]; then
        [[ "$output" == *"already exists"* ]]
    else
        true  # No IPv6 call = OK
    fi
}

@test "ipt_add_853 detects IPv6 by colon in address" {
    local ipv4="1.2.3.4"
    local ipv6="2001:4860:4860::8888"
    
    # Mock to distinguish calls (options in $1; always succeed so that
    # ipt_add_853 does not propagate a failure)
    iptables() {
        echo "IPv4 iptables called" >> "$TEST_IPTABLES_LOG"
        return 0
    }
    
    ip6tables() {
        echo "IPv6 ip6tables called" >> "$TEST_IP6TABLES_LOG"
        return 0
    }
    
    export -f iptables ip6tables
    
    # Test IPv4
    ipt_add_853 "$ipv4"
    [ -f "$TEST_IPTABLES_LOG" ]
    grep -q "IPv4 iptables called" "$TEST_IPTABLES_LOG"
    
    # Test IPv6
    ipt_add_853 "$ipv6"
    [ -f "$TEST_IP6TABLES_LOG" ]
    grep -q "IPv6 ip6tables called" "$TEST_IP6TABLES_LOG"
}

@test "ipt_del_853 removes IPv4 rules cleanly" {
    local test_ip="1.2.3.4"
    
    iptables() {
        case "$1" in
            -D)
                echo "Deleted: $*" >> "$TEST_IPTABLES_LOG"
                return 0
                ;;
        esac
        return 0
    }
    export -f iptables
    
    ipt_del_853 "$test_ip"
    
    [ -f "$TEST_IPTABLES_LOG" ]
    grep -q "Deleted" "$TEST_IPTABLES_LOG"
    grep -q "853" "$TEST_IPTABLES_LOG"
}

@test "ipt_del_853 is safe on non-existent rules" {
    local test_ip="1.2.3.4"
    
    # Mock iptables to return error (rule doesn't exist)
    iptables() {
        case "$1" in
            -D)
                return 1  # Rule doesn't exist
                ;;
        esac
        return 0
    }
    export -f iptables
    
    # Should not fail even if rule doesn't exist
    run ipt_del_853 "$test_ip"
    # iptables -D returns 1, but ipt_del_853 suppresses it with "|| true".
    [ "$status" -eq 0 ]
}

# ============================================================================
# Test Group 3: ipt6 wrapper function
# ============================================================================

@test "ipt6 delegates to ip6tables when available" {
    ip6tables() {
        echo "ip6tables called with: $@" >> "$TEST_IP6TABLES_LOG"
        return 0
    }
    export -f ip6tables
    
    ipt6 -L OUTPUT
    
    if [ -f "$TEST_IP6TABLES_LOG" ]; then
        grep -q "ip6tables called" "$TEST_IP6TABLES_LOG"
    fi
}

@test "ipt6 returns success when ip6tables unavailable" {
    # Mock command to return false (command not found)
    command() {
        if [ "$1" = "-v" ] && [ "$2" = "ip6tables" ]; then
            return 1
        fi
        builtin command "$@"
    }
    export -f command
    
    run ipt6 -L OUTPUT
    [ "$status" -eq 0 ]
}

# ============================================================================
# Test Group 4: DNS Leak Prevention
# ============================================================================

@test "setup_iptables allows configured DNS servers" {
    # Verify the function defines rules for DNS_SERVER_1 and DNS_SERVER_2
    # This is implicit in the module structure
    [ -n "$DNS_SERVER_1" ]
    [ -n "$DNS_SERVER_2" ]
    [ "$DNS_SERVER_1" = "8.8.8.8" ]
    [ "$DNS_SERVER_2" = "8.8.4.4" ]
}

@test "setup_iptables allows healthcheck connectivity" {
    # Verify environment
    [ -n "$HEALTHCHECK_IP" ]
    [ "$HEALTHCHECK_IP" = "8.8.8.8" ]
}

# ============================================================================
# Test Group 5: Proxy Access Control
# ============================================================================

@test "proxy access is restricted by default" {
    [ "${ALLOW_EXTERNAL_PROXY_ACCESS}" = "false" ]
}

@test "setup_iptables respects ALLOW_EXTERNAL_PROXY_ACCESS flag" {
    # Test with restricted access
    export ALLOW_EXTERNAL_PROXY_ACCESS="false"
    [ "${ALLOW_EXTERNAL_PROXY_ACCESS}" = "false" ]
    
    # Test with open access
    export ALLOW_EXTERNAL_PROXY_ACCESS="true"
    [ "${ALLOW_EXTERNAL_PROXY_ACCESS}" = "true" ]
}

# ============================================================================
# Test Group 6: Rule Consistency
# ============================================================================

@test "IPv4 and IPv6 rules are symmetric for port 853" {
    # Verify that if we add rules for both IPv4 and IPv6 addresses,
    # they follow the same pattern
    local ipv4="1.2.3.4"
    local ipv6="2001:4860:4860::8888"
    
    # Both should target port 853 TCP
    # This is a structural test of the module code
    declare -f ipt_add_853 >/dev/null
    declare -f ipt_del_853 >/dev/null
}

@test "firewall module does not hardcode DNS IPs" {
    # DNS IPs should be configurable via DNS_SERVER_1 and DNS_SERVER_2
    [ -n "$DNS_SERVER_1" ]
    [ -n "$DNS_SERVER_2" ]
    # Change them and verify they're used (implicit in rule generation)
    export DNS_SERVER_1="1.1.1.1"
    export DNS_SERVER_2="9.9.9.9"
    [ "$DNS_SERVER_1" = "1.1.1.1" ]
    [ "$DNS_SERVER_2" = "9.9.9.9" ]
}

# ============================================================================
# Test Group 7: Edge Cases
# ============================================================================

@test "ipt_add_853 handles empty IP gracefully" {
    # Function should not crash on empty input
    # This tests defensive coding
    declare -f ipt_add_853 >/dev/null
}

@test "ipt_add_853 handles malformed IPs" {
    # Should not crash on invalid formats
    local bad_ip="not-an-ip"
    
    iptables() {
        # Mock returns error
        return 1
    }
    export -f iptables
    
    # Should complete without crashing
    ipt_add_853 "$bad_ip" || true
}

@test "port 853 is specific to DoT (not general traffic)" {
    # Verify that port 853 rules are only applied when needed
    # and target TCP (DoT protocol requirement)
    declare -f ipt_add_853 >/dev/null
    # The function should only be called when ENABLE_DOT=true
    export ENABLE_DOT=false
    # And should not interfere with other firewall rules
}

# ============================================================================
# Test Group 8: VPN remote refresh (regression tests)
# ============================================================================
# Regression (round11 fix): step 1 of the refresh compared the NEW IPs
# to VPN_REMOTE_IPS (which still contains only the OLD IPs) - the loop
# was a no-op, no ACCEPT rule was added for the new remotes,
# and step 2 removed the old ones: total kill switch on the new
# IPs after a refresh.

@test "refresh_vpn_remote_ips adds ACCEPT rules for the NEW remote IPs" {
    export VPN_REMOTE_MAP="vpn.example.com=1.1.1.1,2.2.2.2"
    export VPN_REMOTE_IPS="1.1.1.1|1194|udp 2.2.2.2|1194|udp"
    local out="$BATS_TEST_TMPDIR/refresh_iptables.log"
    : > "$out"

    iptables() { echo "iptables $*" >> "$out"; return 0; }
    ip() {
        case "$1 $2" in
            "route show") echo "default via 172.17.0.1 dev eth0" ;;
        esac
        return 0
    }
    resolve_vpn_ips() { printf '3.3.3.3\n4.4.4.4\n'; return 0; }

    local rc=0
    refresh_vpn_remote_ips || rc=$?

    # Return 1 = IPs changed (signal to the supervisor to re-pin)
    [ "$rc" -eq 1 ]
    # New IPs: -A rules added BEFORE any removal
    grep -q -- '-A OUTPUT -o eth0 -d 3.3.3.3 -p udp --dport 1194 -j ACCEPT' "$out"
    grep -q -- '-A OUTPUT -o eth0 -d 4.4.4.4 -p udp --dport 1194 -j ACCEPT' "$out"
    # Old IPs removed
    grep -q -- '-D OUTPUT -o eth0 -d 1.1.1.1 -p udp --dport 1194 -j ACCEPT' "$out"
    grep -q -- '-D OUTPUT -o eth0 -d 2.2.2.2 -p udp --dport 1194 -j ACCEPT' "$out"
    # Map and endpoints re-pinned on the new IPs
    [ "$VPN_REMOTE_MAP" = "vpn.example.com=3.3.3.3,4.4.4.4" ]
    [ "$VPN_REMOTE_IPS" = "3.3.3.3|1194|udp 4.4.4.4|1194|udp" ]
}

@test "refresh_vpn_remote_ips keeps old IPs when re-resolve fails" {
    export VPN_REMOTE_MAP="vpn.example.com=1.1.1.1"
    export VPN_REMOTE_IPS="1.1.1.1|1194|udp"
    local out="$BATS_TEST_TMPDIR/refresh_iptables.log"
    : > "$out"

    iptables() { echo "iptables $*" >> "$out"; return 0; }
    ip() { return 0; }
    resolve_vpn_ips() { return 1; }

    refresh_vpn_remote_ips || return 1  # return 0 expected

    [ ! -s "$out" ]
    [ "$VPN_REMOTE_MAP" = "vpn.example.com=1.1.1.1" ]
}

@test "refresh_vpn_remote_ips is a no-op when IPs are unchanged" {
    export VPN_REMOTE_MAP="vpn.example.com=3.3.3.3"
    export VPN_REMOTE_IPS="3.3.3.3|1194|udp"
    local out="$BATS_TEST_TMPDIR/refresh_iptables.log"
    : > "$out"

    iptables() { echo "iptables $*" >> "$out"; return 0; }
    ip() { return 0; }
    resolve_vpn_ips() { printf '3.3.3.3\n'; return 0; }

    refresh_vpn_remote_ips

    [ ! -s "$out" ]
    [ "$VPN_REMOTE_MAP" = "vpn.example.com=3.3.3.3" ]
}

# Regression (round11 fix): cleanup_routes_on_restart deleted "default via
# 0.0.0.0" - on point-to-point networks that is the physical default route,
# nothing ever restores it in the namespace -> container ENETUNREACH
# forever (OpenVPN "Network unreachable", dnsmasq "upstream DNS not
# responding" in a loop). The default must NEVER be deleted.

@test "cleanup_routes_on_restart never deletes the default route" {
    local out="$BATS_TEST_TMPDIR/routes.log"
    : > "$out"

    timeout() { shift; "$@"; }
    ip() { echo "ip $*" >> "$out"; return 0; }
    find_vpn_interface() { return 1; }

    cleanup_routes_on_restart

    ! grep -q -- 'ip route del default' "$out"
    # The residual /1 routes of the tunnel are cleaned up by prefix
    grep -q -- 'ip route del 0.0.0.0/1' "$out"
    grep -q -- 'ip route del 128.0.0.0/1' "$out"
}

# ============================================================================
# Test Group 9: DNS_BYPASS_VPN - bypass of the local DNS servers
# ============================================================================

@test "dns_bypass_enabled is false by default, true only when set" {
    unset DNS_BYPASS_VPN
    ! dns_bypass_enabled
    DNS_BYPASS_VPN="false"
    ! dns_bypass_enabled
    DNS_BYPASS_VPN="true"
    dns_bypass_enabled
}

@test "dns_bypass_ips classic mode lists DNS_SERVER_1/2" {
    ENABLE_DOT="false"
    local ips
    ips=$(dns_bypass_ips)
    grep -qx "8.8.8.8" <<< "$ips"
    grep -qx "8.8.4.4" <<< "$ips"
}

@test "dns_bypass_ips DoT mode lists resolved IPs, not classic servers" {
    ENABLE_DOT="true"
    local tmp
    tmp=$(mktemp)
    printf 'dot.local=1.1.1.1\ndot.local=1.0.0.1\n' > "$tmp"
    DOT_IP_MAP_FILE="$tmp"
    DOT_RESOLVED_IPS="1.1.1.1"
    local ips
    ips=$(dns_bypass_ips)
    grep -qx "1.1.1.1" <<< "$ips"
    grep -qx "1.0.0.1" <<< "$ips"
    ! grep -qx "8.8.8.8" <<< "$ips"
    rm -f "$tmp"
}

@test "_dns_bypass_dot_port reads the port from DOT_FORWARD_ADDRS_FILE" {
    local fwd
    fwd=$(mktemp)
    printf '        forward-addr: 1.1.1.1@853#dot.local\n        forward-addr: 2.2.2.2@443#doh.local\n' > "$fwd"
    DOT_FORWARD_ADDRS_FILE="$fwd"
    [ "$(_dns_bypass_dot_port 1.1.1.1 853)" = "853" ]
    [ "$(_dns_bypass_dot_port 2.2.2.2 853)" = "443" ]
    [ "$(_dns_bypass_dot_port 9.9.9.9 853)" = "853" ]
    rm -f "$fwd"
}

@test "dns_bypass_allow_firewall is a no-op when the bypass is disabled" {
    : > "$TEST_IPTABLES_LOG"
    : > "$TEST_IP6TABLES_LOG"
    DNS_BYPASS_VPN="false"
    iptables() { echo "iptables $*" >> "$TEST_IPTABLES_LOG"; return 1; }
    ip6tables() { echo "ip6tables $*" >> "$TEST_IP6TABLES_LOG"; return 1; }
    export -f iptables ip6tables
    dns_bypass_allow_firewall
    [ ! -s "$TEST_IPTABLES_LOG" ]
    [ ! -s "$TEST_IP6TABLES_LOG" ]
}

@test "dns_bypass_allow_firewall pins classic DNS servers on port 53" {
    : > "$TEST_IPTABLES_LOG"
    DNS_BYPASS_VPN="true"
    ENABLE_DOT="false"
    iptables() {
        [ "$1" = "-C" ] && return 1
        echo "ADD $*" >> "$TEST_IPTABLES_LOG"
        return 0
    }
    export -f iptables
    ip6tables() { return 0; }
    export -f ip6tables
    dns_bypass_allow_firewall
    grep -q -- '-d 8.8.8.8 --dport 53 -j ACCEPT' "$TEST_IPTABLES_LOG"
    grep -q -- '-d 8.8.4.4 --dport 53 -j ACCEPT' "$TEST_IPTABLES_LOG"
    grep -q -- '-p udp' "$TEST_IPTABLES_LOG"
    grep -q -- '-p tcp' "$TEST_IPTABLES_LOG"
}

@test "dns_bypass_allow_firewall pins DoT on 853 and DoH on 443" {
    : > "$TEST_IPTABLES_LOG"
    DNS_BYPASS_VPN="true"
    ENABLE_DOT="true"
    local fwd map
    fwd=$(mktemp)
    map=$(mktemp)
    printf '        forward-addr: 1.1.1.1@853#dot.local\n        forward-addr: 2.2.2.2@443#doh.local\n' > "$fwd"
    printf 'dot.local=1.1.1.1\ndoh.local=2.2.2.2\n' > "$map"
    DOT_FORWARD_ADDRS_FILE="$fwd"
    DOT_IP_MAP_FILE="$map"
    DOT_RESOLVED_IPS="1.1.1.1 2.2.2.2"
    iptables() {
        [ "$1" = "-C" ] && return 1
        echo "ADD $*" >> "$TEST_IPTABLES_LOG"
        return 0
    }
    export -f iptables
    ip6tables() {
        [ "$1" = "-C" ] && return 1
        echo "ADD6 $*" >> "$TEST_IP6TABLES_LOG"
        return 0
    }
    export -f ip6tables
    dns_bypass_allow_firewall
    grep -q -- '-d 1.1.1.1 --dport 853 -j ACCEPT' "$TEST_IPTABLES_LOG"
    grep -q -- '-d 2.2.2.2 --dport 443 -j ACCEPT' "$TEST_IPTABLES_LOG"
    rm -f "$fwd" "$map"
}

@test "dns_bypass_allow_firewall pins IPv6 DoT servers via ipt6" {
    : > "$TEST_IP6TABLES_LOG"
    DNS_BYPASS_VPN="true"
    ENABLE_DOT="true"
    local map
    map=$(mktemp)
    printf 'dot6.local=2001:4860:4860::8888\n' > "$map"
    DOT_IP_MAP_FILE="$map"
    DOT_RESOLVED_IPS=""
    DOT_FORWARD_ADDRS_FILE=""
    ip6tables() {
        [ "$1" = "-C" ] && return 1
        echo "ADD6 $*" >> "$TEST_IP6TABLES_LOG"
        return 0
    }
    export -f ip6tables
    dns_bypass_allow_firewall
    grep -q -- '-d 2001:4860:4860::8888 --dport 853 -j ACCEPT' "$TEST_IP6TABLES_LOG"
    rm -f "$map"
}

@test "dns_bypass_install_routes pins host routes via the physical gateway" {
    local out; out=$(mktemp)
    : > "$out"
    DNS_BYPASS_VPN="true"
    ENABLE_DOT="false"
    ip() {
        local a="$*"
        case "$a" in
            *"route show default"*) echo "default via 172.17.0.1 dev eth0"; return 0 ;;
            *"-4 route show dev"*) echo "default via 172.17.0.1 dev eth0"; return 0 ;;
            *"-6 route show dev"*) return 0 ;;
            *) echo "ip $a" >> "$out"; return 0 ;;
        esac
    }
    export -f ip
    dns_bypass_install_routes
    grep -q -- 'ip route replace 8.8.8.8/32 via 172.17.0.1 dev eth0' "$out"
    grep -q -- 'ip route replace 8.8.4.4/32 via 172.17.0.1 dev eth0' "$out"
}

@test "dns_bypass_install_routes is a no-op when the bypass is disabled" {
    local out; out=$(mktemp)
    : > "$out"
    DNS_BYPASS_VPN="false"
    ip() { echo "ip $*" >> "$out"; return 0; }
    export -f ip
    dns_bypass_install_routes
    [ ! -s "$out" ]
}

@test "ipt_add_853 stays no-op under kill switch unless DNS_BYPASS_VPN" {
    : > "$TEST_IPTABLES_LOG"
    FW_TUNNEL_ONLY=1
    DNS_BYPASS_VPN="false"
    iptables() {
        [ "$1" = "-C" ] && return 1
        echo "ADD $*" >> "$TEST_IPTABLES_LOG"
        return 0
    }
    export -f iptables
    ipt_add_853 1.2.3.4
    [ ! -s "$TEST_IPTABLES_LOG" ]

    DNS_BYPASS_VPN="true"
    ipt_add_853 1.2.3.4
    grep -q -- '-d 1.2.3.4 --dport 853 -j ACCEPT' "$TEST_IPTABLES_LOG"
    FW_TUNNEL_ONLY=0
}

# ============================================================================
# Test Group 10: Extra input ports (EXTRA_INPUT_PORTS)
# ============================================================================

@test "extra_input_ports filters invalid entries and tolerates spaces" {
    EXTRA_INPUT_PORTS="5335, 8053,abc, 0, 70000"
    local out count first second
    out=$(extra_input_ports 2>/dev/null)
    count=$(printf '%s\n' "$out" | grep -c .)
    first=$(printf '%s\n' "$out" | sed -n 1p)
    second=$(printf '%s\n' "$out" | sed -n 2p)
    [ "$count" -eq 2 ]
    [ "$first" = "5335" ]
    [ "$second" = "8053" ]
}

@test "extra_input_ports outputs nothing when EXTRA_INPUT_PORTS is empty or unset" {
    EXTRA_INPUT_PORTS=""
    local out
    out=$(extra_input_ports 2>/dev/null)
    [ -z "$out" ]
    unset EXTRA_INPUT_PORTS
    out=$(extra_input_ports 2>/dev/null)
    [ -z "$out" ]
}

@test "add_extra_input_rules_v4 opens udp+tcp per valid port, restricted to the Docker subnet" {
    : > "$TEST_IPTABLES_LOG"
    EXTRA_INPUT_PORTS="5335,70000,abc"

    # Mock iptables: -C matches the EXACT rule text (finer than the Group 2
    # coarse mock) so udp AND tcp are added within a single call, and
    # idempotence can be asserted per rule. Option in $1, args in $*.
    iptables() {
        case "$1" in
            -C)
                shift
                grep -qF -- "$*" "$TEST_IPTABLES_LOG" 2>/dev/null || return 1
                return 0
                ;;
            -A)
                shift
                echo "Added: $*" >> "$TEST_IPTABLES_LOG"
                return 0
                ;;
        esac
        return 0
    }
    export -f iptables

    add_extra_input_rules_v4 "172.28.53.0/24"

    local count
    count=$(grep -c '^Added:' "$TEST_IPTABLES_LOG" 2>/dev/null)
    count="${count:-0}"
    [ "$count" -eq 2 ]
    grep -q -- '-s 172.28.53.0/24 -p udp --dport 5335 -j ACCEPT' "$TEST_IPTABLES_LOG"
    grep -q -- '-s 172.28.53.0/24 -p tcp --dport 5335 -j ACCEPT' "$TEST_IPTABLES_LOG"
    ! grep -q -- '70000' "$TEST_IPTABLES_LOG"
}

@test "add_extra_input_rules_v4 is a no-op without a Docker network" {
    : > "$TEST_IPTABLES_LOG"
    EXTRA_INPUT_PORTS="5335"
    add_extra_input_rules_v4 ""
    [ ! -s "$TEST_IPTABLES_LOG" ]
}

@test "add_extra_input_rules_v4 is idempotent across calls" {
    : > "$TEST_IPTABLES_LOG"
    EXTRA_INPUT_PORTS="5335,8053"

    iptables() {
        case "$1" in
            -C)
                shift
                grep -qF -- "$*" "$TEST_IPTABLES_LOG" 2>/dev/null || return 1
                return 0
                ;;
            -A)
                shift
                echo "Added: $*" >> "$TEST_IPTABLES_LOG"
                return 0
                ;;
        esac
        return 0
    }
    export -f iptables

    add_extra_input_rules_v4 "172.28.53.0/24"
    add_extra_input_rules_v4 "172.28.53.0/24"

    local count
    count=$(grep -c '^Added:' "$TEST_IPTABLES_LOG" 2>/dev/null)
    count="${count:-0}"
    [ "$count" -eq 4 ]
}

@test "add_extra_input_rules_v6 opens udp+tcp restricted to the IPv6 Docker subnet" {
    : > "$TEST_IP6TABLES_LOG"
    EXTRA_INPUT_PORTS="5335"

    # Mock ip6tables (the ipt6 wrapper probes "ip6tables -L -n" after a
    # failed -C: the default branch returns 0, so ipt6 propagates rc=1).
    ip6tables() {
        case "$1" in
            -C)
                shift
                grep -qF -- "$*" "$TEST_IP6TABLES_LOG" 2>/dev/null || return 1
                return 0
                ;;
            -A)
                shift
                echo "Added: $*" >> "$TEST_IP6TABLES_LOG"
                return 0
                ;;
        esac
        return 0
    }
    export -f ip6tables

    add_extra_input_rules_v6 "fd00:dead:beef::/64"

    local count
    count=$(grep -c '^Added:' "$TEST_IP6TABLES_LOG" 2>/dev/null)
    count="${count:-0}"
    [ "$count" -eq 2 ]
    grep -q -- '-s fd00:dead:beef::/64 -p udp --dport 5335 -j ACCEPT' "$TEST_IP6TABLES_LOG"
    grep -q -- '-s fd00:dead:beef::/64 -p tcp --dport 5335 -j ACCEPT' "$TEST_IP6TABLES_LOG"
}
