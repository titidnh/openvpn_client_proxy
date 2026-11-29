#!/bin/bash

set -euo pipefail

# ===========================================================================
# healthcheck.sh - Health check for openvpn_client_proxy
# 
# This script verifies that all services are operational:
# 1. OpenVPN is running
# 2. Routing goes through tun/tap
# 3. Local DNS works
# 4. The proxy can reach a reliable endpoint
# 
# Author: Vibe Code (2026 improvement)
# License: MIT
# Version: 3.1.0
# ===========================================================================


# Load common functions
source "/usr/local/lib/common.sh"

# Initialize the environment
init_environment

# ===========================================================================
# Configuration
# ===========================================================================

# Environment variables with default values
ROUTE_TEST_IP="${ROUTE_TEST_IP:-$DEFAULT_ROUTE_TEST_IP}"
PROXY_TEST_HOST="${PROXY_TEST_HOST:-$DEFAULT_PROXY_TEST_HOST}"
PROXY_TEST_URL="${PROXY_TEST_URL:-$DEFAULT_PROXY_TEST_URL}"

# ===========================================================================
# Local functions
# ===========================================================================

# Checks that OpenVPN routing is active
# Usage: check_openvpn_routing
check_openvpn_routing() {
    local dev
    dev=$(find_vpn_interface || true)
    [ -n "$dev" ]
}

# Checks that local DNS works
# Usage: check_dns_local
check_dns_local() {
    test_dns_resolution "$PROXY_TEST_HOST" "127.0.0.1"
}

# Checks that the HTTP proxy works with a real test via an external URL
# Usage: check_http_proxy
check_http_proxy() {
    local proxy_port
    proxy_port=$(get_privoxy_port)
    
    # 1) Check that the proxy is listening
    if ! nc -z -w 2 127.0.0.1 "$proxy_port" 2>/dev/null; then
        log_json ERROR "healthcheck" "privoxy not listening on $proxy_port"
        return 1
    fi
    
    # 2) Real test via the proxy with PROXY_TEST_URL (204 expected). No
    # fallback: Privoxy itself answers 502/503 on its error page when the
    # tunnel is dead, so grepping for "HTTP" would wrongly validate (H1).
    if timeout 8 curl -s -f \
        -x "http://127.0.0.1:${proxy_port}" \
        --connect-timeout 3 \
        --max-time 6 \
        -o /dev/null \
        "$PROXY_TEST_URL" 2>/dev/null; then
        return 0
    fi

    log_json ERROR "healthcheck" \
        "external connectivity via proxy failed" \
        "url=$PROXY_TEST_URL"
    return 1
}

# ===========================================================================
# Main checks
# ===========================================================================

main() {
    # Note: We don't fail if vpn_healthy sentinel is missing because there's a race condition
    # where the supervisor loop might remove it while healthcheck is running.
    # Instead, we validate the system ourselves.
    
    # 1) The VPN process must be alive (openvpn or wireguard)
    case "${VPN_TYPE:-openvpn}" in
        wireguard)
            if ! ip link show wg0 >/dev/null 2>&1; then
                log_json ERROR "healthcheck" "wg0 interface not present"
                exit 1
            fi
            ;;
        *)
            if ! pidof openvpn >/dev/null 2>&1; then
                log_json ERROR "healthcheck" "openvpn process not running"
                exit 1
            fi
            ;;
    esac

    # 2) Routing must go through tun/tap
    if ! check_openvpn_routing; then
        log_json ERROR "healthcheck" "routing is not active on tunnel interface"
        exit 1
    fi

    # 3) Local DNS must be able to resolve the test sites
    if ! check_dns_local; then
        log_json ERROR "healthcheck" "local DNS resolution failed"
        exit 1
    fi

    # 4) The proxy must be able to reach a reliable endpoint
    if ! check_http_proxy; then
        log_json ERROR "healthcheck" "proxy connectivity test failed"
        exit 1
    fi

    log_json INFO "healthcheck" "All checks passed - system healthy"
    exit 0
}

# Run the main program
main "$@"
