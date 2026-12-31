#!/usr/bin/env bats

bats_require_minimum_version 1.5.0

setup() {
    REPO="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    source "$REPO/lib/common.sh"

    export VPN_DIR="$BATS_TEST_TMPDIR/vpn"
    mkdir -p "$VPN_DIR"
    unset VPN_CONF VPN_TYPE_SELECTED
    unset PROXY_PASS_FILE TAILSCALE_AUTHKEY_FILE NETBIRD_SETUP_KEY_FILE
}

write_openvpn_config() {
    cat > "$VPN_DIR/vpn.conf" <<'EOF'
client
dev tun
proto udp
remote vpn.example.test 1194
EOF
}

write_wireguard_config() {
    cat > "$VPN_DIR/wg0.conf" <<'EOF'
[Interface]
PrivateKey = private
Address = 10.0.0.2/32

[Peer]
PublicKey = public
Endpoint = 192.0.2.10:51820
EOF
}

@test "startup validation accepts a valid OpenVPN profile" {
    write_openvpn_config
    export VPN_TYPE=openvpn
    init_environment

    run validate_startup
    [ "$status" -eq 0 ]
    [ "$VPN_CONF" = "$VPN_DIR/vpn.conf" ]
}

@test "startup validation selects and validates WireGuard profiles" {
    write_wireguard_config
    export VPN_TYPE=wg
    init_environment

    run validate_startup
    [ "$status" -eq 0 ]
    [ "$VPN_TYPE_SELECTED" = "wireguard" ]
    [ "$VPN_CONF" = "$VPN_DIR/wg0.conf" ]
}

@test "startup validation rejects unsupported VPN modes and missing profiles" {
    export VPN_TYPE=openconnect
    init_environment
    run validate_startup
    [ "$status" -ne 0 ]

    export VPN_TYPE=openvpn
    unset VPN_CONF VPN_TYPE_SELECTED
    init_environment
    run validate_startup
    [ "$status" -ne 0 ]
}

@test "startup validation rejects missing OpenVPN referenced files" {
    cat > "$VPN_DIR/vpn.conf" <<'EOF'
client
dev tun
remote vpn.example.test 1194
auth-user-pass vpn.auth
EOF
    export VPN_TYPE=openvpn
    init_environment

    run validate_startup
    [ "$status" -ne 0 ]
    printf '%s\n' "$output" | grep -q 'OpenVPN auth-user-pass'
}

@test "startup validation accepts OpenVPN file directives with extra arguments" {
    printf 'username\npassword\n' > "$VPN_DIR/vpn.auth"
    printf 'tls-key\n' > "$VPN_DIR/ta.key"
    cat > "$VPN_DIR/vpn.conf" <<'EOF'
client
dev tun
remote vpn.example.test 1194
auth-user-pass vpn.auth
tls-auth ta.key 1
EOF
    export VPN_TYPE=openvpn
    init_environment

    run validate_startup
    [ "$status" -eq 0 ]
}

@test "startup validation rejects incomplete WireGuard profiles" {
    cat > "$VPN_DIR/wg0.conf" <<'EOF'
[Interface]
PrivateKey = private
Address = 10.0.0.2/32
EOF
    export VPN_TYPE=wireguard
    init_environment

    run validate_startup
    [ "$status" -ne 0 ]
    printf '%s\n' "$output" | grep -q 'Endpoint'
}

@test "startup validation rejects active listener collisions" {
    write_openvpn_config
    export VPN_TYPE=openvpn
    init_environment

    export PROXY_PORT=53
    run validate_environment
    [ "$status" -ne 0 ]
    printf '%s\n' "$output" | grep -q 'Port collision'

    export PROXY_PORT=3128 ENABLE_METRICS=true METRICS_PORT=3128
    run validate_environment
    [ "$status" -ne 0 ]

    export METRICS_PORT=5335 ENABLE_DNS_RECURSIVE=true RECURSIVE_DNS_PORT=5335
    run validate_environment
    [ "$status" -ne 0 ]

    export ENABLE_DNS_RECURSIVE=false ENABLE_METRICS=false PROXY_PORT=03128
    run validate_environment
    [ "$status" -ne 0 ]
}

@test "startup validation rejects incompatible feature combinations" {
    init_environment
    export DNS_FROM_VPN=true ENABLE_DOT=true
    run validate_environment
    [ "$status" -ne 0 ]

    export DNS_FROM_VPN=false ENABLE_DOT=false ENABLE_DNSSEC=true
    run validate_environment
    [ "$status" -ne 0 ]

    export ENABLE_DNSSEC=false NETBIRD_PQ_MLKEM=false NETBIRD_PQ_MLKEM_STRICT=true
    run validate_environment
    [ "$status" -ne 0 ]
}

@test "all supported Docker secrets load from files and remain unexported" {
    printf 'proxy-secret\n' > "$BATS_TEST_TMPDIR/proxy"
    printf 'ts-secret\n' > "$BATS_TEST_TMPDIR/tailscale"
    printf 'nb-secret\n' > "$BATS_TEST_TMPDIR/netbird"

    export PROXY_PASS_FILE="$BATS_TEST_TMPDIR/proxy"
    export TAILSCALE_AUTHKEY_FILE="$BATS_TEST_TMPDIR/tailscale"
    export NETBIRD_SETUP_KEY_FILE="$BATS_TEST_TMPDIR/netbird"
    init_environment

    [ "$PROXY_PASS" = "proxy-secret" ]
    [ "$TAILSCALE_AUTHKEY" = "ts-secret" ]
    [ "$NETBIRD_SETUP_KEY" = "nb-secret" ]
    [ -z "${PROXY_PASS_FILE:-}" ]
    [ -z "${TAILSCALE_AUTHKEY_FILE:-}" ]
    [ -z "${NETBIRD_SETUP_KEY_FILE:-}" ]

    run bash -c 'printf "%s|%s|%s" "${PROXY_PASS:-}" "${TAILSCALE_AUTHKEY:-}" "${NETBIRD_SETUP_KEY:-}"'
    [ "$output" = "||" ]
}

@test "secret files override direct values" {
    printf 'from-file\n' > "$BATS_TEST_TMPDIR/proxy"
    export PROXY_PASS=from-env
    export PROXY_PASS_FILE="$BATS_TEST_TMPDIR/proxy"

    init_environment

    [ "$PROXY_PASS" = "from-file" ]
}

@test "missing and empty secret files fail initialization" {
    export PROXY_PASS_FILE="$BATS_TEST_TMPDIR/missing"
    run init_environment
    [ "$status" -ne 0 ]

    : > "$BATS_TEST_TMPDIR/empty"
    export PROXY_PASS_FILE="$BATS_TEST_TMPDIR/empty"
    run init_environment
    [ "$status" -ne 0 ]
}

@test "entrypoint refuses to continue after failed initialization or preflight" {
    grep -q 'if ! init_environment; then' "$REPO/scripts/start.sh"
    grep -q 'if ! validate_startup; then' "$REPO/scripts/start.sh"
}
