#!/usr/bin/env bats
# ============================================================================
# Security regression tests (docs/SECURITY_REVIEW.md : S1 S2 S3 S4 S5 S10 B1).
# No root or network required: iptables/ip6tables/ip are replaced by
# functions that log their arguments to a file.
# ============================================================================

bats_require_minimum_version 1.5.0

setup() {
    REPO="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    export IPT_LOG="$BATS_TEST_TMPDIR/iptables.log"
    export IPT6_LOG="$BATS_TEST_TMPDIR/ip6tables.log"
    : > "$IPT_LOG"
    : > "$IPT6_LOG"

    export DNS_SERVER_1="94.140.14.14"
    export DNS_SERVER_2="94.140.15.15"
    export HEALTHCHECK_IP="9.9.9.9"
    export PROXY_PORT="3128"
    export ALLOW_EXTERNAL_PROXY_ACCESS="false"
    export ENABLE_DOT="false"
    export VPN_TYPE="openvpn"
    export VPN_CONF="$BATS_TEST_TMPDIR/vpn.conf"
    export RESOLV_CONF="$BATS_TEST_TMPDIR/resolv.conf"
    export DNSMASQ_CONF="$BATS_TEST_TMPDIR/dnsmasq.conf"
    export VPN_REMOTE_IPS="203.0.113.10|1194|udp"
    export DOT_RESOLVED_IPS="94.140.14.49 "
    echo "nameserver 127.0.0.1" > "$RESOLV_CONF"
    printf 'server=94.140.14.14\nserver=94.140.15.15\n' > "$DNSMASQ_CONF"

    # shellcheck source=/dev/null
    source "$REPO/lib/common.sh" 2>/dev/null
    # shellcheck source=/dev/null
    source "$REPO/lib/firewall.sh" 2>/dev/null
    init_environment 2>/dev/null

    # Mocks: -C (existence test) answers "absent" to exercise the -A path.
    iptables() {
        echo "iptables $*" >> "$IPT_LOG"
        [ "${1:-}" = "-C" ] && return 1
        return 0
    }
    ip6tables() {
        echo "ip6tables $*" >> "$IPT6_LOG"
        [ "${1:-}" = "-C" ] && return 1
        return 0
    }
    ip() { return 0; }
    # IPv6 absent by default; the S5 tests override these two functions.
    ipv6_in_use() { return 1; }
    ip6tables_usable() { return 0; }
}

# ACCEPT lines for 53/853 that are NOT to the loopback AND NOT tied to an
# interface (-o ...). Must be empty after the final kill switch.
leaky_dns_rules() {
    grep -E -- '--dport (53|853) .*-j ACCEPT' "$1" |
        grep -vE -- '-d 127\.|-d ::1|-o (lo|tun\+|tap\+|wg\+)' || true
}

# ---------------------------------------------------------------- S1 -------

@test "S1: setup_iptables (plain DNS) adds no interface-less port 53 ACCEPT" {
    export ENABLE_DOT=false
    setup_iptables 2>/dev/null
    [ -z "$(leaky_dns_rules "$IPT_LOG")" ]
}

@test "S1: setup_iptables (DoT) adds no interface-less port 853/53 ACCEPT" {
    export ENABLE_DOT=true
    setup_iptables 2>/dev/null
    [ -z "$(leaky_dns_rules "$IPT_LOG")" ]
}

@test "S1: setup_iptables adds no rule for HEALTHCHECK_IP" {
    setup_iptables 2>/dev/null
    run ! grep -q -- "-d ${HEALTHCHECK_IP} " "$IPT_LOG"
}

@test "S1: setup_iptables still allows the tunnel and the pinned VPN remote" {
    setup_iptables 2>/dev/null
    grep -q -- '-A OUTPUT -o tun+ -j ACCEPT' "$IPT_LOG"
    grep -q -- '-A OUTPUT -o wg+ -j ACCEPT' "$IPT_LOG"
    grep -q -- '-d 203.0.113.10 -p udp --dport 1194 -j ACCEPT' "$IPT_LOG"
}

@test "S1: ipt_add_853 is a no-op once the final kill switch is set" {
    FW_TUNNEL_ONLY=1
    ipt_add_853 "94.140.14.49"
    [ ! -s "$IPT_LOG" ]
}

@test "S1: ipt_add_853 still adds the bootstrap rule before the kill switch" {
    FW_TUNNEL_ONLY=0
    ipt_add_853 "94.140.14.49"
    grep -q -- '-A OUTPUT -p tcp -d 94.140.14.49 --dport 853 -j ACCEPT' "$IPT_LOG"
}

@test "S1: firewall_open_bootstrap_dns re-opens DNS and leaves tunnel-only mode" {
    FW_TUNNEL_ONLY=1
    firewall_open_bootstrap_dns 2>/dev/null
    [ "$FW_TUNNEL_ONLY" = "0" ]
    grep -q -- '-A OUTPUT -p udp -d 94.140.14.14 --dport 53 -j ACCEPT' "$IPT_LOG"
    grep -q -- '-A OUTPUT -p tcp -d 94.140.15.15 --dport 53 -j ACCEPT' "$IPT_LOG"
}

@test "S1: the supervisor re-opens bootstrap DNS on restart cycles" {
    grep -q 'firewall_open_bootstrap_dns' "$REPO/lib/supervisor.sh"
}

# ---------------------------------------------------------------- S2 -------

@test "S2: external access without credentials is refused" {
    export ALLOW_EXTERNAL_PROXY_ACCESS=true PROXY_USER="" PROXY_PASS=""
    export ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY=false
    run check_proxy_exposure
    [ "$status" -eq 1 ]
}

@test "S2: external access with credentials is accepted" {
    export ALLOW_EXTERNAL_PROXY_ACCESS=true PROXY_USER="alice" PROXY_PASS="s3cret"
    run check_proxy_exposure
    [ "$status" -eq 0 ]
}

@test "S2: explicit override allows an open proxy" {
    export ALLOW_EXTERNAL_PROXY_ACCESS=true PROXY_USER="" PROXY_PASS=""
    export ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY=true
    run check_proxy_exposure
    [ "$status" -eq 0 ]
}

@test "S2: default (no external access) is accepted" {
    export ALLOW_EXTERNAL_PROXY_ACCESS=false PROXY_USER="" PROXY_PASS=""
    run check_proxy_exposure
    [ "$status" -eq 0 ]
}

# ---------------------------------------------------------------- S3 -------

@test "S3: proxy egress filter blocks tailnet and private ranges for the proxy user" {
    export PROXY_RUN_USER=vpn PROXY_ALLOW_PRIVATE_NETWORKS=false
    setup_iptables 2>/dev/null
    grep -q -- '-I OUTPUT 1 -m owner --uid-owner vpn -m conntrack --ctstate NEW -j PROXY_EGRESS' "$IPT_LOG"
    grep -q -- '-A PROXY_EGRESS -d 100.64.0.0/10 -j REJECT' "$IPT_LOG"
    grep -q -- '-A PROXY_EGRESS -d 172.16.0.0/12 -j REJECT' "$IPT_LOG"
    grep -q -- '-A PROXY_EGRESS -d 127.0.0.1 -p udp --dport 53 -j RETURN' "$IPT_LOG"
}

@test "S3: PROXY_ALLOW_PRIVATE_NETWORKS=true disables the egress filter" {
    export PROXY_ALLOW_PRIVATE_NETWORKS=true
    setup_iptables 2>/dev/null
    run ! grep -q 'PROXY_EGRESS' "$IPT_LOG"
}

@test "S3: privoxy is started as an unprivileged user" {
    grep -q -- '--user "${PROXY_RUN_USER:-webproxy}"' "$REPO/scripts/start.sh"
}

@test "SEC-1: privoxy and openvpn do not share a user" {
    grep -q 'PROXY_RUN_USER:=webproxy' "$REPO/lib/common.sh"
    run ! grep -q 'PROXY_RUN_USER' "$REPO/scripts/openvpn.sh"
    grep -q -- '--user vpn' "$REPO/scripts/openvpn.sh"
}

@test "SEC-3: tinyproxy drops privileges" {
    grep -q '^User tinyproxy$' "$REPO/scripts/start.sh"
    grep -q '^Group tinyproxy$' "$REPO/scripts/start.sh"
    run ! grep -q 'PidFile' "$REPO/scripts/start.sh"
}

# ---------------------------------------------------------------- S4 -------

@test "S4: the fake python prctl capability drop is gone" {
    run ! grep -q 'PR_CAPBSET_DROP = 24' "$REPO/scripts/start.sh"
    run ! grep -qE '^[[:space:]]+python3 \\$' "$REPO/Dockerfile"
}

# ---------------------------------------------------------------- S5 -------

@test "S5: early lockdown fails closed when IPv6 is active but ip6tables is unusable" {
    ipv6_in_use() { return 0; }
    ip6tables_usable() { return 1; }
    resolve_vpn_ips() { echo "203.0.113.10"; }
    run firewall_early_lockdown
    [ "$status" -eq 1 ]
}

@test "S5: setup_ip6tables fails closed when IPv6 is active but ip6tables is unusable" {
    ipv6_in_use() { return 0; }
    ip6tables_usable() { return 1; }
    run setup_ip6tables
    [ "$status" -eq 1 ]
}

@test "S5: the supervisor treats a setup_ip6tables failure as fatal" {
    grep -q 'if ! setup_ip6tables; then' "$REPO/lib/supervisor.sh"
}

@test "SEC-6: selftest reports a leak when direct egress succeeds" {
    source "$REPO/lib/selftest.sh"
    get_physical_iface() { echo eth0; }
    curl() { return 0; }
    run killswitch_selftest
    [ "$status" -eq 1 ]
}

@test "SEC-6: selftest passes when direct egress is blocked" {
    source "$REPO/lib/selftest.sh"
    get_physical_iface() { echo eth0; }
    curl() { return 28; }
    run killswitch_selftest
    [ "$status" -eq 0 ]
}

# ---------------------------------------------------------------- S10 ------

@test "S10: validate_environment rejects an arithmetic-injection PROXY_PORT" {
    export PROXY_PORT='x[$(touch /tmp/pwned)]'
    run validate_environment
    [ "$status" -eq 1 ]
}

@test "S10: validate_environment rejects invalid DNS IPs" {
    export DNS_SERVER_1="999.1.1.1"
    run validate_environment
    [ "$status" -eq 1 ]
    export DNS_SERVER_1="abc"
    run validate_environment
    [ "$status" -eq 1 ]
}

@test "S10: validate_environment rejects non-numeric intervals" {
    export VPN_REMOTE_REFRESH_INTERVAL='1;id'
    run validate_environment
    [ "$status" -eq 1 ]
}

@test "SEC-9: HEALTHCHECK_INTERVAL must be numeric" {
    export HEALTHCHECK_INTERVAL='60;id'
    run validate_environment
    [ "$status" -eq 1 ]
}

@test "S10: validate_environment accepts the default configuration" {
    run validate_environment
    [ "$status" -eq 0 ]
}

@test "S10: validate_environment accepts a valid IPv6 DNS server" {
    export DNS_SERVER_2="2a10:50c0::ad1:ff"
    run validate_environment
    [ "$status" -eq 0 ]
}

@test "S10: the supervisor no longer ignores validation failures" {
    run ! grep -q 'validate_environment || true' "$REPO/lib/supervisor.sh"
}

@test "S10: DNS_SERVER_1 is never interpolated into bash -c" {
    run ! grep -q 'bash -c "echo > /dev/tcp/${DNS_SERVER_1}' "$REPO/lib/dns_runtime.sh"
}

# ---------------------------------------------------------------- B1 -------

@test "B1: WireGuard endpoint host route uses 'ip route replace' (restart-safe)" {
    run ! grep -qE 'ip (-6 )?route add "\$endpoint_ip"' "$REPO/lib/wireguard.sh"
    grep -qE 'ip route replace "\$endpoint_ip"' "$REPO/lib/wireguard.sh"
}

@test "WG: warns when wg0.conf is readable by group/others" {
    export VPN_DIR="$BATS_TEST_TMPDIR"
    export VPN_CONF="$VPN_DIR/wg0.conf"
    source "$REPO/lib/wireguard.sh" 2>/dev/null
    printf '[Interface]\n' > "$VPN_DIR/wg0.conf"
    chmod 644 "$VPN_DIR/wg0.conf"
    local mode
    mode=$(stat -c '%a' "$VPN_DIR/wg0.conf")
    if [ "${mode: -2}" = "00" ]; then
        skip "filesystem does not preserve group/other permission bits"
    fi
    command_exists() { return 1; }
    run start_wireguard
    [[ "$output" == *"readable by group/others"* ]]
}

@test "WG: no warning when wg0.conf is 600" {
    export VPN_DIR="$BATS_TEST_TMPDIR"
    export VPN_CONF="$VPN_DIR/wg0.conf"
    source "$REPO/lib/wireguard.sh" 2>/dev/null
    printf '[Interface]\n' > "$VPN_DIR/wg0.conf"
    chmod 600 "$VPN_DIR/wg0.conf"
    local mode
    mode=$(stat -c '%a' "$VPN_DIR/wg0.conf")
    if [ "${mode: -2}" != "00" ]; then
        skip "filesystem does not preserve POSIX mode 600"
    fi
    command_exists() { return 1; }
    run start_wireguard
    [[ "$output" != *"readable by group/others"* ]]
}

@test "S10: validate_environment rejects an invalid DNS_BYPASS_VPN" {
    export DNS_BYPASS_VPN="maybe"
    run validate_environment
    [ "$status" -eq 1 ]
    export DNS_BYPASS_VPN="true"
    run validate_environment
    [ "$status" -eq 0 ]
}

# ---------------------------------------------------------------------------
# DNS Blocklist: the compiled fragment must be loaded regardless of the mode
# (DoT on/off x DNSSEC on/off). Regression: blocking must never
# depend on these options.
# ---------------------------------------------------------------------------

@test "blocklist fragment is loaded by dnsmasq in classic mode (DoT off, DNSSEC irrelevant)" {
    source "$REPO/lib/dns_runtime.sh"

    ENABLE_DOT="false"
    ENABLE_DNS_BLOCKLIST="true"
    DNS_BLOCKLIST_COMPILED_DNSMASQ="$BATS_TEST_TMPDIR/blocklist_dnsmasq.conf"
    printf 'address=/ads.example.com/0.0.0.0\n' > "$DNS_BLOCKLIST_COMPILED_DNSMASQ"

    local sec
    for sec in false true; do
        ENABLE_DNSSEC="$sec"
        # shellcheck disable=SC2218
        configure_dnsmasq
        grep -q "conf-file=${DNS_BLOCKLIST_COMPILED_DNSMASQ}" "$DNSMASQ_CONF"
    done
}


@test "blocklist fragment is included by unbound in DoT mode with and without DNSSEC" {
    source "$REPO/lib/dns_runtime.sh"
    source "$REPO/lib/dot.sh"

    ENABLE_DOT="true"
    ENABLE_DNS_BLOCKLIST="true"
    DNS_BLOCKLIST_COMPILED_UNBOUND="$BATS_TEST_TMPDIR/blocklist_unbound.conf"
    DOT_FORWARD_ADDRS_FILE="$BATS_TEST_TMPDIR/dot_forward_addrs"
    DOT_IP_MAP_FILE="$BATS_TEST_TMPDIR/dot_ip_map"
    UNBOUND_CONF="$BATS_TEST_TMPDIR/unbound.conf"
    printf 'local-zone: "ads.example." always_nxdomain\n' > "$DNS_BLOCKLIST_COMPILED_UNBOUND"
    printf '        forward-addr: 94.140.14.49@853#dns.adguard-dns.com\n' > "$DOT_FORWARD_ADDRS_FILE"

    # No network: DoT host resolution is neutralized.
    parse_dot_servers() { return 0; }
    # unbound is "present", unbound-checkconf "absent" (write-only path).
    command_exists() { [ "$1" = "unbound" ] && return 0; return 1; }
    # System side effects neutralized: the test must not require root.
    mkdir() { return 0; }
    chown() { return 0; }
    unbound-anchor() { return 0; }

    local sec
    for sec in false true; do
        ENABLE_DNSSEC="$sec"
        : > "$UNBOUND_CONF"
        configure_unbound
        grep -q "include: \"${DNS_BLOCKLIST_COMPILED_UNBOUND}\"" "$UNBOUND_CONF"
    done
}

# ------------------------------------------------------------- Metrics ------
# The Prometheus endpoint must stay unreachable from the network as long as
# METRICS_BIND is not explicitly opened (opt-in) - cf. README
# "Prometheus Metrics". METRICS_PORT must be honored everywhere (listener,
# loopback OUTPUT rules, opt-in INPUT rule).

@test "metrics INPUT stays closed with the default loopback bind" {
    export ENABLE_METRICS="true"
    export METRICS_BIND="127.0.0.1"
    setup_iptables 2>/dev/null
    run ! grep -q -- '-A INPUT -p tcp --dport 9100 -j ACCEPT' "$IPT_LOG"
}

@test "metrics INPUT opens only with explicit METRICS_BIND and honors METRICS_PORT" {
    export ENABLE_METRICS="true"
    export METRICS_BIND="0.0.0.0"
    export METRICS_PORT="9200"
    setup_iptables 2>/dev/null
    # INPUT rule opened only for the configured port
    grep -q -- '-A INPUT -p tcp --dport 9200 -j ACCEPT' "$IPT_LOG"
    run ! grep -q -- '--dport 9100 ' "$IPT_LOG"
    # The loopback OUTPUT rule also follows METRICS_PORT
    grep -q -- '-A OUTPUT -p tcp -d 127.0.0.1 --dport 9200 -j ACCEPT' "$IPT_LOG"
}

# Regression: the handler must consume the HTTP request before answering.
# A handler that answers without reading leaves socat closing the socket
# with unread data -> RST -> "read(...): Connection reset by peer" in a loop
# in docker logs at every scrape.
@test "metrics handler drains the HTTP request before answering (no socat RST noise)" {
    # Rebuilds the handler generated by scripts/start.sh (HANDLER heredoc)
    awk "/^ *cat <<'HANDLER'\$/{flag=1;next} /^HANDLER\$/{flag=0} flag" \
        "$REPO/scripts/start.sh" > "$BATS_TEST_TMPDIR/handler.body"
    [ -s "$BATS_TEST_TMPDIR/handler.body" ]

    mkdir -p "$BATS_TEST_TMPDIR/metrics"
    echo 1 > "$BATS_TEST_TMPDIR/metrics/metric_vpn_up"
    echo 2 > "$BATS_TEST_TMPDIR/metrics/metric_restart_count"
    echo 0 > "$BATS_TEST_TMPDIR/metrics/metric_dot_active"
    echo 1700000000 > "$BATS_TEST_TMPDIR/metrics/metric_start_ts"
    echo 0 > "$BATS_TEST_TMPDIR/metrics/metric_last_restart_ts"

    {
        printf '#!/bin/sh\nMETRICS_DIR=%s\n' "$BATS_TEST_TMPDIR/metrics"
        cat "$BATS_TEST_TMPDIR/handler.body"
    } > "$BATS_TEST_TMPDIR/handler.sh"

    # Complete HTTP request: the headers must be consumed, then the
    # response sent (HTTP 200 + Prometheus payload).
    printf 'GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: test\r\n\r\n' \
        > "$BATS_TEST_TMPDIR/req"

    run sh "$BATS_TEST_TMPDIR/handler.sh" < "$BATS_TEST_TMPDIR/req"
    [ "$status" -eq 0 ]
    grep -q 'HTTP/1.1 200 OK' <<< "$output"
    grep -qx 'vpn_up 1' <<< "$output"
    grep -qx 'vpn_restart_total 2' <<< "$output"
    grep -q 'Content-Length: ' <<< "$output"

    # Silent client (immediate EOF): still answers, no blocking.
    run sh "$BATS_TEST_TMPDIR/handler.sh" < /dev/null
    [ "$status" -eq 0 ]
    grep -q 'HTTP/1.1 200 OK' <<< "$output"
}

# ============================================================================
# Read-only root filesystem (roadmap "Read-only filesystem")
# ============================================================================

@test "runtime-generated configs live outside /etc (read-only rootfs support)" {
    # With a read-only rootfs, NO default value must
    # generate a write in /etc: dnsmasq / unbound / privoxy configs.
    unset DNSMASQ_CONF PRIVOXY_CONF UNBOUND_CONF PRIVOXY_SOURCE_CONF
    init_environment >/dev/null 2>&1

    [ "$DNSMASQ_CONF" = "/run/dnsmasq.conf" ]
    [ "$UNBOUND_CONF" = "/run/unbound/unbound.conf" ]
    [ "$PRIVOXY_CONF" = "/run/privoxy.config" ]
    [ "$PRIVOXY_SOURCE_CONF" = "/etc/privoxy/privoxy.config" ]
}

@test "image normalizes /etc/privoxy permissions at build time (read-only rootfs)" {
    # Regression guard: the Alpine privoxy package ships /etc/privoxy as 0770
    # root:root (files 0660) - after the privoxy privilege drop
    # (--user vpn) neither the directory nor the actionsfiles/filterfiles are
    # readable ("can't load re_filterfile: Permission denied"). In read-only
    # the runtime can no longer catch up with chmod: the Dockerfile must
    # normalize the permissions at BUILD time.
    local df="$REPO/Dockerfile"
    [ -f "$df" ]

    # The /etc/privoxy directory (+ templates) must be traversable.
    grep -q -- "chmod 0755 /etc/privoxy /etc/privoxy/templates" "$df"
    # The 5 config files referenced by privoxy.config must be
    # readable by the privoxy user after the drop.
    for f in privoxy.config default.action user.action default.filter user.filter; do
        grep -q -- "/etc/privoxy/$f" "$df" \
            || fail "Dockerfile: /etc/privoxy/$f not covered by the build chmod"
    done
    # templates/: the error/block pages are read by the vpn user.
    grep -q -- "-exec chmod 0644" "$df"
    # The config must point explicitly to templates/ (the runtime config
    # lives in /run: a relative path would resolve to /run/templates).
    grep -q -- "^templdir /etc/privoxy/templates$" "$REPO/config/privoxy/privoxy.config"
}

@test "configure_privoxy_auth copies the image config without editing /etc (read-only rootfs)" {
    local src="$BATS_TEST_TMPDIR/privoxy.source"
    printf 'listen-address 0.0.0.0:3128\nactionsfile /etc/privoxy/default.action\n' \
        > "$src"
    export PRIVOXY_SOURCE_CONF="$src"
    export PRIVOXY_CONF="$BATS_TEST_TMPDIR/run/privoxy.config"
    export PROXY_USER="alice"
    export PROXY_PASS="s3cret"
    export PROXY_PORT="3128"

    run configure_privoxy_auth
    [ "$status" -eq 0 ]

    # The runtime config is generated from the source (1st start)...
    [ -f "$PRIVOXY_CONF" ]
    grep -q '^listen-address 127.0.0.1:3129$' "$PRIVOXY_CONF"
    grep -q '^actionsfile /etc/privoxy/default.action$' "$PRIVOXY_CONF"
    # ...and the source is intact: never any sed -i in /etc.
    grep -q '^listen-address 0.0.0.0:3128$' "$src"

    # Supervisor restart: idempotent re-sed, no duplication.
    run configure_privoxy_auth
    [ "$status" -eq 0 ]
    [ "$(grep -c '^listen-address' "$PRIVOXY_CONF")" -eq 1 ]

    # Without auth: public listen-address on PROXY_PORT.
    unset PROXY_USER PROXY_PASS
    rm -f "$PRIVOXY_CONF"
    run configure_privoxy_auth
    [ "$status" -eq 0 ]
    grep -q '^listen-address 0.0.0.0:3128$' "$PRIVOXY_CONF"
}

@test "image and CI build for linux/arm/v7 (ARM32v7, older Raspberry Pi)" {
    # Regression guard ARM32v7 (roadmap "ARM32v7 support"): the CI must
    # build linux/arm/v7, the Makefile must stay aligned (build-multiarch
    # + uname -m mapping of the 32-bit Pis) and the Dockerfile must provide
    # the SHA256 fingerprints of the arm archives. NetBird does not publish
    # an "arm" asset for the main binary: the Dockerfile must select the
    # linux_armv6 asset (GOARM=6, native on any armv7 CPU) without weakening
    # the fail-closed on unsupported architectures.
    local df="$REPO/Dockerfile"
    local wf="$REPO/.github/workflows/docker-publish.yml"
    local mk="$REPO/Makefile"
    [ -f "$df" ]
    [ -f "$wf" ]
    [ -f "$mk" ]

    # CI: the three platforms built and published.
    grep -q -- "platforms: linux/amd64,linux/arm64,linux/arm/v7" "$wf"
    # Makefile: build-multiarch aligned + armv6l/armv7l -> arm mapping.
    grep -q -- "--platform linux/amd64,linux/arm64,linux/arm/v7" "$mk"
    grep -qF -- "s/armv[67]l/arm/" "$mk"

    # Tailscale: "arm" archive pinned and verified (fail-closed kept).
    grep -qF -- "ARG TAILSCALE_SHA256_ARM=" "$df"
    grep -qF -- 'arm)   SHA="${TAILSCALE_SHA256_ARM}" ;;' "$df"
    # NetBird: fingerprint of the linux_armv6 asset + selection via NB_ASSET_ARCH.
    grep -qF -- "ARG NETBIRD_SHA256_ARM=" "$df"
    grep -qF -- 'arm)   SHA="${NETBIRD_SHA256_ARM}";   NB_ASSET_ARCH="armv6" ;;' "$df"
    grep -qF -- 'netbird_${NETBIRD_VERSION}_linux_${NB_ASSET_ARCH}.tar.gz' "$df"
    # Fail-closed: a TARGETARCH without a fingerprint must always abort.
    [ "$(grep -c -- "Unsupported TARGETARCH" "$df")" -eq 2 ]
}

@test "SEC-2: egress filter targets webproxy, never the openvpn user" {
    setup_iptables 2>/dev/null
    grep -q -- '--uid-owner webproxy' "$IPT_LOG"
    run ! grep -q -- '--uid-owner vpn ' "$IPT_LOG"
}

@test "SEC-5: docker network may only reach the proxy port" {
    ip() { echo "2: eth0    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth0"; }
    setup_iptables 2>/dev/null
    grep -q -- '-A INPUT -s 172.18.0.2/16 -p tcp --dport 3128 -j ACCEPT' "$IPT_LOG"
    run ! grep -q -- '-A INPUT -s 172.18.0.2/16 -j ACCEPT' "$IPT_LOG"
}

@test "SEC-4: PROXY_PASS_FILE is loaded and not exported" {
    printf 'S3cret.pass\n' > "$BATS_TEST_TMPDIR/pp"
    export PROXY_PASS_FILE="$BATS_TEST_TMPDIR/pp"
    export PROXY_PASS=""
    load_secret PROXY_PASS
    [ "$PROXY_PASS" = "S3cret.pass" ]
    run bash -c 'echo "${PROXY_PASS:-unset}"'
    [ "$output" = "unset" ]
}
