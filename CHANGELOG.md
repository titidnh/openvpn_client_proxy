# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **`NETBIRD_ACCEPT_DNS` (default `false`): explicit opt-in for NetBird DNS management.** By default the image now appends `--disable-dns` to `netbird up` so dnsmasq stays the single resolver of the container (DNS leak protection, blocklist, kill switch). Set `NETBIRD_ACCEPT_DNS=true` only when mesh DNS routes are configured in the NetBird management: NetBird then manages `/etc/resolv.conf` and overrides the local resolver by design. An explicit `--disable-dns` in `NETBIRD_FLAGS` is still honored and never duplicated.
- **`NETBIRD_ACCEPT_CLIENT_ROUTES` (default `false`): explicit opt-in for NetBird client routes.** By default the image also appends `--disable-client-routes` to `netbird up`: network routes received from mesh routing peers (e.g. a `0.0.0.0/0` exit node) would hijack the container default route away from the VPN tunnel, break the kill switch and fail the healthcheck (`routing is not active on tunnel interface`). Set `NETBIRD_ACCEPT_CLIENT_ROUTES=true` only when this container must consume mesh network routes. Same no-duplication rule as above.

### Fixed
- **NetBird DNS takeover silently broke the proxy (every request → `404 - No such Domain`)**: once connected, NetBird's DNS management rewrites `/etc/resolv.conf`; Privoxy resolves through it and then failed every lookup while explicit queries against dnsmasq kept answering, so the proxy healthcheck failed and the supervisor restarted all services in a loop (container `unhealthy`). The default `--disable-dns` above fixes this out of the box. (Diagnosed live on NetBird 0.85.1; `--disable-dns` verified still registered at the v0.86.1 tag, client/cmd/system.go.)

### Changed
- **NetBird 0.85.1 → 0.86.1** (pinned binary, SHA256 updated for amd64 / arm64 / armv6). Compatibility re-verified at the v0.86.1 tag: `--foreground-mode` (client/cmd/up.go), `SetFlagsFromEnvVars` / `NB_SETUP_KEY` / `NB_MANAGEMENT_URL` (client/cmd/root.go), `--enable-pq-mlkem` (client/cmd/pqkem.go) and `--disable-dns` and `--disable-client-routes` (client/cmd/system.go) are all still registered. go.mod at v0.86.1: grpc v1.85.0, x/net v0.60.0, pion/dtls v3 v3.0.9 (the v2 dependency stays gone). Tailscale stays at 1.106.6 (still the latest stable on 2026-12-31). Release notes v0.86.x also document foreground-mode hardening for containers (residual-state recovery: stale `resolv.conf` takeover, firewall rules, routing).
- **DNS blocklist dnsmasq rules now compile as `address=/domain/#` (dual-stack one-liner)** instead of two separate `0.0.0.0` and `::` lines. This keeps the same blocking behavior for A+AAAA while reducing the compiled rule count (~2x smaller) and lowering dnsmasq memory usage on large blocklists.
- **`.trivyignore`: dated transient entries for the Go stdlib / x/net CVEs published on 2026-12-25** (`CVE-2026-97044`, `CVE-2026-97048`, `CVE-2026-97049`, `CVE-2026-97050`, `CVE-2026-97053`; fixes in Go 1.26.12 / 1.27.5 and x/net 0.64.0). No upstream release embeds the fixes yet: Tailscale 1.106.6 is still the latest stable (stdlib v1.27.4, x/net v0.62.0) and the NetBird 0.86.1 binaries ship the same unpatched toolchain. To be dropped at the next binary bump that picks up the patched toolchain, then re-scan.
- **Scanner fix for the Alpine BusyBox package and NetBird grpc-gateway dependency**: the final image now upgrades Alpine packages before installation, so Alpine 3.25 builds pick up fixed BusyBox revisions (verified as 1.38.0-r13 locally). A dated Trivy exemption covers CVE-2026-37236 (NetBird 0.86.1 still embeds grpc-gateway/v2 2.26.3 instead of fixed 2.29.0), with re-review set for 2027-01.

### Removed
- **`.trivyignore`: `CVE-2026-129515` (unbound)** — the fix (1.26.3-r0) reached the Alpine 3.25 CDN on 2026-12-09, so a rebuild picks it up; the dated entry is dropped. The remaining NetBird entries stay for now (pion/dtls v3 still 3.0.9, x/net still 0.60.0, klauspost/compress still 1.18.7 at the v0.86.1 tag).

## [3.3.0] - 2026-12-15

### Added
- **Documentation: post-quantum status of both mesh integrations (README)**: Tailscale >= 1.106 protects device-to-device tunnels automatically (hybrid X25519 + ML-KEM-768 handshake, requires every tailnet device on 1.106+, silent fallback to the standard WireGuard handshake otherwise), while NetBird quantum resistance is opt-in and experimental (`NETBIRD_FLAGS="--enable-rosenpass"`, deprecated upstream since v0.82.0, native ML-KEM exchange planned for v0.85; the Management / Signal / Relay control plane already uses ML-KEM since v0.60.3). Both sections state the scope: mesh overlay only, the VPN provider tunnel itself remains classical.
- **`ENABLE_DNS_RECURSIVE`: optional recursive validating resolver (dedicated second `unbound`)**: a fully independent unbound instance resolving straight from the DNS root servers (embedded root hints, no forward-zone) with strict DNSSEC validation (RFC 5011 auto trust anchor on the existing `/var/lib/unbound` volume, static KSK-2024 DS as fail-closed fallback, qname minimisation, bogus data → SERVFAIL), listening on `RECURSIVE_DNS_PORT` (default 5335). Opt-in LAN exposure via a second variable pair mirroring the proxy: `ALLOW_EXTERNAL_RECURSIVE_ACCESS=true` opens the INPUT rule beyond the Docker network subnet (firewall posture identical to `PROXY_PORT`), while the unbound ACL stays refuse-by-default and only answers `RECURSIVE_DNS_ALLOWED_NETS` (default: RFC 1918 ranges) — an accidentally Internet-exposed published port never becomes an open resolver. Recursion egress follows the kill switch (no bypass variant: root/TLD/authoritative servers are only reachable through the VPN tunnel). Independent from `ENABLE_DOT` (own config, own RFC 5011 anchor, own PID slot; the two features can run at the same time) and from dnsmasq (parallel, own port; 53 and 5053 rejected by `validate_environment`, along with `PROXY_PORT`/`PROXY_PORT+1` and `METRICS_PORT`). Auxiliary service: a startup or keepalive failure never takes the VPN stack down (the supervisor restarts it in place, and the targeted `pkill` in the DoT path now matches only the DoT instance). With `ENABLE_DNS_BLOCKLIST=true`, the compiled unbound blocklist is `include:`d so LAN clients get the same filtering. IPv4 only (`do-ip6: no`). Supersedes the `EXTRA_INPUT_PORTS` escape hatch (see Removed). New `tests/recursive_dns.bats` (19 tests) in the CI legacy bats suite.
- **`TAILSCALE_NO_LOGS_NO_SUPPORT` and `NETBIRD_PQ_MLKEM` / `NETBIRD_PQ_MLKEM_STRICT` (mesh privacy and post-quantum toggles)**: `tailscaled` now starts with `--no-logs-no-support` by default (verified at the pinned v1.106.6: the flag lives on the `tailscaled` daemon, it was removed from `tailscale up`): the client uploads no debug logs to `log.tailscale.com` and technical support is disclaimed; `false` restores the upstream default. The experimental NetBird ML-KEM exchange (`--enable-pq-mlkem`, `--pq-mlkem-strict`, verified at the pinned v0.85.1) is exposed as first-class validated booleans instead of raw `NETBIRD_FLAGS`; strict without ML-KEM is ignored with a WARN (upstream applies strict only while ML-KEM is enabled). README documents the telemetry posture of both meshes: Tailscale's coordination server still processes tailnet metadata (identity, IPs, connection graph), while the NetBird client ships no client-side telemetry and self-hosted anonymous metrics are disabled on the management service (`--disable-anonymous-metrics=true`).

### Removed
- **`EXTRA_INPUT_PORTS`**: generic escape hatch for extra firewall INPUT ports, superseded by the dedicated recursive resolver port handling (`RECURSIVE_DNS_PORT` + `ALLOW_EXTERNAL_RECURSIVE_ACCESS`, same firewall posture as `PROXY_PORT`). Never shipped in a tagged release (only in [Unreleased] and the `latest` image), so no migration is needed: the variable is now simply ignored. The `Test Group 10` firewall tests covering it were replaced by `tests/recursive_dns.bats`.

### Security
- **NetBird pinned version 0.81.3 → 0.84.0**: the 0.81.3 client binary was built with Go 1.26.7, whose standard library is affected by CVE-2026-111943, CVE-2026-78667, CVE-2026-78669 and CVE-2026-97031 (fixed in go1.26.9 / go1.26.10; 0.84.0 is built with go1.26.10). SHA256 build args updated for amd64/arm64/arm from the official `netbird_0.84.0_checksums.txt` release asset. The 0.84.0 CLI reorganization was checked against the v0.84.0 source: `netbird up --foreground-mode` still exists and `up` still reads `NB_SETUP_KEY` / `NB_MANAGEMENT_URL`, so the container invocation is unchanged. The remaining image scanner findings (`golang.org/x/net` on both binaries, `google.golang.org/grpc` on NetBird) track dependencies that upstream has not bumped in any released version yet; they will be cleared by the next re-pinning when upstream ships them.
- **Tailscale pinned version 1.104.7 → 1.106.4** (latest stable channel): the 1.104.7 binary ships `golang.org/x/net` v0.60.0, affected by CVE-2026-78661; the v1.106.4 tag `go.mod` ships x/net v0.62.0, clearing the two remaining Tailscale image-scanner findings. SHA256 build args updated for amd64/arm64/arm from the official `tailscale_<version>_<arch>.tgz.sha256` endpoints. README troubleshooting pointer updated.
- **NetBird pinned version 0.84.0 → 0.84.1** (latest upstream release): management-side patch only; client invocation re-verified against the v0.84.1 source (`netbird up --foreground-mode` still exists in `client/cmd/up.go`, and `up` still reads `NB_SETUP_KEY` / `NB_MANAGEMENT_URL` via `client/cmd/root.go` `PersistentPreRunE` → `SetFlagsFromEnvVars`). SHA256 build args updated for amd64/arm64/armv6 from the official release asset fingerprints. Upstream still pins `google.golang.org/grpc` v1.80.0 and `golang.org/x/net` v0.58.0 at the v0.84.1 tag, so the five NetBird scanner findings remain; re-pin at the next release that ships grpc >= 1.83.x and x/net >= 0.62.0.
- **Base image `alpine:3.24` → `alpine:3.25`** (Alpine 3.25.0 released 2026-12-03): all three build stages move to the new stable branch. A fresh build ships current `busybox`/`openssl`/`musl` packages, clearing the base-image findings of the previously published image (busybox 1.37.0-r31 / openssl 3.5.9-r0: CVE-2026-140044, CVE-2026-107494, CVE-2026-124709). Tailscale (1.106.4) and NetBird (0.84.1) stay at their latest stable pins: upstream has released nothing newer as of 2026-12-05 (only the NetBird v0.85.0 canary prerelease).
- **NetBird pinned version 0.84.1 → 0.85.0** (latest upstream release, 2026-12-07): the client now links `google.golang.org/grpc` v1.85.0 (clears CVE-2026-84304, CVE-2026-84445 and GHSA-hrxh-6v49-42gf; upstream fix for the client staying disconnected from Signal after a network outage longer than 30 minutes), `golang.org/x/net` v0.60.0 (clears CVE-2026-78669) and no longer links `pion/dtls/v2` (the TURN probe moved to `pion/turn/v4`, clearing the four dtls v2 findings). Expected scanner findings: 13 → 5 NetBird Go findings (`pion/dtls/v3` still v3.0.9 and `x/net` still < 0.62.0 for CVE-2026-78661, both verified at the v0.85.0 tag) plus one new advisory on `klauspost/compress` v1.18.7 (CVE-2026-116591, fixed in 1.20.2, not shipped by any NetBird release: still v1.18.7 on netbird main). `.trivyignore` updated accordingly: 4 IDs removed, 2 added - CVE-2026-116591 (no upstream fix) and the dated Alpine entry CVE-2026-129515 on `unbound` 1.26.2-r0 (fixed in 3.25-main 1.26.3-r0, not yet propagated to the package CDN at build time on 2026-12-12; drop it once a rebuild picks up 1.26.3-r0). The release also ships the native, opt-in post-quantum **ML-KEM key exchange** (`netbird up --enable-pq-mlkem`, replacing the deprecated Rosenpass) and client security fixes (userspace WireGuard packet sealing for the wrong peer, routed IP fragments bypassing peer ACLs, IPv6 default deny, STUN response crash). Client invocation re-verified against the v0.85.0 source: `netbird up --foreground-mode` still exists in `client/cmd/up.go` and `up` still reads `NB_SETUP_KEY` / `NB_MANAGEMENT_URL` via `client/cmd/root.go` `PersistentPreRunE` → `SetFlagsFromEnvVars`. SHA256 build args updated for amd64/arm64/armv6 from the official release page fingerprints.
- **NetBird pinned version 0.85.0 → 0.85.1** (patch upstream, 2026-12-11): client fixes (pty-req window size checked before slicing, preshared key preserved when the kernel backend clears a peer endpoint, idle lazy peers installed with the configured preshared key, ML-KEM toggles in the desktop settings) plus management fixes (legacy resource policy handling removed, ephemeral peer cleanup on its own context); no CVE addressed upstream. `go.mod` is identical between the v0.85.0 and v0.85.1 tags (grpc v1.85.0, x/net v0.60.0, pion/dtls/v3 v3.0.9, klauspost/compress v1.18.7), so the expected trivy findings and the .trivyignore exemptions are unchanged (comments updated to the new pin). Tailscale stays at 1.106.5, still the latest stable upstream as of 2026-12-14.
- **Tailscale pinned version 1.106.4 → 1.106.5** (latest stable channel, released 2026-12-11): patch release; the v1.106.5 tag `go.mod` still ships `golang.org/x/net` v0.62.0, so the CVE-2026-78661 findings stay cleared (no dependency change on top of 1.106.4). SHA256 build args updated for amd64/arm64/arm from the official `tailscale_<version>_<arch>.tgz.sha256` endpoints. README post-quantum section and troubleshooting pointer updated to the new pin.
- **Tailscale pinned version 1.106.5 → 1.106.6** (latest stable channel, released 2026-12-15): patch release fixing a MagicSock error reported on IPv4-only networks. The v1.106.6 tag `go.mod` still ships `golang.org/x/net` v0.62.0, so the CVE-2026-78661 findings stay cleared (no dependency change on top of 1.106.5), and `--no-logs-no-support` still lives on the `tailscaled` daemon (re-verified at the v1.106.6 tag, `cmd/tailscaled/tailscaled.go` `flag.BoolVar`). SHA256 build args updated for amd64/arm64/arm from the official `tailscale_<version>_<arch>.tgz.sha256` endpoints. README post-quantum section and troubleshooting pointer updated to the new pin.

## [3.2.0] - 2026-11-29

### Added
- **Per-blocklist rule counts in the logs**: each list is now logged individually at compile time with its source URL and extracted rule count (`rules loaded from the list`, `list=<url>`, `rules=<n>`), plus the total deduplicated count (`blocklist compiled`, with `rules_extracted` and `duplicates_and_filters`). The download step records the source URL of each cached list (`list_<n>.url`) so the compile logs can name each list.
- **Documentation**: step-by-step connection procedures for Tailscale and NetBird added to the README integration sections — auth key / setup key creation (reusable, expiration), environment variables, container start, verification commands (`tailscale status`, `netbird status`, `BackendState`), and troubleshooting (invalid/expired key, socket wait window, persisted identity).

### Fixed
- **`openvpn.sh` died at startup before ever launching OpenVPN** (`config=/dev/shm/vpn.resolved.XXXXXX: No such file or directory`, exit 127): the `DNS_FROM_VPN` block (PR #24) had been inserted in the middle of the final `log_json` call, leaving `"config=…"`/`"dir=…"` as orphan command fragments. The corruption is syntactically valid — invisible to `bash -n` and shellcheck — so at runtime bash executed the fragment as a command path and `set -euo pipefail` killed the script before `exec openvpn`. The tunnel never came up and the supervisor looped on restarts. The block now runs before the restored `log_json` call; the new `tests/openvpn.bats` (9 tests) runs the script end-to-end with a stubbed `openvpn` and fails 8/9 on the corrupted version. Also added `tests/dns_from_vpn.bats` (25 tests, PR #24) to the CI bats suite, where it had been left out.
- **`dnsmasq` blocklist format (`local=/domain.com/`, e.g. HaGeZi `dnsmasq` lists) extracted zero rules**: the parser only handled `hosts`, adblock `||domain^` and raw domain lines, so a `DNS_BLOCKLIST_URLS` entry pointing at a dnsmasq-format list was silently unapplied. The format is now parsed, and a list that still extracts zero rules (unrecognized format) logs a `WARN` instead of being silently ignored.

### Changed
- **Tailscale pinned version 1.102.5 → 1.104.7** (latest stable channel): SHA256 build args updated for amd64/arm64/arm from the official `tailscale_<version>_<arch>.tgz.sha256` endpoints. Addresses slow `tailscaled` socket startup observed with 1.102.5 (`tailscale daemon socket not ready after wait window` WARN at container start).

## [3.1.0] - 2026-11-07

### Added
- **ARM32v7 support** (roadmap "ARM32v7 support"): the multi-arch image now includes `linux/arm/v7` for older Raspberry Pi models (Pi 2/3/4 running a 32-bit OS)
  - CI builds and publishes all three platforms; `make build-multiarch` and the README build examples updated (incl. `armv6l`/`armv7l` → `arm` mapping for local builds)
  - Tailscale `arm` archive (SHA256-verified) — same fail-closed pinning pattern as amd64/arm64
  - NetBird publishes no `arm` asset for the main binary: the `linux_armv6` archive (GOARM=6) is selected instead — GOARM=6 binaries run natively on armv7 CPUs (SHA256-verified, same pattern)
  - An unsupported `TARGETARCH` still aborts the build with the exact remediation; guarded by `tests/security_regression.bats`
- **Read-only root filesystem** (roadmap "Read-only filesystem"): the container runs with an immutable root filesystem — `read_only: true` + targeted tmpfs mounts in docker-compose, or `docker run --read-only --tmpfs /run --tmpfs /var/tmp --tmpfs /var/log`
  - All runtime-generated configs moved out of `/etc` into the `/run` tmpfs: dnsmasq (`/run/dnsmasq.conf`), unbound (`/run/unbound/unbound.conf`), the tinyproxy auth config (`/run/tinyproxy/`); the Privoxy runtime config is a copy of the image config adapted in `/run/privoxy.config` (new `PRIVOXY_SOURCE_CONF`, default `/etc/privoxy/privoxy.config`) — `/etc` is never written at runtime
  - Fail-closed startup probe: if `/run` or `/tmp` is not writable (read-only rootfs without tmpfs mounts), the container exits immediately with the exact remediation instead of failing later with cryptic `EROFS` errors; unwritable `/var/tmp`/`/var/log` log a warning
  - `setup_proxy_routing` `rt_tables` registration is best-effort (routing commands already use the numeric table `100` — behavior unchanged on a read-only rootfs)
  - Build-time permission normalization of `/etc/privoxy` (directory `0755`, config files and `templates/` error pages `0644`, explicit `templdir`): the Alpine `privoxy` package ships `0770 root:root`, which breaks Privoxy after its privilege drop — the old runtime `chmod a+rx /etc/privoxy` masked it on writable root filesystems but cannot run against a read-only `/etc`
  - Optional features under read-only mode documented (NetBird: tmpfs on `/etc/netbird`; DNSSEC: `unbound-anchor` volume on `/var/lib/unbound`); covered by `tests/security_regression.bats` (runtime paths outside `/etc`, Privoxy source config never edited, idempotent regeneration, Dockerfile permission guard)
- **Follow the VPN provider's DNS** (`DNS_FROM_VPN`, default `false`): once the tunnel is healthy, dnsmasq switches to the DNS provided by the VPN provider instead of `DNS_SERVER_1`/`DNS_SERVER_2` — restores the geo-consistency of the tunnel (a third-party resolver can break it even when queries go through the tunnel)
  - OpenVPN: `dhcp-option DNS` pushed options captured by a new `--up`/`--route-up` hook (`scripts/vpn-dns-up.sh`, `--script-security 2` enabled only for that hook); WireGuard: `DNS = ...` line of `wg0.conf`
  - Pushed servers are validated, deduplicated and capped at 8 in `VPN_PUSHED_DNS_FILE` (default `/run/vpn-pushed-dns`), emptied at every VPN (re)start so a previous connection's DNS is never reused; the target file is pre-created `vpn:vpn` mode 664 so the post-privilege-drop `--route-up` hook stays able to write it (SIGUSR1 + `--persist-tun` reconnections replay `route-up`, not `up`)
  - The supervisor applies them via `apply_vpn_pushed_dns` (idempotent: dnsmasq restarted only on an actual upstream change); `DNS_SERVER_1`/`DNS_SERVER_2` remain the bootstrap upstreams (remote resolution before the tunnel) and the fallback when nothing is pushed
  - `DNS_FROM_VPN=true` combined with `ENABLE_DOT=true` is rejected by `validate_environment` (fail-closed): DoT to a third party would override the pushed DNS
  - Covered by `tests/dns_from_vpn.bats` (25 tests: defaults, validation, switching, idempotence, hostile input, hook, WireGuard parsing); documented in the README
- **LAN metrics scraping (explicit opt-in)** (`METRICS_BIND`, default `127.0.0.1`): bind the `/metrics` endpoint outside the container loopback (e.g. `0.0.0.0` for a remote Prometheus). The container firewall opens the matching INPUT rule only when the bind is not loopback, and a warning is logged at startup
  - Access modes documented in the README "Prometheus Metrics" section: `docker exec` (default), Docker host via `127.0.0.1:9100:9100` port mapping, LAN via `METRICS_BIND=0.0.0.0` + published port
- **NetBird integration** (`ENABLE_NETBIRD`, default `false`): optional [NetBird](https://netbird.io) mesh VPN client alongside Tailscale — open-source and self-hostable alternative
  - `netbird` binary (v0.81.3, SHA256-verified) installed via a dedicated Docker stage, same pattern as the Tailscale binaries
  - Configuration via environment / docker-compose: `NETBIRD_SETUP_KEY`, `NETBIRD_MANAGEMENT_URL` (self-hosted), `NETBIRD_FLAGS`, `NETBIRD_DATA_DIR`
  - Setup key passed to the client via its environment (`NB_SETUP_KEY`), never on the command line (not visible in `ps`)
  - Client started in foreground mode and supervised like the other services: deferred start until the tunnel is healthy, idempotent restarts, full restart if the process dies
  - Kill switch extended: forwarding between the NetBird interface (`wt+`) and the VPN tunnel (`tun+`/`tap+`/`wg+`) allowed in IPv4 and IPv6
  - `/var/lib/netbird` volume for persistent peer identity; docs and docker-compose examples updated (Tailscale and NetBird can run simultaneously, with a supervisor warning)
- **Local DNS bypass** (`DNS_BYPASS_VPN`, default `false`): pins the upstream DNS servers outside the VPN tunnel so a **local** resolver (box DNS, LAN Pi-hole) stays reachable through the physical network
  - Works in plain mode (`DNS_SERVER_1`/`DNS_SERVER_2`, ports 53 UDP+TCP) and in DoT/DoH mode (resolved server IPs, ports 853/443 per `DOT_FORWARD_ADDRS_FILE`)
  - Idempotent firewall ACCEPT rules by destination, re-applied on every kill-switch rebuild, unbound restart and DoT IP refresh
  - Host routes via the physical gateway (`ip route replace`) so `redirect-gateway` (OpenVPN) or the `0.0.0.0/1`+`128.0.0.0/1` routes (WireGuard) don't swallow DNS traffic into the tunnel; re-asserted after every tunnel (re)connection
  - Security trade-off documented in the README: queries leave through the local network and keep working when the tunnel is down — only enable for local resolvers

### Fixed
- **Metrics endpoint ignored `METRICS_PORT`**: the listener (socat/nc) and the firewall loopback rules hard-coded `9100`; `METRICS_PORT` is now honored by the listener, the IPv4/IPv6 loopback OUTPUT rules, and validated (`validate_port`/`validate_ip`) like the other variables
- **socat log noise on every metrics scrape**: the generated handler answered without consuming the client's HTTP request, so socat closed the socket with unread data and logged `read(...): Connection reset by peer` on each scrape; the handler now drains the request before answering, and socat runs with a 30 s inactivity timeout so stalled clients can't pile up forked handlers

### Changed
- **Default runtime config paths** (read-only filesystem support): `DNSMASQ_CONF` `/etc/dnsmasq.conf` → `/run/dnsmasq.conf`, `UNBOUND_CONF` `/etc/unbound/unbound.conf` → `/run/unbound/unbound.conf`, `PRIVOXY_CONF` `/etc/privoxy/privoxy.config` → `/run/privoxy.config`, tinyproxy auth config `/etc/tinyproxy/` → `/run/tinyproxy/`. Overriding these variables keeps working as before; one-liners that read the old paths (monitoring, `docker exec`) must use the new ones
- **Repository restructure** (no functional changes): runtime scripts moved to `scripts/` (`start.sh`, `openvpn.sh`, `healthcheck.sh`, `vpn-selector.sh`), Privoxy configuration to `config/privoxy/` (`privoxy.config`, `default.action`, `default.filter`, `user.action`, `user.filter`), test helper to `tests/parse_tests.sh`, and documentation to `docs/` (`CI_LINT_TESTS.md`, `SECURITY_REVIEW.md`)
  - Moved files are byte-identical; only path references were updated (Dockerfile, Makefile, CI workflow, bats tests, README)
  - Destination paths inside the container are unchanged (`/start.sh`, `/usr/local/bin/*.sh`, `/usr/local/lib/*.sh`, `/etc/privoxy/`) — no impact on the published image behaviour

---

## [3.0.0] - 2026-10-07

### Added
- **WireGuard support** (`VPN_TYPE=wireguard`):
  - New `lib/wireguard.sh`: robust config parsing (`Key = value` and `Key=value`), `PresharedKey`, `PersistentKeepalive` (25 s default behind NAT), routes `0.0.0.0/1` + `128.0.0.0/1`
  - Handshake-based tunnel probe (fails if the last handshake is older than 180 s)
  - Healthcheck accepts the `wg0` interface; fallback to `wireguard-go` when the kernel module is absent
  - IPv6 endpoints (`[host]:port`) supported, including literal addresses
- **DNS Blocklist** (optional feature):
  - New environment variables: `ENABLE_DNS_BLOCKLIST`, `DNS_BLOCKLIST_URLS`, `DNS_BLOCKLIST_REFRESH_INTERVAL`, `DNS_BLOCKLIST_MIN_AGE`, `DNS_BLOCKLIST_ALLOWLIST`
  - Download and compile DNS blocklists from multiple sources (hosts, adblock, raw formats)
  - Integration with dnsmasq and unbound with automatic reload
  - Cache management with configurable TTL and refresh interval
  - Fallback mechanism when blocklist download fails
- **Public IP leak detection**:
  - Real public IP captured at bootstrap; the tunnel check fails with `LEAK DETECTED` if the egress IP equals the real IP
  - `COLLECT_REAL_IP=false` (default) disables the collection
- **CI pipeline** (`.github/workflows/docker-publish.yml`): syntax, shellcheck, parser and security tests run before publishing
- **Security regression test suite**: `tests/security_regression.bats`, `tests/firewall.bats`, `tests/dot.bats`, `parse_tests.sh`

### Security
- **Early lockdown**: DROP-all firewall applied in the first second of supervision; the DNS/bootstrap exceptions (tcp/443) are removed as soon as the full kill switch is in place
- **Fail-closed firewall**:
  - Per-remote `OUTPUT` rules (`-o <iface> -d <ip>`) derived from the OpenVPN config instead of a port-based rule (previously `tcp/443` VPN leaked all HTTPS outside the tunnel)
  - WireGuard rules target the real `Endpoint` IP/port instead of hard-coded `51820`
  - All remote IPs (IPv4 + IPv6, OpenVPN + WireGuard) resolved during bootstrap before lockdown; no port-based fallback remains; startup fails if no rule can be applied
  - After 5 consecutive firewall failures the container exits (code 1) so Docker restarts a full bootstrap
- **Strict DoT mode**: no `ACCEPT` to `DNS_SERVER:53` when DoT is enabled; DNS/DoT upstream traffic only allowed through the tunnel after lockdown; idempotent port 853 rules
- **IPv6 fail-closed**: container refuses to start when IPv6 is enabled but `ip6tables` is unusable; faithful `ip6tables` return codes
- **Supervisor hardening**:
  - PID `0`/empty guard (`kill 0` previously killed the whole process group)
  - `set -e` removed from sourced libraries; critical operations checked explicitly
  - `stop_stack()` cleanup before every retry, no orphaned services
  - Interruptible waits (`sleep_wait`) so `SIGTERM` cleanup runs immediately instead of after up to 40 s
  - Fail-closed startup: services do not start if the firewall or a dependency failed
- **Proxy hardening**: Privoxy runs unprivileged and cannot egress to private networks; the container refuses to start an unauthenticated externally reachable proxy
- **Secrets handling**: Tailscale authkey passed via file (removed after `up`) instead of `--authkey` on the command line; proxy credentials removed from the internal proxy URL; no `bash -c` interpolation of environment values
- **Strict environment validation**: invalid configuration fails startup with an explicit error instead of being silently ignored
- **Tailscale binary pinned** with SHA256 verification (S6)
- Removed the no-op `DROP_CAPS` implementation and the `python3` dependency

### Fixed
- **Supervisor reliability**:
  - Metrics, DoT refresh and blocklist refresh start exactly once even when the first DNS iteration fails (previously disabled for life)
  - Blocklist refresh no longer restarts the whole stack daily (stale dnsmasq PID)
  - Monotonic restart counter; metrics handler reads the configured `METRICS_DIR`
  - Grace period capped at 15 min, backoff capped at 60 s
- **Healthcheck**: honest probe via `PROXY_TEST_URL` (a Privoxy error page no longer counts as healthy); `HEALTHCHECK --timeout` raised from 5 s to 20 s
- **Logging**: `log_json` writes to stderr with escaped messages (no longer pollutes command substitution, produces valid JSON)
- **OpenVPN config parsing**: multi-remote, `<connection>` blocks with per-block and global inheritance, `proto`/`port`/`rport` normalization (`udp4`/`tcp-client` → `udp`/`tcp`), CRLF and UTF-8 BOM handling; bounded `nslookup` fallback with correct busybox/classic output handling
- **DoT validation**: `bind-tools` added to the image so the check queries unbound on port 5053 instead of dnsmasq on port 53
- **WireGuard**: idempotent endpoint host route so reconnects work
- **tinyproxy**: `BasicAuth` credentials validated against the supported character set (invalid credentials fail fast instead of a crash loop)
- **DNS blocklist**: raw lists no longer concatenate domains onto one line

### Changed
- **Authenticated proxy** (`PROXY_AUTH=true`): nginx replaced by tinyproxy (nginx cannot handle `CONNECT`/407 proxy auth); credentials limited to `[A-Za-z0-9._-]`
- `COLLECT_REAL_IP` defaults to `false` (the bootstrap tcp/443 exception only targets `1.1.1.1` and is reserved for blocklist downloads)
- Documentation updated (README, docker-compose profiles: DEFAULT and STRICT-FILTERING)

---

## [2.1.0] - 2026-08-20

### Fixed
- **Unbound stability**: preloading of all resolver IPs, DNSSEC startup fixes, `control-enable`, unbound log with correct ownership
- Stabilization and healthcheck delays retuned in `start.sh` and `healthcheck.sh`
- Privoxy configuration cleanup

### Changed
- Reduced default logging noise

---

## [2.0.0] - 2026-08-09

### Code Quality Improvements

#### Architecture and Organization
- **Created a common functions library** (`lib/common.sh`):
  - Extracted duplicated functions (`find_vpn_interface`, `vpn_tunnel_ready`, etc.)
  - Centralized logging, validation, network, and DNS functions
  - Significantly reduced code duplication between `start.sh` and `healthcheck.sh`

#### Improved Scripts

**start.sh (v2.0.0):**
- **Modular structure**: Clear separation into sections (initialization, firewall, DNS, proxy, Tailscale, monitoring)
- **PID management**: Used an associative array `SERVICE_PIDS` for cleaner tracking
- **Environment validation**: Added validation functions for environment variables
- **Better error handling**: Consistent use of `set -euo pipefail`
- **Improved documentation**: More detailed and structured comments
- **Reusable functions**: Extracted common functions into `lib/common.sh`
- **Structured logging**: Improved JSON format with proper escaping of special characters

**healthcheck.sh (v2.0.0):**
- **Use of common library**: Imported `lib/common.sh` to avoid duplication
- **Modular functions**: Separated checks into distinct functions
- **Better readability**: More structured and commented code
- **Error handling**: More informative error messages

**openvpn.sh (v2.0.0):**
- **Prerequisite validation**: Checked for the existence of files and commands
- **Improved logging**: Used the common library for logging
- **Documentation**: Added comments and metadata

#### Improved Dockerfile
- **Base update**: Switched to `alpine:3.23` (2026-compatible)
- **Enriched metadata**: Added OpenContainers labels
- **Optimization**: Better layer organization
- **Documentation**: More detailed comments

#### Improved docker-compose.yml
- **Organization**: Better structuring of sections
- **Documentation**: Clearer and more complete comments
- **Default variables**: Updated and documented default values

#### Privoxy Configuration
- **privoxy.config**: More comprehensive configuration with advanced security options
- **user.action**: Improved documentation and clearer examples

#### New Files
- **Makefile**: Added useful commands for building, testing, and management
- **.shellcheckrc**: Configuration for shellcheck with justified exclusions
- **.dockerignore**: Comprehensive list of files to exclude
- **CHANGELOG.md**: This file

#### Maintainability Improvements
- **Naming conventions**: More consistent variable and function names
- **Input validation**: Type checking (boolean, number, IP, port)
- **Error handling**: More informative and structured error messages
- **Documentation**: More detailed comments for complex functions
- **Modularity**: Code separation into logical modules

#### 2026 Compatibility
- **Alpine 3.23**: Docker base updated to a version supported in 2026
- **Default DNS**: AdGuard DNS (94.140.14.14, 94.140.15.15) remains valid
- **Tailscale**: Support for recent versions (1.80.3+)
- **Applications**: OpenVPN, Privoxy, dnsmasq, Unbound — all 2026-compatible

### Bug Fixes
- **Code duplication**: Removed duplicated `find_vpn_interface`
- **Style inconsistencies**: Normalized quotes and indentation
- **Error handling**: Better handling of failure cases

### Performance
- **Size reduction**: Better Dockerfile organization for caching
- **Faster startup**: Optimized order of operations

---

## [1.0.0] - 2026-03-06

### Initial Release
- Created the `openvpn_client_proxy` project
- Basic implementation of the Docker container
- Initial configuration of OpenVPN, Privoxy, and dnsmasq
- Implemented kill switch and DNS leak protection
- Optional integration of Tailscale

---

[Unreleased]: https://github.com/titidnh/openvpn_client_proxy/compare/v3.3.0...HEAD
[3.3.0]: https://github.com/titidnh/openvpn_client_proxy/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/titidnh/openvpn_client_proxy/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/titidnh/openvpn_client_proxy/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/titidnh/openvpn_client_proxy/compare/v2.1.0...v3.0.0
[2.1.0]: https://github.com/titidnh/openvpn_client_proxy/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/titidnh/openvpn_client_proxy/compare/v1.0.0...v2.0.0


