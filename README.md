# OpenVPN / WireGuard Client Proxy

> **Lightweight Docker container** running an OpenVPN or WireGuard client, an HTTP proxy ([Privoxy](https://www.privoxy.org/)), and a local DNS resolver ([dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html)) — featuring a network **kill switch**, **DNS leak protection**, **optional proxy authentication**, and optional **Tailscale**/**NetBird** integration.

---

## Table of Contents

- [Features](#features)
- [Architecture Overview](#architecture-overview)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Configuration Files](#configuration-files)
  - [vpn.conf — OpenVPN Configuration](#vpnconf--openvpn-configuration)
  - [vpn.auth — Credentials File](#vpnauth--credentials-file)
  - [dnsmasq.conf — DNS Resolver](#dnsmasqconf--dns-resolver)
  - [privoxy.config — HTTP Proxy](#privoxyconfig--http-proxy)
- [Environment Variables](#environment-variables)
- [Network Kill Switch](#network-kill-switch)
- [DNS Leak Protection](#dns-leak-protection)
- [DNS-over-TLS (Optional)](#dns-over-tls-optional)
- [DNS Blocklist (Optional)](#dns-blocklist-optional)
- [Split DNS (Optional)](#split-dns-optional)
- [Recursive DNS Resolver (Optional)](#recursive-dns-resolver-optional)
- [Prometheus Metrics (Optional)](#prometheus-metrics-optional)
- [Structured JSON Logs](#structured-json-logs)
- [Capability Drop (Optional)](#capability-drop-optional)
- [Read-only Filesystem (Hardening)](#read-only-filesystem-hardening)
- [Proxy Authentication (Optional)](#proxy-authentication-optional)
- [Supervision & Auto-Restart](#supervision--auto-restart)
- [Healthcheck](#healthcheck)
- [Tailscale Integration (Optional)](#tailscale-integration-optional)
- [NetBird Integration (Optional)](#netbird-integration-optional)
- [Docker Compose Examples](#docker-compose-examples)
- [Build](#build)
- [Using the Proxy](#using-the-proxy)
- [Firewall & Network Access Control](#firewall--network-access-control)
- [Troubleshooting](#troubleshooting)
- [Project File Reference](#project-file-reference)
- [Roadmap](#roadmap)
- [License](#license)

---

## Features

| Feature | Description |
|---|---|
| 🔒 **VPN Kill Switch** | iptables DROP policy by default — all traffic is blocked if the tunnel drops |
| 🛡️ **DNS Leak Protection** | All DNS queries are forced through local `dnsmasq` — no external resolver bypass possible |
| 🔁 **Auto-Reconnect** | Built-in supervisor with exponential backoff (5s → 60s cap) restarts services on failure |
| 🌐 **HTTP Proxy** | Privoxy on port `PROXY_PORT` (default: `3128`) — usable by any app or container that supports HTTP proxies |
| 🔑 **Optional Proxy Auth** | Set `PROXY_USER` + `PROXY_PASS` to require HTTP Basic Auth on the proxy (tinyproxy fronts Privoxy) |
| 🧹 **Ad/Content Filtering** | DNS-level filtering via upstream resolver — configurable with `DNS_SERVER_1` / `DNS_SERVER_2` (default: AdGuard, ads only) |
| 🐳 **Multi-arch** | Docker image published for `linux/amd64`, `linux/arm64` and `linux/arm/v7` (ARM32v7 — older Raspberry Pi models) |
| 🔗 **Tailscale Exit Node** | Optional — route your entire Tailscale network through the VPN tunnel |
| 🔗 **NetBird Integration** | Optional — join a [NetBird](https://netbird.io) network (open-source, self-hostable Tailscale alternative) and route it through the VPN tunnel |
| 📦 **Minimal Image** | Based on `alpine:3.25` — minimal footprint, multi-stage build isolates the Tailscale and NetBird binaries |
| 🔐 **DNS-over-TLS** | Optional — all DNS queries encrypted via `unbound` → DoT upstream (port 853). Blocks plain DNS port 53 leaks when enabled. |
| 🔒 **DNSSEC Validation** | Optional (`ENABLE_DNSSEC=true`) — strict DNSSEC validation via unbound with auto-managed root trust anchor |
| 📌 **DoT Cert Pinning** | Mount a custom CA bundle (`DOT_TLS_CERT_BUNDLE`) to restrict which TLS certificates are accepted for DoT connections |
| 🌍 **DoH Support** | Use `https://` prefix in `DOT_DNS_SERVERS` to forward to a DNS-over-HTTPS upstream |
| 🔀 **Split DNS** | Route specific domains to an internal resolver (`DNS_SPLIT="corp.local=10.0.0.53"`). Works in both plain and DoT modes. |
| 🌐 **Recursive DNS Resolver** | Optional (`ENABLE_DNS_RECURSIVE=true`) — a dedicated `unbound` instance resolving straight from the DNS root servers with strict DNSSEC validation (RFC 5011), exposed on `RECURSIVE_DNS_PORT` (default 5335) for blocky or any LAN resolver. Refuse-by-default ACL: no open resolver. |
| 🔄 **Dynamic DoT IP Refresh** | Periodically re-resolves DoT server hostnames and updates iptables rules atomically (zero connectivity interruption) |
| 📊 **Prometheus Metrics** | Optional (`ENABLE_METRICS=true`) — exposes a `/metrics` endpoint (default `127.0.0.1:9100`, configurable via `METRICS_PORT`/`METRICS_BIND`) with VPN status, restart count, DoT state, and uptime |
| 🛡️ **Capability Drop** | Done at the container level with `cap_drop` / `cap_add` (see [Capability Drop](#capability-drop-optional)). The old `DROP_CAPS` variable is deprecated and has no effect. |
| 🧊 **Read-only Filesystem** | Runs with an immutable root filesystem (`read_only: true` + tmpfs mounts): all runtime configs are generated in `/run`, `/etc` is never written (see [Read-only Filesystem](#read-only-filesystem-hardening)) |
| 📋 **Structured JSON Logs** | All log output is JSON (`{"ts":"...","level":"INFO","component":"...","msg":"..."}`), ready for Loki/Splunk/any log aggregator |

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                       Docker Container                          │
│                                                                 │
│  ┌──────────┐  ┌─────────┐  ┌──────────┐  ┌─────────────────┐   │
│  │ dnsmasq  │  │ unbound │  │ Privoxy  │  │    OpenVPN      │   │
│  │  :53     │→ │  :5053  │  │  :3128   │  │  (tun0 / tap0)  │   │
│  └──────────┘  └────┬────┘  └────┬─────┘  └───────┬─────────┘   │
│  (DoT mode only)    │TLS:853     │                │             │
│                     │            │                │             │
│  ┌──────────────────┴────────────┴────────────────┘             │
│  │               iptables / ip6tables                           │
│  │     DROP default — DNS :53 leak blocked if DoT active        │
│  └───────────────────────────┬──────────────────────────────────│
│                               │ VPN Tunnel                      │
│  ┌─────────────────────────── │ ──────────────────────────────┐ │
│  │ Supervisor (start.sh)      │                               │ │
│  │  • JSON structured logs    │  • Prometheus metrics :9100   │ │
│  │  • Dynamic DoT IP refresh  │  • Tailscale/NetBird (option) │ │
│  └────────────────────────────┴───────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
                              │ VPN Tunnel
                              ▼
                        VPN Server (remote)
                              │
                              ▼
                           Internet
```

- **dnsmasq** listens on `127.0.0.1:53` and forwards queries either directly to `DNS_SERVER_1` / `DNS_SERVER_2` (plain DNS mode) or to `unbound` on `127.0.0.1:5053` (DoT mode). Default upstream: AdGuard `94.140.14.14` / `94.140.15.15`. No process inside or outside the container can reach another resolver.
- **Privoxy** listens on `0.0.0.0:3128` and routes all HTTP/HTTPS traffic through the VPN tunnel.
- **iptables** enforces a DROP-everything-by-default policy. Only traffic going out via `tun+` / `tap+` interfaces is allowed.
- **start.sh** is the entrypoint supervisor — it starts all services, watches them every 10 seconds, and restarts on failure. It also runs optional services: `socat` metrics endpoint on `:9100` and the dynamic DoT IP refresh loop.

---

## Prerequisites

- Docker Engine ≥ 20.10 (or Docker Desktop)
- A valid OpenVPN configuration file (`.ovpn` or `.conf`)
- The host kernel must have the `tun` module loaded: `modprobe tun`
- `NET_ADMIN` capability and access to `/dev/net/tun`
- `socat` is bundled in the image — no host-side installation needed

---

## Quick Start

### 1. Prepare your VPN directory

Create a local directory (e.g. `./vpn/`) and place your files inside:

```
./vpn/
├── vpn.conf        ← required: your OpenVPN config (rename .ovpn → vpn.conf)
└── vpn.auth        ← optional: credentials file (username + password, one per line)
```

> See the [vpn.conf example](#vpnconf--openvpn-configuration) and [vpn.auth example](#vpnauth--credentials-file) below.

### 2. Run the container

```sh
docker run \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun \
  --rm \
  --memory 128MB \
  -v ./vpn:/vpn:ro \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

### 3. Test the proxy

```sh
curl --proxy http://127.0.0.1:3128 https://api.ipify.org
```

The returned IP should be your VPN's exit IP — not your real one.

---

## Configuration Files

### `vpn.conf` — OpenVPN Configuration

Rename your provider's `.ovpn` file to `vpn.conf` and place it in the `/vpn` mount directory.

The entrypoint reads `remote`, `proto`, and port directly from this file to configure the iptables kill switch correctly.

**Minimal example (UDP, password auth):**

```ini
client
dev tun
proto udp

remote vpn.example.com 1194

resolv-retry infinite
nobind

persist-key
persist-tun

ca   ca.crt
cert client.crt
key  client.key

auth-user-pass vpn.auth

verb 3
```

**Example with inline certificates (single-file config, no extra files needed):**

```ini
client
dev tun
proto tcp

remote vpn.example.com 443

resolv-retry infinite
nobind

persist-key
persist-tun

remote-cert-tls server
cipher AES-256-GCM
auth SHA256

auth-user-pass vpn.auth

verb 3

<ca>
-----BEGIN CERTIFICATE-----
MIIBxxx...
-----END CERTIFICATE-----
</ca>

<cert>
-----BEGIN CERTIFICATE-----
MIIBxxx...
-----END CERTIFICATE-----
</cert>

<key>
-----BEGIN PRIVATE KEY-----
MIIBxxx...
-----END PRIVATE KEY-----
</key>

<tls-auth>
-----BEGIN OpenVPN Static key V1-----
xxxx...
-----END OpenVPN Static key V1-----
</tls-auth>
key-direction 1
```

> **Tip:** Most commercial VPN providers (Mullvad, ProtonVPN, NordVPN, etc.) let you export a `.ovpn` file from their website. Just rename it to `vpn.conf`.

---

### `vpn.auth` — Credentials File

If your `vpn.conf` contains `auth-user-pass vpn.auth`, create this file alongside `vpn.conf`:

```
myusername
mypassword
```

- Line 1 → username
- Line 2 → password
- No trailing spaces or blank lines

> ⚠️ Restrict file permissions: `chmod 600 vpn.auth`
>
> ⚠️ WireGuard: `chmod 600 vpn/wg0.conf` (the file contains the private key)

---

### `dnsmasq.conf` — DNS Resolver

Located at `/run/dnsmasq.conf` inside the container. **This file is generated at container startup** from the `DNS_SERVER_1` and `DNS_SERVER_2` environment variables — there is no `dnsmasq.conf` in the repository. It lives in the `/run` tmpfs so the root filesystem stays untouched (see [Read-only Filesystem](#read-only-filesystem-hardening)).

**Default upstream resolvers (AdGuard Default — blocks ads only):**

```ini
server=94.140.14.14
server=94.140.15.15
```

**Change DNS provider via environment variables:**

```bash
# Cloudflare — no filtering
-e DNS_SERVER_1=1.1.1.1 -e DNS_SERVER_2=1.0.0.1

# Quad9 — blocks malware/phishing
-e DNS_SERVER_1=9.9.9.9 -e DNS_SERVER_2=149.112.112.112

# AdGuard Family — blocks ads AND adult content
-e DNS_SERVER_1=94.140.14.15 -e DNS_SERVER_2=94.140.15.16

# Google DNS — no filtering
-e DNS_SERVER_1=8.8.8.8 -e DNS_SERVER_2=8.8.4.4
```

> The declared IPs are automatically whitelisted in iptables by `start.sh` — no manual firewall changes needed.

---

### `privoxy.config` — HTTP Proxy

The image ships the pristine config at `/etc/privoxy/privoxy.config` (mounted read-only in read-only mode). At startup it is copied to `/run/privoxy.config` and only that runtime copy is adapted (`listen-address`) — `/etc` is never written (see [Read-only Filesystem](#read-only-filesystem-hardening)).

**Current configuration:**

```ini
# Proxy listen address and port
listen-address 0.0.0.0:3128

# Disable all logging (privacy + Docker stdout cleanliness)
logdir /dev/null
logfile /dev/null

# Action and filter files (default < user — user overrides default)
actionsfile /etc/privoxy/default.action
actionsfile /etc/privoxy/user.action

filterfile /etc/privoxy/default.filter
filterfile /etc/privoxy/user.filter

# No admin UI exposed
toggle 1
enable-remote-toggle 0
enable-remote-http-toggle 0
enable-edit-actions 0

# Buffer limit (needed for regex filters on compressed content)
buffer-limit 10240
```

To change the listening port, set the `PROXY_PORT` environment variable and update the `-p` flag in `docker run` (or `ports:` in compose) accordingly.

> ⚠️ **Security notice:** by default, Privoxy has no authentication. The proxy accepts connections from any client that can reach the configured proxy port (`PROXY_PORT`, default: 3128). See the [Proxy Authentication](#proxy-authentication-optional) section to enable Basic Auth, or at minimum bind the port to `127.0.0.1` only.

---

## Environment Variables

All variables are optional. Defaults match a plain OpenVPN-only setup.

At startup, the entrypoint validates variable types and VPN modes, incompatible
combinations, proxy/DNS/metrics listener collisions, the selected
OpenVPN/WireGuard profile, referenced OpenVPN files, and optional mounted
files. Invalid configuration fails before services or firewall rules start and
reports the specific value or path in the JSON log.

| Variable | Default | Description |
|---|---|---|
| `DNS_SERVER_1` | `94.140.14.14` | Primary upstream DNS resolver (AdGuard Default — ads only). Set to any IPv4 address. |
| `DNS_SERVER_2` | `94.140.15.15` | Secondary upstream DNS resolver (AdGuard Default — ads only). |
| `DNS_BYPASS_VPN` | `false` | Route upstream DNS servers (`DNS_SERVER_1`/`DNS_SERVER_2` in plain mode, DoT/DoH servers in `ENABLE_DOT=true` mode) through the **local network** instead of the VPN tunnel — firewall ACCEPT rules + host routes via the physical gateway. Only for a **local** resolver (box DNS, LAN Pi-hole). `false` (default): all DNS goes through the tunnel. See [Local DNS bypass](#local-dns-bypass-dns_bypass_vpn). |
| `DNS_FROM_VPN` | `false` | Once the tunnel is healthy, switch dnsmasq to the DNS **provided by the VPN provider** instead of `DNS_SERVER_1`/`DNS_SERVER_2` — keeps the resolver's geo consistent with the VPN exit country. OpenVPN: `dhcp-option DNS` pushed by the server; WireGuard: `DNS = ...` line of `wg0.conf`. `DNS_SERVER_1`/`DNS_SERVER_2` remain the bootstrap and fallback upstreams. Incompatible with `ENABLE_DOT=true` (the container refuses to start). See [Follow the VPN provider's DNS](#follow-the-vpn-providers-dns-dns_from_vpn). |
| `VPN_PUSHED_DNS_FILE` | `/run/vpn-pushed-dns` | Exchange file holding the VPN-pushed DNS servers (one IP per line, deduplicated, max 8): written by the OpenVPN hook (`scripts/vpn-dns-up.sh`) or from the `wg0.conf` `DNS` line, consumed by the supervisor (`apply_vpn_pushed_dns`). Emptied at every VPN (re)start. Used only when `DNS_FROM_VPN=true`. |
| `PROXY_PORT` | `3128` | TCP port for the HTTP proxy. **Without auth:** Privoxy listens on `0.0.0.0:PROXY_PORT`. **With auth:** Privoxy listens internally on `127.0.0.1:PROXY_PORT+1` and tinyproxy fronts on `0.0.0.0:PROXY_PORT`. Example: `PROXY_PORT=8080` → tinyproxy `0.0.0.0:8080` → Privoxy `127.0.0.1:8081`. |
| `PROXY_USER` | *(empty)* | Username for HTTP Basic Auth on the proxy. Both `PROXY_USER` and `PROXY_PASS` must be set to activate auth. |
| `PROXY_PASS` | *(empty)* | Password for HTTP Basic Auth (tinyproxy `BasicAuth`). **Only `[A-Za-z0-9._-]` characters are accepted** — tinyproxy rejects passwords containing spaces or special characters like `! @ $ : / , ;` (the container fails fast with an explicit error). For arbitrary passwords, front the proxy with Squid/3proxy instead. |
| `PROXY_PASS_FILE` | *(empty)* | Path to a readable file containing `PROXY_PASS` (typically `/run/secrets/proxy_pass`). The file value overrides `PROXY_PASS` and the secret is not exported to child processes. |
| `ENABLE_TAILSCALE` | `false` | Set to `true` to start `tailscaled` at container startup. |
| `TAILSCALE_AUTHKEY` | *(empty)* | Pre-auth key for non-interactive `tailscale up`. |
| `TAILSCALE_AUTHKEY_FILE` | *(empty)* | Path to a readable Docker secret containing the Tailscale auth key. Overrides `TAILSCALE_AUTHKEY`. |
| `TAILSCALE_FLAGS` | *(empty)* | Extra flags appended verbatim to `tailscale up`. |
| `TAILSCALE_ACCEPT_ROUTES` | `false` | Pass `--accept-routes` to `tailscale up`. |
| `TAILSCALE_HOSTNAME` | `openvpn-client-proxy` | Hostname registered in Tailscale (`--hostname`). |
| `TAILSCALE_ADVERTISE_EXIT_NODE` | `false` | Advertise this container as a Tailscale exit node — all Tailscale clients can route traffic through the VPN. |
| `TAILSCALE_NO_LOGS_NO_SUPPORT` | `true` | Pass `--no-logs-no-support` to `tailscaled` by default: no debug log uploads to `log.tailscale.com`, technical support disclaimed. Debug logs stay local (`/var/log/tailscaled.log`). Set to `false` to restore the upstream default. See [Client log uploads](#client-log-uploads-tailscale_no_logs_no_support). |
| `ENABLE_NETBIRD` | `false` | Set to `true` to start the [NetBird](https://netbird.io) mesh VPN client (foreground daemon) once the VPN tunnel is healthy. |
| `NETBIRD_SETUP_KEY` | *(empty)* | NetBird setup key for unattended peer registration. Passed to the client via its environment (`NB_SETUP_KEY`) — never on the command line. |
| `NETBIRD_SETUP_KEY_FILE` | *(empty)* | Path to a readable Docker secret containing the NetBird setup key. Overrides `NETBIRD_SETUP_KEY`. |
| `NETBIRD_MANAGEMENT_URL` | *(empty)* | Management URL for **self-hosted** NetBird (e.g. `https://netbird.example.com:443`). Empty = NetBird cloud (`https://api.netbird.io:443`). |
| `NETBIRD_FLAGS` | *(empty)* | Extra flags appended verbatim to `netbird up` (e.g. `--extra-dns-labels vpc1`). |
| `NETBIRD_ACCEPT_DNS` | `false` | By default the image appends `--disable-dns` so dnsmasq stays the single resolver (DNS leak protection, blocklist, kill switch). Set `true` only for mesh DNS routes configured in the NetBird management — NetBird then manages `/etc/resolv.conf` and overrides the local resolver by design. |
| `NETBIRD_ACCEPT_CLIENT_ROUTES` | `false` | By default the image appends `--disable-client-routes` so mesh network routes (e.g. a `0.0.0.0/0` exit node from a routing peer) cannot hijack the VPN tunnel default route. Set `true` only when this container must consume mesh network routes. |
| `NETBIRD_PQ_MLKEM` | `false` | Set to `true` to pass `--enable-pq-mlkem` to `netbird up`: experimental ML-KEM post-quantum key exchange (see [Post-quantum tunnel encryption (opt-in)](#post-quantum-tunnel-encryption-opt-in)). |
| `NETBIRD_PQ_MLKEM_STRICT` | `false` | Set to `true` to additionally pass `--pq-mlkem-strict` (no traffic to a peer until the post-quantum key is established). Requires `NETBIRD_PQ_MLKEM=true`; otherwise startup validation fails. |
| `NETBIRD_DATA_DIR` | `/var/lib/netbird` | NetBird state directory — mount it as a volume to persist the peer identity between container recreations. |
| `ENABLE_DOT` | `false` | Set to `true` to enable DNS-over-TLS. All DNS queries are routed through a local `unbound` instance that forwards to DoT upstream servers on port 853. Plain DNS port 53 egress is blocked. |
| `DOT_DNS_SERVERS` | `tls://dns.adguard-dns.com` | Space or comma-separated list of DoT/DoH servers. Format: `tls://hostname` or `https://hostname`. Used only when `ENABLE_DOT=true`. |
| `HEALTHCHECK_IP` | `9.9.9.9` | Deprecated - no longer used. The firewall no longer opens any exception for this IP (it allowed traffic outside the tunnel). Kept for backward compatibility. |
| `ROUTE_TEST_IP` | `9.9.9.9` | IP used to test basic routing/connectivity from inside the container. |
| `SKIP_HEALTHCHECK_FIRST_MINUTES` | `2` | Number of minutes to skip the healthcheck after container startup. Useful to avoid false failures during initialization. |
| `HEALTHCHECK_INTERVAL` | `60` | Supervisor healthcheck cadence in seconds. Default: 60 s. Effective minimum: 10 s (keepalive loop granularity). |
| `TAILSCALE_RUN_DIR` | `/var/run/tailscale` | Directory where `tailscaled` creates its runtime socket (override if needed). |
| `PROXY_TEST_HOST` | `connectivitycheck.gstatic.com` | Hostname used by the healthcheck to verify local DNS resolution. |
| `PROXY_TEST_URL` | `http://connectivitycheck.gstatic.com/generate_204` | URL used by the healthcheck to verify HTTP proxy connectivity (default target: Google Connectivity Check). |
| `COLLECT_REAL_IP` | `false` | Capture the host's real public IP at startup (via `https://1.1.1.1/cdn-cgi/trace`) to enable leak detection (`public IP via tunnel == real IP` → error). **Disabled by default**: the request reveals your real IP to a third party at every container start. |
| `ENABLE_DNSSEC` | `false` | Set to `true` to enable strict DNSSEC validation in unbound. Initialises the root trust anchor via `unbound-anchor`. Leave `false` for zones that are not DNSSEC-signed. |
| `DOT_TLS_CERT_BUNDLE` | *(system CA)* | Path to a PEM bundle for TLS certificate verification of DoT servers. Defaults to Alpine's system bundle. Mount a restricted bundle for certificate pinning (e.g. `-v ./my-ca.pem:/vpn/dot-ca.pem:ro` then `DOT_TLS_CERT_BUNDLE=/vpn/dot-ca.pem`). |
| `DOT_IP_REFRESH_INTERVAL` | `3600` | Seconds between re-resolution of DoT server hostnames. If an IP changes, iptables rules are updated atomically. Set to `0` to disable. |
| `VPN_REMOTE_REFRESH_INTERVAL` | `3600` | Seconds between re-resolution of VPN remote hostnames (kill switch pins the IPs at startup). If an IP changes, iptables rules and the pinned remote map are updated atomically; a healthy tunnel is NOT restarted - the new IPs are pinned by OpenVPN on the next VPN (re)start. Set to `0` to disable. |
| `ENABLE_DNS_BLOCKLIST` | `false` | Set to `true` to enable optional DNS blocklist support. Downloads, compiles, and periodically refreshes blocklists from `DNS_BLOCKLIST_URLS`. |
| `DNS_BLOCKLIST_URLS` | *(empty)* | Space or comma-separated list of blocklist URLs (supports `hosts`, `adblock`, `dnsmasq` (`local=/domain/`), and raw newline-delimited formats). Example: `https://raw.githubusercontent.com/.../hosts.txt https://adaway.org/hosts.txt`. Used only when `ENABLE_DNS_BLOCKLIST=true`. |
| `DNS_BLOCKLIST_REFRESH_INTERVAL` | `86400` | Seconds between automatic blocklist refresh cycles (default: 24 hours). Set to `0` to disable periodic refresh. |
| `DNS_BLOCKLIST_MIN_AGE` | `3600` | Minimum age (in seconds) of a cached blocklist before attempting a refresh. Prevents thrashing on network errors. |
| `DNS_BLOCKLIST_ALLOWLIST` | *(empty)* | Comma or newline-separated list of domains to whitelist (prevent from being blocked by the DNS blocklist). Example: `example.com,trusted.local`. |
| `DNS_SPLIT` | *(empty)* | Comma-separated list of `domain=resolver[:port]` entries for split DNS. Routes those domains to an internal resolver instead of the default upstream. Works in both DoT and plain modes. Example: `corp.local=10.0.0.53,internal.net=10.0.1.53:5353` |
| `ENABLE_METRICS` | `false` | Set to `true` to expose a Prometheus-compatible metrics endpoint. Default bind: `127.0.0.1:9100` (loopback-only inside the container). |
| `METRICS_PORT` | `9100` | Port the `/metrics` endpoint listens on (inside the container). Honor the same port in your Docker port mapping. |
| `METRICS_BIND` | `127.0.0.1` | Address the metrics endpoint binds to. Default is loopback-only (never reachable from outside the container). Set to `0.0.0.0` as an **explicit opt-in** to allow scraping from the LAN (e.g. a remote Prometheus) — the firewall then opens the matching INPUT rule. ⚠️ Exposes VPN status to the network — restrict to a trusted network. |
| `DROP_CAPS` | `false` | **Deprecated - has no effect.** The previous implementation only dropped capabilities inside a short-lived helper process. Use `cap_drop` / `cap_add` in docker-compose instead (see [Capability Drop](#capability-drop-optional)). A warning is logged if set to `true`. |
| `ALLOW_EXTERNAL_PROXY_ACCESS` | `false` | Set to `true` to allow external connections to the proxy port (`PROXY_PORT`, default: 3128). By default, the port is only accessible from the Docker network. **Requires `PROXY_USER` and `PROXY_PASS`**: the container refuses to start an unauthenticated proxy that is reachable from outside (see `ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY`). ⚠️ **Firewall-permissive mode** — only use if you understand the security implications. |
| `ENABLE_DNS_RECURSIVE` | `false` | Set to `true` to run a dedicated `unbound` instance performing full recursive resolution from the DNS root servers with strict DNSSEC validation (RFC 5011 auto trust anchor, qname minimisation). Independent from `ENABLE_DOT`: both can run at the same time. Recursion egress follows the kill switch (queries leave only through the VPN tunnel). **Provider-dependent**: requires a VPN exit that does not hijack outbound UDP/53 — see [Recursive DNS Resolver (Optional)](#recursive-dns-resolver-optional). |
| `RECURSIVE_DNS_PORT` | `5335` | Listening port of the recursive resolver (inside the container). Forbidden values: `53` (dnsmasq), `5053` (the DoT unbound), `PROXY_PORT`/`PROXY_PORT+1`, and `METRICS_PORT` when metrics are enabled. Honor the same port in your Docker port mapping. |
| `ALLOW_EXTERNAL_RECURSIVE_ACCESS` | `false` | Set to `true` to open the recursive DNS port beyond the Docker network subnet (LAN access behind a published port). ⚠️ Explicit opt-in — the unbound ACL still limits clients to `RECURSIVE_DNS_ALLOWED_NETS`. |
| `RECURSIVE_DNS_ALLOWED_NETS` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | Comma-separated list of CIDR networks allowed to query the recursive resolver (unbound ACL; invalid entries are logged and skipped). The resolver refuses everything else — it is never an open resolver. |
| `RECURSIVE_DNS_VERBOSITY` | `1` | Logging verbosity (0-5) of the recursive resolver in the container logs. The config is regenerated on every in-place restart, so manual edits never survive: raise this variable temporarily to trace validation or upstream issues (3+ traces every query). |
| `ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY` | `false` | Explicit override: allow `ALLOW_EXTERNAL_PROXY_ACCESS=true` **without** credentials. This creates an open proxy - anyone who can reach the port can use your VPN. Not recommended. |
| `PROXY_ALLOW_PRIVATE_NETWORKS` | `false` | By default, proxy clients **cannot** reach private networks through the proxy (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, the Tailscale range `100.64.0.0/10`, link-local, and the container's own loopback services). Set to `true` to allow it (e.g. to browse LAN or tailnet web UIs through the proxy). |
| `PROXY_RUN_USER` | `vpn` | Unprivileged user that Privoxy runs as. Also used by the iptables rule that blocks proxy access to private networks. |

---

## Network Kill Switch

At container startup, `start.sh` installs iptables rules with a **DROP-by-default** policy for INPUT, FORWARD, and OUTPUT chains. This means:

- **No traffic exits the container** unless it goes through the VPN tunnel (`tun+` / `tap+` interfaces)
- If the VPN tunnel drops, internet connectivity is fully blocked — nothing leaks in plaintext
- Once the kill switch is active, upstream DNS (plain port 53 and DoT port 853) is only allowed **through the tunnel**. If the tunnel drops, DNS resolution fails instead of leaking through the physical interface. The VPN server IPs are pinned at startup, so reconnecting does not need DNS.
- During startup (and during a full supervisor restart cycle, while the proxy is stopped), DNS to `DNS_SERVER_1` / `DNS_SERVER_2` is temporarily allowed outside the tunnel to resolve the VPN and DoT server names. It is closed again before the proxy starts.
- **Exception — `DNS_BYPASS_VPN=true`:** the configured DNS servers (`DNS_SERVER_1`/`DNS_SERVER_2`, or the DoT/DoH servers when `ENABLE_DOT=true`) are deliberately pinned outside the tunnel (firewall ACCEPT by destination + host route via the physical gateway). They remain reachable through the local network even when the tunnel is down. This is an opt-in deviation intended **only** for a local resolver — see [Local DNS bypass](#local-dns-bypass-dns_bypass_vpn).
- The Docker internal network (`eth0` subnet) is always allowed so the container remains reachable on port `PROXY_PORT` (default: `3128`)
- Proxy clients cannot reach private networks (LAN, Docker host, tailnet, loopback services) unless `PROXY_ALLOW_PRIVATE_NETWORKS=true`

The kill switch is re-applied on every service restart cycle, including supervised restarts after a failure.

**IPv6 is also covered:** `ip6tables` rules mirror the IPv4 rules. If the container has a global IPv6 address but `ip6tables` does not work, the container **refuses to start** (otherwise IPv6 traffic would bypass the VPN). Fix it by loading the `ip6_tables` kernel module, or disable IPv6 in the container with the sysctl `net.ipv6.conf.all.disable_ipv6=1`.

---

## DNS Leak Protection

`/etc/resolv.conf` is overwritten at startup to:

```
nameserver 127.0.0.1
```

This forces every process inside the container (including OpenVPN itself) to use local dnsmasq for DNS resolution. dnsmasq then forwards queries to the upstream servers **through the VPN tunnel** (because iptables only allows outbound traffic via `tun+`/`tap+`).

If the Docker runtime mounts `/etc/resolv.conf` as read-only, the entrypoint falls back to a `mount --bind` from `/tmp` to achieve the same result.

---

## DNS-over-TLS (Optional)

By default, DNS queries are forwarded in plaintext to `DNS_SERVER_1` / `DNS_SERVER_2`. This means your ISP or anyone on the network path between the container and the DNS server can observe which domains you resolve (even though traffic itself goes through the VPN).

**DNS-over-TLS (DoT)** encrypts DNS queries using TLS on port **853**, eliminating this metadata leak.

### Architecture with DoT enabled

```
┌──────────────────────────────────────────────────────────────────┐
│                        Docker Container                          │
│                                                                  │
│  App → dnsmasq :53 → unbound :5053 ──TLS:853──→ DoT Server       │
│                                        (via VPN tunnel tun0)     │
│                                                                  │
│  iptables: UDP/TCP 53 external → DROP  (DNS leak kill switch)    │
│            TCP 853 → DoT server IPs   → ACCEPT                   │
└──────────────────────────────────────────────────────────────────┘
```

- **dnsmasq** continues to listen on `127.0.0.1:53` — no application changes needed
- **unbound** listens on `127.0.0.1:5053` and forwards all queries via TLS to the DoT upstream(s)
- The firewall **blocks all external UDP/TCP 53** (plain DNS leak prevention) and **allows TCP 853** only to the resolved IPs of the configured DoT servers
- DoT server IPs are resolved **once at startup** using the original system `resolv.conf` — before dnsmasq takes over — to avoid any circular dependency

### Enabling DNS-over-TLS

```bash
docker run \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun \
  -e ENABLE_DOT=true \
  -e DOT_DNS_SERVERS="tls://dns.adguard-dns.com" \
  -v ./vpn:/vpn:ro \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

Or in Docker Compose:

```yaml
environment:
  ENABLE_DOT: "true"
  DOT_DNS_SERVERS: "tls://dns.adguard-dns.com"
```

### Multiple DoT servers (failover)

Pass multiple servers separated by spaces or commas:

```yaml
DOT_DNS_SERVERS: "tls://dns.adguard-dns.com tls://cloudflare-dns.com"
```

unbound will use them in round-robin / failover order.

### Popular DoT providers

| Provider | `DOT_DNS_SERVERS` value | Filtering |
|---|---|---|
| AdGuard Default | `tls://dns.adguard-dns.com` | Ads only |
| AdGuard Family | `tls://family.adguard-dns.com` | Ads + adult content |
| Cloudflare | `tls://cloudflare-dns.com` | None |
| Cloudflare Malware | `tls://security.cloudflare-dns.com` | Malware/phishing |
| Quad9 | `tls://dns.quad9.net` | Malware/phishing |
| Google | `tls://dns.google` | None |
| NextDNS | `tls://dns.nextdns.io` | Configurable |

> **Note:** When `ENABLE_DOT=true`, the `DNS_SERVER_1` / `DNS_SERVER_2` variables are ignored — DoT servers defined in `DOT_DNS_SERVERS` take over entirely.

### DNS-over-HTTPS (DoH)

Use the `https://` prefix to forward to a DoH upstream instead of DoT. unbound will connect on port 443 with TLS and SNI:

```yaml
DOT_DNS_SERVERS: "https://cloudflare-dns.com"
# or mix DoT and DoH:
DOT_DNS_SERVERS: "tls://dns.adguard-dns.com https://cloudflare-dns.com"
```

### DNSSEC validation

Enable strict DNSSEC signature verification for all resolved domains:

```yaml
ENABLE_DNSSEC: "true"
```

On first start, `unbound-anchor` downloads the IANA root trust anchor into `/var/lib/unbound/root.key`. Zones that are not DNSSEC-signed will fail to resolve. Leave at `false` (default) if your VPN provider or upstreams use unsigned zones.

### Certificate pinning

By default, unbound verifies DoT server certificates against Alpine's system CA bundle. For stricter pinning, mount your own bundle:

```yaml
volumes:
  - ./my-dot-ca.pem:/vpn/dot-ca.pem:ro
environment:
  DOT_TLS_CERT_BUNDLE: "/vpn/dot-ca.pem"
```

Create a minimal bundle containing only the CA(s) that signed your DoT server's certificate:

```sh
# Example: extract AdGuard DNS CA from the system bundle
openssl s_client -connect dns.adguard-dns.com:853 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -out my-dot-ca.pem
```

### Dynamic IP refresh

DoT server hostnames (e.g. `dns.adguard-dns.com`) are resolved at startup. The refresh loop re-resolves them every `DOT_IP_REFRESH_INTERVAL` seconds (default: 1 hour). If an IP changes, the new iptables rule is added **before** the old one is removed — zero connectivity interruption:

```yaml
DOT_IP_REFRESH_INTERVAL: "3600"   # 1 hour (default)
DOT_IP_REFRESH_INTERVAL: "300"    # 5 minutes (aggressive)
DOT_IP_REFRESH_INTERVAL: "0"      # disabled
```

### Verifying DoT is active

Check that unbound started and bound to port 5053:

```sh
docker logs <container> | grep unbound
# → {"component":"start_unbound","msg":"started — DoT active","port":"5053"}
```

Confirm no plain DNS queries escape:

```sh
# Should FAIL — all external port 53 is blocked
docker exec <container> nslookup example.com 8.8.8.8

# Should work — via local chain: dnsmasq → unbound → DoT
docker exec <container> nslookup example.com 127.0.0.1
```

---

## Local DNS bypass (DNS_BYPASS_VPN)

By default, **all upstream DNS traffic goes through the VPN tunnel** (kill switch): `DNS_SERVER_1` / `DNS_SERVER_2` in plain mode, the DoT/DoH servers when `ENABLE_DOT=true`. This is the correct behaviour for a public resolver.

But if your DNS server is **local** (your box's resolver, a Pi-hole on the LAN, a corporate resolver), the tunnel cannot reach it: private LAN addresses are not routable through the VPN. Set `DNS_BYPASS_VPN=true` to pin those servers through the **local network** instead of the tunnel:

```yaml
environment:
  DNS_SERVER_1: "192.168.1.1"     # local resolver (box)
  DNS_SERVER_2: "192.168.1.1"
  DNS_BYPASS_VPN: "true"
```

Works in both modes:

| Mode | Pinned servers | Ports |
|---|---|---|
| `ENABLE_DOT=false` (plain) | `DNS_SERVER_1` / `DNS_SERVER_2` | 53 (UDP+TCP) |
| `ENABLE_DOT=true` (DoT/DoH) | resolved IPs of `DOT_DNS_SERVERS` | 853 (DoT) / 443 (DoH), per resolved IP |

### How it works

- The firewall adds idempotent ACCEPT rules by destination (no interface restriction), re-applied on every kill-switch rebuild and after every unbound restart.
- Host routes (`ip route replace <ip>/32 via <physical gateway>`) keep the DNS traffic on the physical interface when the tunnel is up — otherwise `redirect-gateway` (OpenVPN) or the `0.0.0.0/1` + `128.0.0.0/1` routes (WireGuard) would swallow it into the tunnel. Routes are re-asserted after every tunnel (re)connection and after every DoT IP refresh.
- DoT/DoH IPs are read from the resolved cache (`DOT_IP_MAP_FILE`), so a dynamic-IP DoT server keeps working.

### Security trade-offs (opt-in)

- DNS queries to those servers leave through your **local network** — in plaintext (port 53) in plain mode, encrypted in DoT/DoH mode.
- They also keep working when the tunnel is **down** (that's the point — but it means DNS does not fail-closed anymore for those destinations).
- Only enable this with a **local** resolver. With a public DNS, leave `DNS_BYPASS_VPN=false` (default) so all DNS stays tunnel-only.
- `DNS_SPLIT` resolvers are not covered by this option; they are only reachable while the tunnel is up.

### Verify

```sh
docker exec <container> ip route | grep -F "$(docker exec <container> printenv DNS_SERVER_1)"
# → host route via the physical gateway, not tun0

docker exec <container> iptables -S OUTPUT | grep 'dport 53'
# → ACCEPT rules for the local DNS servers
```

---

## Follow the VPN provider's DNS (DNS_FROM_VPN)

By default, dnsmasq forwards all queries to `DNS_SERVER_1` / `DNS_SERVER_2` — a public resolver of your choosing. Those queries go **through the tunnel**, but the resolver itself belongs to a third party: it sees every lookup, and its geo may not match the VPN exit country, breaking the geo-consistency of the tunnel (streaming platforms, site localisation, anti-fingerprinting).

Set `DNS_FROM_VPN=true` to switch dnsmasq to the DNS **provided by the VPN provider** once the tunnel is healthy:

```yaml
environment:
  DNS_FROM_VPN: "true"   # ENABLE_DOT must stay "false"
```

- **OpenVPN**: the `dhcp-option DNS <ip>` servers pushed by the VPN server, captured by a new `--up` / `--route-up` hook (`scripts/vpn-dns-up.sh`).
- **WireGuard**: the `DNS = <ip>[, <ip>]` line of `wg0.conf` (e.g. Surfshark: `DNS = 162.252.172.57, 149.154.159.92`).

### How it works

- `DNS_SERVER_1` / `DNS_SERVER_2` remain the **bootstrap** upstreams — they resolve the VPN remotes before the tunnel exists — and the **fallback**: if the provider pushes nothing (no `dhcp-option DNS`, no `DNS` line), dnsmasq keeps them and a warning is logged.
- Pushed servers land in `VPN_PUSHED_DNS_FILE` (default `/run/vpn-pushed-dns`): one IP per line, validated, deduplicated, max 8. The file is emptied at every VPN (re)start — the DNS of a previous connection is never reused.
- Once the tunnel is healthy (`vpn_tunnel_ready`), the supervisor applies them via `apply_vpn_pushed_dns` — idempotent: dnsmasq is restarted only when the upstreams actually change.
- All DNS traffic still goes **through the tunnel** (kill switch unchanged): this option changes *which* servers dnsmasq uses, not *how* they are reached.
- A single pushed server keeps `DNS_SERVER_2` as the secondary upstream.

### Incompatible with ENABLE_DOT

`DNS_FROM_VPN=true` combined with `ENABLE_DOT=true` is rejected at startup (fail-closed): DoT forwards to the third-party servers of `DOT_DNS_SERVERS`, which would override the provider-pushed DNS and defeat the purpose. Disable one of the two.

### Verify

```sh
docker logs <container> 2>&1 | grep apply_vpn_pushed_dns
# → {"component":"apply_vpn_pushed_dns","msg":"switching dnsmasq upstream to VPN-pushed DNS", ...}

docker exec <container> cat /run/vpn-pushed-dns
# → one IP per line, pushed by the provider (OpenVPN) or from wg0.conf (WireGuard)
```

---

## DNS Blocklist (Optional)

DNS-level blocklisting adds an extra layer of protection by sinkhole-blocking known ad/tracking/malware domains at the DNS level. Instead of returning the real IP address, dnsmasq/unbound returns a local sinkhole response (`address=/domain/#` in dnsmasq, equivalent to blocking both A and AAAA), causing client requests to the blocked domain to fail immediately.

### Architecture with DNS Blocklist enabled

```
┌──────────────────────────────────────────────────────────────────┐
│                        Docker Container                          │
│                                                                  │
│  App → dnsmasq → Blocklist rules (hosts/adblock/raw) → response  │
│        │                                                         │
│        └─ If DoT enabled → unbound :5053 ──TLS:853──→ DoT srv    │
│                                                                  │
│  iptables: DNS blocklist + VPN tunnel enforcement + leaks block  │
└──────────────────────────────────────────────────────────────────┘
```

- Blocklists are downloaded and compiled into multiple formats: `hosts`, `adblock`, and raw domain lists
- dnsmasq loads the compiled list and immediately responds with a sinkhole IP
- **Works in both plain DNS and DoT modes**
- Supports automatic periodic refresh with configurable interval and cache TTL
- Includes allowlist mechanism to prevent false positives (domains that should NOT be blocked)
- Graceful fallback if blocklist download fails

### Supported Blocklist Formats

| Format | Example Source | Syntax |
|---|---|---|
| **hosts** | `/etc/hosts` style | `0.0.0.0 domain.com` or `127.0.0.1 domain.com` |
| **adblock** | `uBlock Origin` compatible | `||domain.com^` (one per line) |
| **dnsmasq** | dnsmasq include | `local=/domain.com/` (one per line, e.g. HaGeZi `dnsmasq` lists) |
| **raw list** | Newline-delimited domains | `domain.com` (plain domain name, one per line) |

### Enabling DNS Blocklist

```bash
docker run \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun \
  -e ENABLE_DNS_BLOCKLIST=true \
  -e DNS_BLOCKLIST_URLS="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts" \
  -v ./vpn:/vpn:ro \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

Or in Docker Compose:

```yaml
environment:
  ENABLE_DNS_BLOCKLIST: "true"
  DNS_BLOCKLIST_URLS: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
```

### Multiple blocklist sources

Pass multiple URLs separated by spaces or commas. dnsmasq will compile and deduplicate all sources:

```yaml
DNS_BLOCKLIST_URLS: >
  https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
  https://adaway.org/hosts.txt
  https://malwaredomains.com/files/justdomains
```

At compile time, the container logs the number of rules extracted from each list
(`msg: "rules loaded from the list"`, one log line per URL, with `list=` and
`rules=` fields), plus the total deduplicated domain count. A list that yields
**zero rules** — typically an unrecognized format — is logged as a `WARN`, so a
silently unapplied blocklist is immediately visible in the logs.

### Allowlist — Preventing false positives

If the blocklist incorrectly blocks a legitimate domain, add it to the allowlist:

```yaml
DNS_BLOCKLIST_ALLOWLIST: "example.com,trusted-cdn.local"
```

The allowlist is checked **after** the blocklist is compiled. Entries support wildcards:

```yaml
DNS_BLOCKLIST_ALLOWLIST: >
  trusted.local
  *.internal.corp
  example.com
```

### Refresh cycle behavior

The blocklist refresh runs every `DNS_BLOCKLIST_REFRESH_INTERVAL` seconds (default: 86400 = 24 hours):

1. **Download**: Fetch all URLs from `DNS_BLOCKLIST_URLS` in parallel
2. **Guard rails**: Enforce minimum list size (prevent blank/partial downloads), validate domain syntax
3. **Compile**: Merge all sources into dnsmasq-compatible format (deduplication + allowlist exclusion)
4. **Reload**: Signal dnsmasq/unbound to reload configuration **without** restarting
5. **Cache**: On download failure, fallback to the cached copy (if available and not older than `DNS_BLOCKLIST_MIN_AGE`)

### Refresh interval tuning

```yaml
# Default: 24 hours
DNS_BLOCKLIST_REFRESH_INTERVAL: "86400"

# Aggressive: every 6 hours
DNS_BLOCKLIST_REFRESH_INTERVAL: "21600"

# Conservative: every 7 days
DNS_BLOCKLIST_REFRESH_INTERVAL: "604800"

# Disable periodic refresh (only load once at startup)
DNS_BLOCKLIST_REFRESH_INTERVAL: "0"
```

### Cache and minimum age

```yaml
# Prevent refresh attempts if the cached list is less than 1 hour old
# (useful when download fails frequently)
DNS_BLOCKLIST_MIN_AGE: "3600"

# Disable cache TTL (always attempt refresh)
DNS_BLOCKLIST_MIN_AGE: "0"
```

### Checking blocklist status

After startup, check if the blocklist loaded successfully:

```sh
docker logs <container> | grep "blocklist\|dns_blocklist"
# → {"component":"dns_blocklist","msg":"loaded ...domains","count":"50000"}
```

Inspect the compiled blocklist inside the container:

```sh
# View first 20 entries
docker exec <container> head -20 /tmp/blocklist.hosts

# Count unique domains
docker exec <container> wc -l /tmp/blocklist.hosts
```

Test that blocking works:

```sh
# Should resolve to localhost (blocked)
docker exec <container> nslookup ads.google.com 127.0.0.1
# → Server:  127.0.0.1
# → Address: 127.0.0.1#53
# → Name: ads.google.com
# → Address: 0.0.0.0    ← Sinkhole response

# Should resolve normally (not blocked)
docker exec <container> nslookup google.com 127.0.0.1
```

---

## Split DNS (Optional)

Split DNS routes specific domains to a designated internal resolver while all other queries follow the default path (DoT upstream or `DNS_SERVER_1/2`).

```yaml
# Single internal domain
DNS_SPLIT: "corp.local=10.0.0.53"

# Multiple domains, custom port
DNS_SPLIT: "corp.local=10.0.0.53,internal.net=10.0.1.53:5353"
```

**How it works:**

| Mode | Implementation |
|---|---|
| `ENABLE_DOT=true` | unbound `forward-zone` entries with `forward-tls-upstream: no` (plain DNS to internal resolver) |
| `ENABLE_DOT=false` | dnsmasq `server=/domain/ip#port` directives |

The internal resolver receives queries for the specified domain in **plain DNS** (no TLS) — this is intentional for RFC-1918 resolvers that do not support TLS.

---

## Recursive DNS Resolver (Optional)

Enable with `ENABLE_DNS_RECURSIVE=true`: the container runs a **dedicated `unbound` instance** that performs full recursive resolution straight from the DNS root servers (no forwarder, no third party), with **strict DNSSEC validation** (RFC 5011 auto-managed trust anchor, qname minimisation, bogus data → SERVFAIL).

It is a second, fully independent `unbound` process: own config, own RFC 5011 anchor, own PID. `ENABLE_DOT` and `ENABLE_DNS_RECURSIVE` can both be `true` at the same time, and it runs in parallel with dnsmasq on its own port (`RECURSIVE_DNS_PORT`, default `5335`).

```yaml
environment:
  ENABLE_DNS_RECURSIVE: "true"
  RECURSIVE_DNS_PORT: "5335"
  # LAN access for blocky / another resolver behind the published port:
  ALLOW_EXTERNAL_RECURSIVE_ACCESS: "true"
  RECURSIVE_DNS_ALLOWED_NETS: "192.168.2.0/24"

ports:
  - "5335:5335"
```

Point a resolver such as blocky at it:

```yaml
upstreams:
  - tcp+udp:192.168.2.10:5335   # the Docker host running this container
```

**Security posture (in depth):**

- **Refuse-by-default ACL**: unbound only answers loopback + `RECURSIVE_DNS_ALLOWED_NETS` (default: the RFC 1918 ranges). An accidentally Internet-exposed published port does **not** turn this into an open resolver / amplification DDoS source.
- **Firewall**: the recursive port is opened in INPUT only for the Docker network subnet by default (same posture as `PROXY_PORT`); fully open only with the explicit `ALLOW_EXTERNAL_RECURSIVE_ACCESS=true` opt-in.
- **Tunnel-only egress**: recursion follows the kill switch — root/TLD/authoritative servers are only reachable through the VPN tunnel. If the tunnel drops, recursive resolution fails instead of leaking via eth0.
- **Fragmentation-safe EDNS** (`edns-buffer-size: 1232`): upstream answers never need IP fragmentation. A VPN tunnel's effective MTU is below 1500, and lost fragments (typically the root DNSKEY RRset) make the resolver SERVFAIL everything; 1232 is the DNS flag day recommendation.
- **Strict DNSSEC**: validation is never disabled. When the RFC 5011 anchor file cannot be provisioned (read-only rootfs without the `/var/lib/unbound` volume, or `unbound-anchor` failing to fetch the root DNSKEY and leaving its DS-only bootstrap placeholder — typical behind VPN tunnels), the static KSK-2024 trust anchor is used as a fail-closed fallback.
- **IPv4 only** (`do-ip6: no`), same posture as the DoT resolver.
- **Auxiliary service**: a failure never takes the VPN stack down; the supervisor restarts it in place on the next keepalive cycle. It is intentionally **not** part of the container healthcheck (resolution depends on the tunnel being up).

When `ENABLE_DNS_BLOCKLIST=true` and a compiled unbound blocklist exists, the recursive instance also serves the blocklist (`include:` of the compiled file) — the same blocking applies to LAN clients.

### Provider-dependent: exits that hijack UDP/53

Full recursion requires plain UDP/53 egress to the root/TLD/authoritative servers through the tunnel. Some VPN providers transparently intercept **all** outbound UDP/53 traffic at the exit server and answer via their own resolvers. Such a resolver still answers ordinary client lookups (`RD=1`, `A`/`AAAA` — so `nslookup`/`dig` through the tunnel keep working and the tunnel healthcheck stays green), but refuses the `RD=0` and root-zone queries an iterative resolver sends. On such an exit the recursive instance SERVFAILs **every** name and the RFC 5011 anchor can never be provisioned — no container-side setting can fix this.

Probe an exit with a raw root-zone query (a real root server is authoritative for `.`, so it can never reply `REFUSED` to this):

```sh
# ". NS IN" with RD=0 (what an iterative resolver actually sends), to i.root-servers.net
printf '\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x01' \
  | docker exec -i <container> nc -u -w 3 192.36.148.17 53 | od -A d -t x1 | head -2
# legit exit:     ab cd 84 00 ... (QR + AA, rcode 0, large NS referral)
# hijacking exit: ab cd 80 85 ... (REFUSED + RA — no root server can produce this)
```

If the exit hijacks UDP/53, recursion cannot work through it. Pick another exit/provider, or fall back to `ENABLE_DOT=true` / direct DoT upstreams for the LAN resolver.

---

## Prometheus Metrics (Optional)

Enable with `ENABLE_METRICS=true`. The endpoint is served via `socat` on `METRICS_BIND:METRICS_PORT` (default `127.0.0.1:9100`).

**Default (loopback-only):** the endpoint listens on the container's loopback interface only and the firewall opens **no INPUT rule** — it is never reachable from outside the container.

```sh
# Access from the host via docker exec:
docker exec <container> curl -s http://127.0.0.1:9100/metrics
```

**Scrape from the Docker host:** publish the port on the host's loopback only:

```yaml
# docker-compose.yml
ports:
  - "127.0.0.1:9100:9100"
```

```sh
curl -s http://127.0.0.1:9100/metrics   # on the Docker host
```

**Scrape from the LAN (e.g. a remote Prometheus) — explicit opt-in:**

```yaml
# docker-compose.yml
ports:
  - "9100:9100"          # or "192.168.x.x:9100:9100" to pin one host IP
environment:
  ENABLE_METRICS: "true"
  METRICS_BIND: "0.0.0.0"   # opt-in: listen on all container interfaces
  METRICS_PORT: "9100"
```

With `METRICS_BIND=0.0.0.0`, the container firewall opens the matching INPUT rule and a warning is logged at startup. ⚠️ This exposes the VPN status (up/down, restarts, uptime) to anything that can reach the published port — restrict to a trusted network (LAN/VPN), or keep the default loopback bind and scrape through the Docker host instead.

**Available metrics:**

| Metric | Type | Description |
|---|---|---|
| `vpn_up` | gauge | `1` if the VPN tunnel is active, `0` otherwise |
| `vpn_restart_total` | counter | Total number of supervisor restart cycles |
| `dot_active` | gauge | `1` if DNS-over-TLS (unbound) is running |
| `process_uptime_seconds` | gauge | Container uptime in seconds |
| `last_restart_timestamp_seconds` | gauge | Unix epoch of the last supervisor restart |

**Prometheus scrape config example (LAN opt-in):**

```yaml
scrape_configs:
  - job_name: openvpn_proxy
    static_configs:
      - targets: ['192.168.x.x:9100']   # host IP + published metrics port
```

> Note: the endpoint is served by the container's own supervisor (not a Prometheus client library), so request paths are ignored — any request returns the metrics payload.

---

## Structured JSON Logs

All output from `start.sh` is JSON, one object per line:

```json
{"ts":"2025-01-15T10:23:01Z","level":"INFO","component":"start_unbound","msg":"started — DoT active","pid":"42","port":"5053"}
{"ts":"2025-01-15T10:23:04Z","level":"INFO","component":"check_vpn_ip","msg":"public IP via VPN confirmed","ip":"185.220.101.1"}
{"ts":"2025-01-15T10:33:15Z","level":"WARN","component":"supervisor","msg":"openvpn routing failure"}
{"ts":"2025-01-15T10:33:20Z","level":"INFO","component":"supervisor","msg":"openvpn routing restored","pid":"89"}
```

Fields: `ts` (ISO-8601 UTC), `level` (`INFO`/`WARN`/`ERROR`), `component`, `msg`, plus optional key-value pairs.

**Loki / Promtail config:**

```yaml
- job_name: openvpn_proxy
  static_configs:
    - targets: [localhost]
      labels:
        job: openvpn_proxy
        __path__: /var/lib/docker/containers/*/*-json.log
  pipeline_stages:
    - json:
        expressions:
          level: level
          component: component
    - labels:
        level:
        component:
```

---

## Capability Drop (Optional)

> **`DROP_CAPS` is deprecated and has no effect.** The previous implementation called `prctl(PR_CAPBSET_DROP)` from a short-lived `python3` child process, which only reduced the capabilities of that child. The supervisor and every daemon kept all of their capabilities. Setting `DROP_CAPS=true` now only logs a warning.

Reduce capabilities at the **container** level instead. Start from Docker's default set, drop everything, and add back only what the stack uses:

```yaml
services:
  openvpn-proxy:
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN         # iptables, routes, tun/wg interfaces
      - NET_RAW           # iptables / ping
      - NET_BIND_SERVICE  # dnsmasq binds port 53
      - SETUID            # privoxy / dnsmasq / unbound drop to unprivileged users
      - SETGID
      - CHOWN             # chown of unbound runtime files
      - DAC_OVERRIDE      # root edits files owned by other users (privoxy config)
      - FOWNER            # chmod of files owned by other users
      - KILL              # supervisor stops daemons running as other users
    security_opt:
      - no-new-privileges:true
```

> ⚠️ Test this on your setup before relying on it (start the container, check the logs for `Operation not permitted`, confirm the proxy and tunnel work). Remove a capability only after checking that nothing breaks.

---

## Read-only Filesystem (Hardening)

The container runs with an **immutable root filesystem**: nothing ever writes into the image layers, so a compromised daemon cannot persist a payload (or modify its own config/scripts) on disk. The example `docker-compose.yml` enables it by default:

```yaml
services:
  openvpn-proxy:
    read_only: true
    tmpfs:
      - /run       # generated configs: dnsmasq, unbound, privoxy, tinyproxy, VPN_PUSHED_DNS_FILE, sockets
      - /var/tmp   # Prometheus metrics files
      - /var/log   # daemon logs (Tailscale, NetBird, tinyproxy, unbound)
      # /tmp is covered by the blocklist-cache volume (state files: dot_ip_map,
      # healthcheck log, ...) - do NOT stack a tmpfs and a volume on one path
```

Equivalent `docker run`:

```sh
docker run --read-only \
  --tmpfs /run --tmpfs /var/tmp --tmpfs /var/log \
  -v ./vpn:/vpn:ro \
  -v tailscale-data:/var/lib/tailscale -v netbird-data:/var/lib/netbird \
  ... titidnh/openvpn_client_proxy:latest
```

**Where runtime writes go** — everything is generated in volatile memory (tmpfs) or in named volumes:

| Path | Content | Writable via |
|---|---|---|
| `/run` | Generated configs (`/run/dnsmasq.conf`, `/run/unbound/unbound.conf`, `/run/privoxy.config`, `/run/tinyproxy/`), `VPN_PUSHED_DNS_FILE`, sockets | tmpfs |
| `/tmp` | State files (`dot_ip_map`, healthcheck log, blocklist working dirs) | `blocklist-cache` volume / tmpfs |
| `/var/tmp` | Prometheus metrics files | tmpfs |
| `/var/log` | Daemon logs (optional features) | tmpfs |
| `/var/lib/tailscale`, `/var/lib/netbird`, `/var/lib/unbound` | Persistent identities / DNSSEC anchor | named volumes |

`/etc` is **never** written at runtime: the Privoxy config shipped in the image (`/etc/privoxy/privoxy.config`) is copied to `/run` and only that copy is adapted — a supervisor restart never re-edits the image file. The `rt_tables` routing name registration is best-effort (routing commands use the numeric table `100`, so nothing changes on a read-only rootfs).

**Read access after the privilege drop is fixed at build time.** The Alpine `privoxy` package ships `/etc/privoxy` as `0770 root:root` (files `0660`): once Privoxy drops to the `vpn` user it can no longer traverse the directory to re-read its `actionsfile`/`filterfile` (`can't load re_filterfile …: Permission denied`). On a writable root filesystem the old startup `chmod a+rx /etc/privoxy` masked this at runtime — impossible in read-only mode, so the Dockerfile now normalizes the permissions when the image is built (`chmod 0755` on the directory, `0644` on the config files and `templates/` error pages, plus an explicit `templdir` now that the runtime config lives in `/run`).

**Fail-closed startup probe** — if `/run` or `/tmp` is not writable (a read-only rootfs without its tmpfs mounts), the container exits immediately with the exact remediation (`docker run --tmpfs /run ...`) instead of dying later with cryptic `Read-only file system` errors from `dnsmasq`/`privoxy`/`unbound`. A non-writable `/var/tmp` or `/var/log` only logs a warning (metrics files / daemon logs are optional).

**Optional features under read-only mode:**

- **NetBird** (`ENABLE_NETBIRD=true`): `netbird up` writes its runtime config to `/etc/netbird/config.json` — add a tmpfs entry for `/etc/netbird` (the peer identity itself persists in the `/var/lib/netbird` volume).
- **DNSSEC** (`ENABLE_DNSSEC=true`): keep a writable volume or tmpfs on `/var/lib/unbound` (RFC 5011 anchor updates), as the example compose already does with the `unbound-anchor` volume.
- `/etc/resolv.conf` is a Docker bind mount, separate from the rootfs, and stays writable; the existing fallbacks are unchanged.

To revert to the previous (writable rootfs) behavior: set `read_only: false` in `docker-compose.yml`.

---

## Proxy Authentication (Optional)

By default, Privoxy listens on `0.0.0.0:PROXY_PORT` (default: `3128`) with **no authentication** — any client that can reach the port can use it. This is fine for isolated Docker networks or localhost-only setups.

When you set both `PROXY_USER` and `PROXY_PASS`, the container automatically activates **HTTP Basic Authentication**:

```
Client → tinyproxy :PROXY_PORT (Basic Auth check, 407 + native CONNECT) → Privoxy 127.0.0.1:PROXY_PORT+1 → VPN tunnel
```

**Example with PROXY_PORT=3128 (default):**
```
Client → tinyproxy :3128 (Basic Auth) → Privoxy 127.0.0.1:3129 → VPN tunnel
```

**Example with PROXY_PORT=8080:**
```
Client → tinyproxy :8080 (Basic Auth) → Privoxy 127.0.0.1:8081 → VPN tunnel
```

- **tinyproxy** acts as an authenticating forward proxy on port `PROXY_PORT` (the only publicly exposed port)
- **Privoxy** is moved to `127.0.0.1:PROXY_PORT+1` — unreachable from outside the container
- Credentials (`PROXY_USER`/`PROXY_PASS`) are stored **in clear text** in a `0600` tinyproxy config file generated at container startup (tinyproxy `BasicAuth` does not support hashing)
- The `Authorization` header is stripped before forwarding to Privoxy

### Enabling authentication

```bash
docker run \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun \
  -e PROXY_USER="alice" \
  -e PROXY_PASS="s3cr3t" \
  -e PROXY_PORT="3128" \
  -v ./vpn:/vpn:ro \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

Or in Docker Compose:

```yaml
environment:
  PROXY_USER: "alice"
  PROXY_PASS: "s3cr3t"
  PROXY_PORT: "3128"
```

### Using the authenticated proxy

```bash
# curl
curl --proxy http://alice:s3cr3t@127.0.0.1:3128 https://api.ipify.org

# wget
http_proxy=http://alice:s3cr3t@127.0.0.1:3128 wget -qO- https://api.ipify.org

# Environment variables
export HTTP_PROXY="http://alice:s3cr3t@127.0.0.1:3128"
export HTTPS_PROXY="http://alice:s3cr3t@127.0.0.1:3128"
```

> ⚠️ HTTP Basic Auth transmits credentials in base64 (not encrypted). Always combine with a network-level control (localhost binding, Docker internal network) in production. Use a strong, unique password.

### Secrets

To avoid passing secrets as plain environment variables, use file-based inputs:

- `PROXY_PASS_FILE`
- `TAILSCALE_AUTHKEY_FILE`
- `NETBIRD_SETUP_KEY_FILE`

Each variable must point to a readable file containing only the secret value. Restrict file permissions, for example: `chmod 600 /path/to/secret.txt`.

With Docker Compose, create the source files and uncomment the matching service
`secrets:` entries and top-level definitions in `docker-compose.yml`:

```yaml
services:
  openvpn-proxy:
    secrets:
      - proxy_pass
      - tailscale_authkey
      - netbird_setup_key
    environment:
      PROXY_PASS_FILE: /run/secrets/proxy_pass
      TAILSCALE_AUTHKEY_FILE: /run/secrets/tailscale_authkey
      NETBIRD_SETUP_KEY_FILE: /run/secrets/netbird_setup_key

secrets:
  proxy_pass:
    file: ./secrets/proxy_pass.txt
  tailscale_authkey:
    file: ./secrets/tailscale_authkey.txt
  netbird_setup_key:
    file: ./secrets/netbird_setup_key.txt
```

For `docker run`, mount each file directly and pass its container path with the
corresponding `*_FILE` variable. If both the direct value and its `_FILE`
counterpart are present, the file wins. Missing, unreadable or empty secret
files fail startup rather than silently falling back to an environment value.

### Without authentication — hardening options

| Mitigation | How |
|---|---|
| **Localhost only** | `-p 127.0.0.1:3128:3128` — only local processes can connect |
| **Internal Docker network** | Place containers on a named bridge, do not publish port `PROXY_PORT` on the host |
| **Host firewall** | Allow port `PROXY_PORT` only from trusted IPs via `iptables` / `ufw` |

---

## Supervision & Auto-Restart

The container runs a built-in supervisor loop (`start.sh`) that polls all services every **10 seconds**:

| Condition | Action |
|---|---|
| OpenVPN process died | Kills and restarts OpenVPN only. Waits up to 30s for routing. If restored → continue normally. If not → full restart. |
| OpenVPN routing still broken after restart | Full service restart (dnsmasq + iptables + Privoxy + tinyproxy + OpenVPN + Tailscale + NetBird) |
| Privoxy not listening on its port | Full service restart |
| tinyproxy auth proxy died or not listening (if enabled) | Full service restart |
| dnsmasq process died | Full service restart |
| DNS resolution via `127.0.0.1` fails | Full service restart |
| Tailscale process died (if enabled) | Full service restart |
| NetBird process died (if enabled) | Full service restart |
| unbound process died or not listening on `:5053` (if DoT enabled) | Full service restart |
| Metrics endpoint (`socat`) died (if metrics enabled) | Logged only — non-critical |
| DoT IP refresh loop died | Logged only — refreshed on next full restart cycle |

Restart delay uses **exponential backoff**: 5s, 10s, 15s, … capped at **60s**. The counter resets after a successful monitoring cycle.

---

## Healthcheck

The image declares a native `HEALTHCHECK` in the `Dockerfile` — no configuration needed:

```dockerfile
HEALTHCHECK --interval=30s --timeout=20s --start-period=30s --retries=3 \
  CMD /usr/local/bin/healthcheck.sh || exit 1
```

`healthcheck.sh` runs the following checks in order:

1. **VPN process** — verifies `openvpn` is running (or that the `wg0` interface exists when `VPN_TYPE=wireguard`).
2. **Routing** — the tunnel interface (`tun+`/`tap+`) is present and used for routing.
3. **Local DNS resolution** — tests DNS resolution via `127.0.0.1`.
4. **External HTTP proxy connectivity** — a real request to `PROXY_TEST_URL` (default: Google Connectivity Check, expects 204) through Privoxy. No fallback chain: a Privoxy error page (502/503) must not count as healthy.

All checks are self-contained — `nc`, `curl`, and `openvpn` are all installed in the image.

---

## Tailscale Integration (Optional)

Tailscale is installed inside the image by default. The supervisor checks for `tailscaled` at startup and silently skips it if `ENABLE_TAILSCALE` is not `true`.

### Connecting step by step

1. **Create an auth key** in the Tailscale admin console: [login.tailscale.com/admin/settings/keys](https://login.tailscale.com/admin/settings/keys) → *Generate auth key*.
   - Prefer a **reusable** key (a non-reusable key is consumed on its first use) and attach the tags your node needs.
   - Auth keys **expire** (90 days by default) — set a longer expiration for a container that runs unattended.
2. **Configure the environment** (in `.env`, see `.env.example`, or directly in `docker-compose.yml`):
   ```sh
   ENABLE_TAILSCALE=true
   TAILSCALE_AUTHKEY="tskey-auth-xxxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
   # Optional:
   # TAILSCALE_HOSTNAME="vpn-proxy"
   # TAILSCALE_ACCEPT_ROUTES=true          # or pass --accept-routes via TAILSCALE_FLAGS
   # TAILSCALE_ADVERTISE_EXIT_NODE=true
   ```
3. **Start the container** (see [Basic Tailscale usage](#basic-tailscale-usage)). The supervisor starts `tailscaled` once the VPN tunnel is healthy and then runs `tailscale up` with the key (passed via `--auth-key=file:...`, never on a command line).
4. **Verify the connection** from the host:
   ```sh
   docker exec vpn_proxy tailscale --socket=/var/run/tailscale/tailscaled.sock status
   # → 100.x.y.z  vpn-proxy  ...   (this node)
   # → other peers with their tailnet IPs

   docker exec vpn_proxy tailscale --socket=/var/run/tailscale/tailscaled.sock status --json | grep -o '"BackendState":"[^"]*"'
   # → "BackendState":"Running"

   docker exec vpn_proxy ip -4 addr show tailscale0 | grep inet
   # → inet 100.x.y.z/...   (the node's tailnet IP)
   ```
   The JSON logs show `{"component":"start_tailscale","msg":"Starting Tailscale"}` with no WARN. Then test the mesh (forwarded through the VPN tunnel by the kill switch):
   ```sh
   docker exec vpn_proxy ping <peer-tailnet-ip>
   ```
5. **Troubleshooting**:
   - `invalid key: API key does not exist` in `/var/log/tailscaled.log` (or `/var/log/tailscale-up.log`) → the auth key is expired, revoked or wrong. Generate a new one, update `TAILSCALE_AUTHKEY`, recreate the container. The node stays in `NeedsLogin` until a valid key is used.
   - `tailscale daemon socket not ready after wait window` → the daemon was slow to open its socket; fixed by the pinned Tailscale 1.106.6 (see CHANGELOG).
   - Advertising an exit node: approve it in the admin console (Machines) unless the key has auto-approval.
   - To avoid re-authenticating on every container recreation, persist the identity — see [Persist Tailscale identity](#persist-tailscale-identity).

### Basic Tailscale usage

```sh
docker run \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun \
  --rm \
  -e ENABLE_TAILSCALE=true \
  -e TAILSCALE_AUTHKEY="tskey-auth-xxxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" \
  -v ./vpn:/vpn:ro \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

### Tailscale as a VPN exit node

When `TAILSCALE_ADVERTISE_EXIT_NODE=true`, all Tailscale clients that select this node as their exit will have their traffic routed through the OpenVPN tunnel.

> **Note:** This requires kernel IP forwarding. Pass the sysctls at the container/compose level. The container no longer tries to change these sysctls at runtime, because many container runtimes mount that part of `/proc` read-only.

```sh
docker run \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun \
  --rm \
  --sysctl net.ipv4.ip_forward=1 \
  --sysctl net.ipv6.conf.all.forwarding=1 \
  -e ENABLE_TAILSCALE=true \
  -e TAILSCALE_AUTHKEY="tskey-auth-xxxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" \
  -e TAILSCALE_ADVERTISE_EXIT_NODE=true \
  -e TAILSCALE_HOSTNAME="my-vpn-exit-node" \
  -v ./vpn:/vpn:ro \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

After the container starts, **approve the exit node** in the Tailscale admin console (or pass `--advertise-exit-node` via `TAILSCALE_FLAGS` if auto-approval is enabled on your tailnet).

If `TAILSCALE_AUTHKEY` is omitted but `/var/lib/tailscale/tailscaled.state` already exists, the supervisor now reuses the persisted identity and still runs `tailscale up` to refresh hostname/routes/exit-node settings.

### Persist Tailscale identity

Mount the `/var/lib/tailscale` volume so the node doesn't re-authenticate on every container recreation:

```yaml
volumes:
  - tailscale-state:/var/lib/tailscale
  - ./vpn:/vpn:ro
```

### Client log uploads (TAILSCALE_NO_LOGS_NO_SUPPORT)

By default, the container starts `tailscaled` with `--no-logs-no-support`: the client does not upload debug logs to `log.tailscale.com`, and Tailscale's technical support is disclaimed for the node. Debug output stays local (`/var/log/tailscaled.log` and `/var/log/tailscale-up.log`). Set `TAILSCALE_NO_LOGS_NO_SUPPORT=false` to restore the upstream default if you need support diagnostics or richer client logs.

Scope and limits:

- This only covers the **client's debug log uploads**. The coordination server still sees what any managed mesh must process to function: node identity, machine names, IP addresses, and the connection graph (who talks to whom, when). That metadata cannot be opted out of on a tailnet hosted by Tailscale; only a self-hosted coordination server (e.g. headscale) removes it from their infrastructure.
- The flag changes nothing else: no firewall rule, port or route is opened or closed, and the VPN tunnel posture is unchanged.

### Post-quantum tunnel encryption

Since the pinned **Tailscale 1.106.6**, device-to-device tunnels get post-quantum protection out of the box: when **both peers run v1.106 or later**, the WireGuard handshake automatically adds an ephemeral **ML-KEM-768** key agreement on top of the standard X25519 exchange (hybrid Noise IKhfs handshake). No configuration is needed; session keys stay confidential unless an attacker breaks both WireGuard and ML-KEM-768, which protects recorded traffic against "harvest now, decrypt later" attacks.

- **Requirement:** every device in the tailnet must run Tailscale >= 1.106. A connection with an older peer silently falls back to the standard WireGuard handshake (still classically secure, but not post-quantum).
- Still classical for now: the connection to the Tailscale coordination server, `tailscale cert` certificates, and Tailnet Lock signatures.
- This protects the **mesh overlay** only; the underlying VPN provider tunnel (OpenVPN or WireGuard, `VPN_TYPE`) uses classical cryptography.
---

## NetBird Integration (Optional)

[NetBird](https://netbird.io) is an open-source, WireGuard®-based mesh VPN and a self-hostable alternative to Tailscale. The `netbird` binary is installed inside the image (pinned release, SHA256-verified); the supervisor starts it in **foreground mode** only when `ENABLE_NETBIRD=true` and the VPN tunnel is healthy, and skips it silently otherwise.

### Connecting step by step

1. **Create a setup key** in the NetBird dashboard: *Setup Keys* → *Add Key*. Pick the peer group and an expiration; choose **reusable** if the container may be recreated (non-reusable keys are single-use and keys can expire).
   - Self-hosted NetBird: create the key on your own management server and note its URL for `NETBIRD_MANAGEMENT_URL`.
2. **Configure the environment** (in `.env`, see `.env.example`, or in `docker-compose.yml`) plus the runtime prerequisites (`--cap-add=NET_ADMIN`, recommended `SYS_ADMIN`/`SYS_RESOURCE`, `--device /dev/net/tun`, `/var/lib/netbird` volume, and `hostname:` to name the peer):
   ```sh
   ENABLE_NETBIRD=true
   NETBIRD_SETUP_KEY="AABBCCDDEEFF-0123456789"
   # Self-hosted only (default: NetBird cloud https://api.netbird.io:443):
   # NETBIRD_MANAGEMENT_URL="https://netbird.example.com:443"
   ```
3. **Start the container** (see [Basic NetBird usage](#basic-netbird-usage)). The supervisor runs `netbird up --foreground-mode` once the VPN tunnel is healthy; the setup key is passed through the daemon's `NB_SETUP_KEY` environment variable only (never on a command line, nothing sensitive in `ps`).
4. **Verify the connection** from the host (the client runs in foreground mode, so there is no local daemon socket: `netbird status` / `netbird up` invoked through `docker exec` cannot talk to it — check the dashboard and the logs instead):
   ```sh
   docker logs vpn_proxy 2>&1 | grep start_netbird
   # → {"component":"start_netbird","msg":"starting netbird in foreground mode"}
   ```
   The container must appear in the NetBird dashboard (*Peers*) with its NetBird IP. The JSON logs show `{"component":"start_netbird","msg":"Starting NetBird"}`; the daemon log is `/var/log/netbird.log`. Then test the mesh (forwarded through the VPN tunnel by the kill switch):
   ```sh
   docker exec vpn_proxy ping <peer-netbird-ip>
   ```
5. **Troubleshooting**:
   - Setup key rejected or expired → check `/var/log/netbird.log`, generate a new key in the dashboard, update `NETBIRD_SETUP_KEY`, recreate the container.
   - `no setup key and no persisted state - skipping 'netbird up'` (WARN) → set `NETBIRD_SETUP_KEY`, or mount `/var/lib/netbird` so the persisted identity is reused without a key.
   - Self-hosted: `NETBIRD_MANAGEMENT_URL` must point at your management server; the cloud default is `https://api.netbird.io:443`.
   - Healthcheck fails with `routing is not active on tunnel interface` while the tunnel is up → the container received a mesh network route (e.g. a routing peer's `0.0.0.0/0`). The image passes `--disable-client-routes` by default; check the route's distribution groups in the NetBird management, or opt in with `NETBIRD_ACCEPT_CLIENT_ROUTES=true` only if the container must route through the mesh.
   - Privoxy answers `404 - No such Domain` on every request / the container stays `unhealthy` → NetBird's DNS management took over `/etc/resolv.conf`. The image passes `--disable-dns` by default; if you opted in with `NETBIRD_ACCEPT_DNS=true` without mesh DNS routes being configured, set it back to `false` and recreate the container.

### Basic NetBird usage

```sh
docker run \
  --cap-add=NET_ADMIN \
  --cap-add=SYS_ADMIN \
  --cap-add=SYS_RESOURCE \
  --device /dev/net/tun \
  --rm \
  -e ENABLE_NETBIRD=true \
  -e NETBIRD_SETUP_KEY="AABBCCDDEEFF-0123456789" \
  -v ./vpn:/vpn:ro \
  -v netbird-data:/var/lib/netbird \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

Notes:

- The setup key is passed to the client through its environment (`NB_SETUP_KEY`) and **never appears on a command line** (nothing sensitive in `ps` output).
- The peer name registered in NetBird comes from the **container hostname** — set `hostname:` in docker-compose (or `--hostname` with `docker run`) to name the peer.
- `SYS_ADMIN` and `SYS_RESOURCE` are recommended by NetBird in addition to `NET_ADMIN` (eBPF / raw sockets).
- For **self-hosted** NetBird, set `NETBIRD_MANAGEMENT_URL` (e.g. `https://netbird.example.com:443`). Empty = NetBird cloud (`https://api.netbird.io:443`).
- By default the image passes `--disable-dns` to `netbird up`: dnsmasq remains the only resolver (DNS leak protection, blocklist, kill switch). `NETBIRD_ACCEPT_DNS=true` is the explicit opt-in for mesh DNS routes.
- By default the image also passes `--disable-client-routes`: mesh network routes never override the VPN tunnel default route. `NETBIRD_ACCEPT_CLIENT_ROUTES=true` is the explicit opt-in for mesh network routes.

### Docker Compose

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    hostname: vpn-proxy          # peer name in NetBird
    cap_add:
      - NET_ADMIN
      - SYS_ADMIN              # recommended by NetBird
      - SYS_RESOURCE           # recommended by NetBird
    devices:
      - /dev/net/tun
    volumes:
      - ./vpn:/vpn:ro
      - netbird-data:/var/lib/netbird
    environment:
      ENABLE_NETBIRD: "true"
      NETBIRD_SETUP_KEY: "AABBCCDDEEFF-0123456789"
      # Self-hosted only (default: NetBird cloud):
      # NETBIRD_MANAGEMENT_URL: "https://netbird.example.com:443"

volumes:
  netbird-data:
```

### Routing the NetBird network through the VPN

The kill switch allows forwarding between the NetBird interface (`wt0`) and the VPN tunnel (`tun+`/`tap+`/`wg+`), in IPv4 and IPv6. Configure this container as a **routing peer** in the NetBird dashboard (network routes) and peers will reach the internet through the VPN tunnel. Kernel IP forwarding must be enabled — same sysctls as the Tailscale exit node:

```yaml
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv6.conf.all.forwarding=1
```

> **Note:** Reaching the HTTP proxy from NetBird peers requires `ALLOW_EXTERNAL_PROXY_ACCESS=true` (same behavior as tailnet access).

### Persist NetBird identity

Mount `/var/lib/netbird` so the peer doesn't re-register on every container recreation. Once the state exists, `NETBIRD_SETUP_KEY` can be removed — the client reuses the persisted identity (`netbird up` without a key).

### Post-quantum tunnel encryption (opt-in)

The pinned **NetBird 0.86.1** ships the native, opt-in **ML-KEM key exchange** that upstream announced as the replacement for Rosenpass: the peers derive the WireGuard pre-shared key from a hybrid **X25519 + ML-KEM-1024** exchange (about 3.2 KB, rotated at every WireGuard rekey), so traffic recorded today cannot be decrypted later by a quantum computer as long as either primitive holds. It is still **experimental and off by default**; enable it with the dedicated environment variables (validated booleans appended to `netbird up` by the supervisor), or equivalently through raw `NETBIRD_FLAGS`:
  ```sh
  # permissive: the tunnel comes up right away and switches to the post-quantum
  # key once the exchange completes; peers without ML-KEM keep working
  NETBIRD_PQ_MLKEM=true
  # strict: no traffic flows until the post-quantum key is in place
  NETBIRD_PQ_MLKEM=true
  NETBIRD_PQ_MLKEM_STRICT=true
  # equivalent raw flags (appended verbatim to "netbird up"):
  # NETBIRD_FLAGS="--enable-pq-mlkem --pq-mlkem-strict"
  ```

`NETBIRD_PQ_MLKEM_STRICT=true` without `NETBIRD_PQ_MLKEM=true` is rejected by
startup validation because the strict flag is invalid without ML-KEM.

- **Both peers must run NetBird >= 0.85.0.** Peers in off mode keep working with each other and with permissive peers, but not with strict peers; enable strict only once every peer it must reach runs ML-KEM.
- Enabling ML-KEM turns the deprecated **Rosenpass** (`--enable-rosenpass`, deprecated upstream since v0.82.0) off on that peer; the two exchanges cannot run at the same time.
- Only the pre-shared key is post-quantum: peer authentication still relies on the WireGuard keys and Signal's X25519 end-to-end encryption. The **control plane** (Management / Signal / Relay) already negotiates post-quantum TLS (ML-KEM) since NetBird v0.60.3.
- As with Tailscale, this concerns the **mesh overlay** only; the VPN provider tunnel itself uses classical cryptography.
### Telemetry and anonymous metrics

The NetBird client pinned in this image (0.86.1) ships **no client-side telemetry**:

- Its only metrics feature, `--enable-local-metrics`, is opt-in (off by default) and listens on the container's loopback by default: a local Prometheus scrape of connection state (peers, latency, P2P vs relay), never an upload.
- The usage counters NetBird calls *anonymous metrics* (number of peers, rules, OS distribution; no IP addresses) are produced by the **management service**, not the client. On a self-hosted deployment, disable them on the management container with `--disable-anonymous-metrics=true`; on the NetBird cloud they cannot be turned off from a peer.
- As with Tailscale, the coordination plane still processes what a managed mesh needs to route (peer identities, addresses, connection events).

For comparison, the Tailscale integration reduces its own footprint with `TAILSCALE_NO_LOGS_NO_SUPPORT` (see [Client log uploads](#client-log-uploads-tailscale_no_logs_no_support)).

### Tailscale or NetBird?

Both can run simultaneously (`ENABLE_TAILSCALE=true` + `ENABLE_NETBIRD=true`), but running two mesh VPNs in one container is unusual — pick one unless you really need both. The supervisor logs a warning when both are enabled.

On post-quantum security: Tailscale >= 1.106 protects tunnels automatically, while NetBird offers the opt-in ML-KEM exchange above (both peers on 0.85.0+).

---

## Docker Compose Examples

> **Note:** the root `docker-compose.yml` loads an optional `.env` file via `env_file: [{path: .env, required: false}]`. The `required: false` syntax needs **Docker Compose >= 2.24** — with an older Compose, remove the `env_file:` block and keep the variables directly in the `environment:` section (or upgrade Compose).

### Minimal — OpenVPN + Proxy only

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 128M
    cap_add:
      - NET_ADMIN
    devices:
      - "/dev/net/tun"
    volumes:
      - ./vpn:/vpn:ro
    ports:
      # Bind to localhost only — prevents external machines from using the proxy
      - "127.0.0.1:3128:3128"
    environment:
      DNS_SERVER_1: "94.140.14.14"
      DNS_SERVER_2: "94.140.15.15"
```

### With proxy authentication

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 192M   # tinyproxy front-end requires a bit more memory
    cap_add:
      - NET_ADMIN
    devices:
      - "/dev/net/tun"
    volumes:
      - ./vpn:/vpn:ro
    ports:
      - "3128:3128"   # safe to expose publicly — auth required
    environment:
      PROXY_USER: "alice"
      PROXY_PASS: "s3cr3t"
      DNS_SERVER_1: "94.140.14.14"
      DNS_SERVER_2: "94.140.15.15"
```

### With DNS-over-TLS + Metrics + Capability Drop

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 128M
    cap_add:
      - NET_ADMIN
    devices:
      - "/dev/net/tun"
    volumes:
      - ./vpn:/vpn:ro
      # Optional: certificate pinning for DoT
      # - ./my-dot-ca.pem:/vpn/dot-ca.pem:ro
    ports:
      - "127.0.0.1:3128:3128"
    environment:
      ENABLE_DOT: "true"
      DOT_DNS_SERVERS: "tls://dns.adguard-dns.com tls://cloudflare-dns.com"
      DOT_IP_REFRESH_INTERVAL: "3600"
      ENABLE_DNSSEC: "false"
      # DOT_TLS_CERT_BUNDLE: "/vpn/dot-ca.pem"
      # DNS_SPLIT: "corp.local=10.0.0.53"
      ENABLE_METRICS: "true"
```

### With DNS Blocklist (strict filtering)

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 192M   # Blocklist compilation requires extra memory
    cap_add:
      - NET_ADMIN
    devices:
      - "/dev/net/tun"
    volumes:
      - ./vpn:/vpn:ro
      - blocklist-cache:/tmp  # Optional: persist compiled blocklists across restarts
      - unbound-anchor:/var/lib/unbound  # DNSSEC root trust anchor + RFC 5011 state
    ports:
      - "127.0.0.1:3128:3128"
    environment:
      # DNS Blocklist configuration
      ENABLE_DNS_BLOCKLIST: "true"
      DNS_BLOCKLIST_URLS: >
        https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
        https://adaway.org/hosts.txt
      DNS_BLOCKLIST_REFRESH_INTERVAL: "86400"    # Daily refresh
      DNS_BLOCKLIST_MIN_AGE: "3600"              # At least 1 hour old to refresh
      DNS_BLOCKLIST_ALLOWLIST: "trusted.local,example.com"

volumes:
  blocklist-cache:
  unbound-anchor:
```

### Full — DoT + DNS Blocklist + Tailscale exit node

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 256M
    cap_add:
      - NET_ADMIN
    devices:
      - "/dev/net/tun"
    sysctls:
      net.ipv4.ip_forward: "1"
      net.ipv6.conf.all.forwarding: "1"
    volumes:
      - ./vpn:/vpn:ro
      - tailscale-state:/var/lib/tailscale
      - blocklist-cache:/tmp
      - unbound-anchor:/var/lib/unbound
    ports:
      - "3128:3128"
    environment:
      # DoT + DNSSEC
      ENABLE_DOT: "true"
      DOT_DNS_SERVERS: "tls://dns.adguard-dns.com"
      DOT_IP_REFRESH_INTERVAL: "3600"
      ENABLE_DNSSEC: "false"

      # DNS Blocklist
      ENABLE_DNS_BLOCKLIST: "true"
      DNS_BLOCKLIST_URLS: >
        https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
        https://adaway.org/hosts.txt
      DNS_BLOCKLIST_REFRESH_INTERVAL: "86400"
      DNS_BLOCKLIST_ALLOWLIST: "trusted.local"

      # Tailscale exit node
      ENABLE_TAILSCALE: "true"
      TAILSCALE_AUTHKEY: "tskey-auth-xxxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      TAILSCALE_HOSTNAME: "my-vpn-exit-node"
      TAILSCALE_ADVERTISE_EXIT_NODE: "true"

      # Proxy auth
      PROXY_USER: "alice"
      PROXY_PASS: "s3cr3t"

      # Metrics
      ENABLE_METRICS: "true"

volumes:
  tailscale-state:
  blocklist-cache:
  unbound-anchor:
```

### Full — OpenVPN + Proxy auth + Tailscale exit node

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 256M   # Tailscale + tinyproxy require extra memory
    cap_add:
      - NET_ADMIN
    devices:
      - "/dev/net/tun"
    sysctls:
      net.ipv4.ip_forward: "1"
      net.ipv6.conf.all.forwarding: "1"
    volumes:
      - ./vpn:/vpn:ro
      - tailscale-state:/var/lib/tailscale
    ports:
      - "3128:3128"
    environment:
      ENABLE_TAILSCALE: "true"
      TAILSCALE_AUTHKEY: "tskey-auth-xxxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      TAILSCALE_HOSTNAME: "my-vpn-exit-node"
      TAILSCALE_ADVERTISE_EXIT_NODE: "true"
      PROXY_USER: "alice"
      PROXY_PASS: "s3cr3t"
      DNS_SERVER_1: "94.140.14.14"
      DNS_SERVER_2: "94.140.15.15"

volumes:
  tailscale-state:
```

### Multi-container — Another container routing through the VPN

Route another service's traffic through the VPN without giving it `NET_ADMIN`:

```yaml
services:
  vpnproxy:
    image: titidnh/openvpn_client_proxy:latest
    container_name: vpn_proxy
    restart: unless-stopped
    mem_limit: 128M
    cap_add:
      - NET_ADMIN
    devices:
      - "/dev/net/tun"
    volumes:
      - ./vpn:/vpn:ro
    ports:
      - "3128:3128"

  myapp:
    image: curlimages/curl:latest
    depends_on:
      vpnproxy:
        condition: service_healthy
    environment:
      # Without auth:
      HTTP_PROXY: "http://vpn_proxy:3128"
      HTTPS_PROXY: "http://vpn_proxy:3128"
      # With auth:
      # HTTP_PROXY: "http://alice:s3cr3t@vpn_proxy:3128"
      # HTTPS_PROXY: "http://alice:s3cr3t@vpn_proxy:3128"
    command: ["curl", "-s", "https://api.ipify.org"]
```

---

## Build

Build the image locally:

```sh
docker build -t openvpn-client-proxy:latest .
```

Build for multiple architectures (requires Buildx):

```sh
docker buildx build \
  --platform linux/amd64,linux/arm64,linux/arm/v7 \
  -t openvpn-client-proxy:latest \
  --push .
```

The Tailscale version is pinned in the `Dockerfile` (`TAILSCALE_VERSION`) and each downloaded archive is verified against a SHA256 checksum (`TAILSCALE_SHA256_AMD64` / `TAILSCALE_SHA256_ARM64` / `TAILSCALE_SHA256_ARM`). The build fails if the checksum does not match. To use another version, pass the version **and** its checksums, taken from `https://pkgs.tailscale.com/stable/tailscale_<version>_<arch>.tgz.sha256`:

```sh
docker build \
  --build-arg TAILSCALE_VERSION=<version> \
  --build-arg TAILSCALE_SHA256_AMD64=<sha256 of the amd64 archive> \
  --build-arg TAILSCALE_SHA256_ARM64=<sha256 of the arm64 archive> \
  --build-arg TAILSCALE_SHA256_ARM=<sha256 of the arm archive> \
  -t openvpn-client-proxy:latest .
```

The NetBird binary is pinned the same way (`NETBIRD_VERSION`, verified against `NETBIRD_SHA256_AMD64` / `NETBIRD_SHA256_ARM64` / `NETBIRD_SHA256_ARM`, checksums taken from the `netbird_<version>_checksums.txt` asset on the [NetBird releases page](https://github.com/netbirdio/netbird/releases)). On `linux/arm/v7` NetBird publishes no `arm` archive for the main binary — the `linux_armv6` asset (GOARM=6, runs natively on armv7 CPUs) is selected instead:

```sh
docker build \
  --build-arg NETBIRD_VERSION=<version> \
  --build-arg NETBIRD_SHA256_AMD64=<sha256 of the amd64 archive> \
  --build-arg NETBIRD_SHA256_ARM64=<sha256 of the arm64 archive> \
  --build-arg NETBIRD_SHA256_ARM=<sha256 of the linux_armv6 archive> \
  -t openvpn-client-proxy:latest .
```

The CI/CD pipeline (`.github/workflows/docker-publish.yml`) automatically builds and pushes to Docker Hub on every push to `main` or on version tags (`v*`).

---

## Using the Proxy

Once the container is running and healthy, configure any HTTP-proxy-aware client to use `http://127.0.0.1:3128`.

If authentication is enabled (`PROXY_USER` + `PROXY_PASS`), include the credentials in the proxy URL: `http://user:pass@127.0.0.1:3128`.

### curl

```sh
# Without auth
curl --proxy http://127.0.0.1:3128 https://api.ipify.org

# With auth
curl --proxy http://alice:s3cr3t@127.0.0.1:3128 https://api.ipify.org
```

### wget

```sh
# Without auth
http_proxy=http://127.0.0.1:3128 https_proxy=http://127.0.0.1:3128 \
  wget -qO- https://api.ipify.org

# With auth
http_proxy=http://alice:s3cr3t@127.0.0.1:3128 \
https_proxy=http://alice:s3cr3t@127.0.0.1:3128 \
  wget -qO- https://api.ipify.org
```

### Environment variables (Linux/macOS)

```sh
export HTTP_PROXY="http://127.0.0.1:3128"
export HTTPS_PROXY="http://127.0.0.1:3128"
export NO_PROXY="localhost,127.0.0.1"
```

### Browser (Firefox)

Go to **Settings → Network Settings → Manual proxy configuration**:
- HTTP Proxy: `127.0.0.1` — Port: `3128`
- Check **Also use this proxy for HTTPS**

If auth is enabled, Firefox will prompt for credentials on first use.

### Python (requests)

```python
import requests

proxies = {
    "http":  "http://127.0.0.1:3128",       # or http://alice:s3cr3t@127.0.0.1:3128
    "https": "http://127.0.0.1:3128",
}

r = requests.get("https://api.ipify.org", proxies=proxies)
print(r.text)  # → your VPN exit IP
```

---

## Firewall & Network Access Control

### Default Behavior: Proxy Only Accessible Locally

By default, the HTTP proxy (port `PROXY_PORT`, default: `3128`) is **firewall-restricted** and only accessible from:

- **Same Docker network**: Other containers on the host
- **Established connections**: Return traffic from existing connections (`ESTABLISHED,RELATED` states)

This is a **security-by-default** design. External traffic to the proxy port is blocked by the container's iptables rules.

The recursive DNS resolver port (`RECURSIVE_DNS_PORT`, default 5335, `ENABLE_DNS_RECURSIVE=true`) follows the same posture: INPUT is opened only for the Docker network subnet by default, and for the LAN only with the explicit `ALLOW_EXTERNAL_RECURSIVE_ACCESS=true` opt-in (see [Recursive DNS Resolver](#recursive-dns-resolver-optional)).

#### Symptom: Cannot Access Proxy from Another Physical Host

```
Host A (RPi1): Container running, proxy at 192.168.1.100:3128 ✓ (local access works)
Host B (RPi2): Tries to curl --proxy http://192.168.1.100:3128 ✗ FAILS
```

The connection is rejected at Host A's firewall because Host B's IP is outside the Docker network subnet.

### Solution: Enable External Proxy Access

Set `ALLOW_EXTERNAL_PROXY_ACCESS=true` to allow connections from any interface:

#### Docker CLI

```bash
docker run \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun \
  -e ALLOW_EXTERNAL_PROXY_ACCESS=true \
  -e PROXY_PORT=3128 \
  -v ./vpn:/vpn:ro \
  -p 3128:3128 \
  titidnh/openvpn_client_proxy:latest
```

#### Docker Compose

```yaml
environment:
  ALLOW_EXTERNAL_PROXY_ACCESS: "true"
  PROXY_PORT: "3128"
```

> ⚠️ **`ALLOW_EXTERNAL_PROXY_ACCESS=true` now requires `PROXY_USER` and `PROXY_PASS`.**
> Without credentials the container refuses to start with:
> `refusing to start an open proxy`.
>
> **Explicit override (bypass the check):** if you deliberately want an
> **unauthenticated** proxy reachable from outside (trusted LAN, isolated
> network), set:
>
> ```yaml
> environment:
>   ALLOW_EXTERNAL_PROXY_ACCESS: "true"
>   ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY: "true"   # bypass: open proxy, no auth
>   PROXY_PORT: "3128"
> ```
>
> A `WARN` log (`OPEN PROXY: external access enabled WITHOUT authentication`)
> confirms the override is active. Anyone who can reach the port can use
> your VPN — restrict access at the network level (VLAN, firewall rule,
> `ports:` bound to a specific LAN IP).

Now the proxy is accessible from other hosts on your network:

```bash
# From Host B (RPi2)
curl --proxy http://192.168.1.100:3128 https://api.ipify.org
# ✓ Returns VPN's exit IP
```

### iptables Rules Applied

**When `ALLOW_EXTERNAL_PROXY_ACCESS=false` (default):**

```
iptables -P INPUT DROP
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -s <docker_network> -j ACCEPT  # Only Docker network
```

→ Result: External hosts are rejected.

**When `ALLOW_EXTERNAL_PROXY_ACCESS=true`:**

```
iptables -P INPUT DROP
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -s <docker_network> -j ACCEPT
iptables -A INPUT -p tcp --dport ${PROXY_PORT} -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT  # ← NEW rule
```

→ Result: External hosts can open new TCP connections to port `${PROXY_PORT}`.

### ⚠️ Security Considerations

**Only enable `ALLOW_EXTERNAL_PROXY_ACCESS=true` if:**

1. Your network is **trusted** (e.g., isolated home network, VPN-protected corporate network)
2. You understand that **anyone with network access** to your host can use the proxy
3. The proxy itself is protected by **authentication** (set `PROXY_USER` + `PROXY_PASS`) if exposed to untrusted networks

**Do NOT enable this on:**

- Public WiFi networks
- Cloud instances with public IPs
- DMZs or exposed networks

### Verifying the Firewall State

Check if the proxy port is open:

```bash
# From inside the container
docker exec <container> iptables -L INPUT -n | grep ${PROXY_PORT}

# From a remote host (replace with your actual port, e.g., 3128, 8080)
nc -zv 192.168.1.100 3128
# open: means ALLOW_EXTERNAL_PROXY_ACCESS=true (or similar rule present)
# closed: means default firewall (restricted to Docker network)
```

---

## Troubleshooting

### The container starts but `curl` returns no IP / connection refused

1. Check that the VPN tunnel is up: `docker logs vpn_proxy | grep "public IP via VPN"`
2. Verify the sentinel file exists: `docker exec vpn_proxy ls /tmp/vpn_healthy`
3. Confirm the proxy is listening: `docker exec vpn_proxy nc -z 127.0.0.1 3128 && echo OK`


### `407 Proxy Authentication Required`

Auth is enabled but credentials are missing from the proxy URL. Add `user:pass@` to the URL:

```sh
curl --proxy http://alice:s3cr3t@127.0.0.1:3128 https://api.ipify.org
```

Verify the auth proxy started correctly:

```sh
docker logs vpn_proxy | grep tinyproxy
docker exec vpn_proxy ps w | grep tinyproxy
```

### `tun: Operation not permitted`

The host kernel is missing the `tun` module or `/dev/net/tun` is not available:

```sh
modprobe tun
ls -la /dev/net/tun   # should show crw-rw-rw-
```

If using Synology NAS or similar, enable the TUN driver in the kernel module management.

### `AUTH_FAILED` or `TLS handshake failed`

- Double-check `vpn.auth` — no extra spaces, correct username/password on separate lines
- Verify that `ca.crt`, `client.crt`, `client.key` are present in `/vpn` if referenced by `vpn.conf`
- Test the config outside Docker: `sudo openvpn --config vpn.conf`

### DNS not resolving inside the container

```sh
docker exec vpn_proxy nslookup example.com 127.0.0.1
```

If it fails, test the dnsmasq configuration:

```sh
docker exec vpn_proxy dnsmasq --test --conf-file=/run/dnsmasq.conf
```

### `/etc/resolv.conf` is read-only

The entrypoint handles this automatically via `mount --bind`. If it still fails, check your Docker runtime's `--read-only` or `--mount` flags.

### DoT not working / DNS resolution fails with `ENABLE_DOT=true`

Check that unbound started and is listening:

```sh
docker logs <container> | grep unbound
docker exec <container> nc -z 127.0.0.1 5053 && echo "unbound OK"
```

Test the DoT chain directly:

```sh
# Should resolve via dnsmasq → unbound → DoT server
docker exec <container> nslookup example.com 127.0.0.1

# Should FAIL — external port 53 is blocked when DoT is active
docker exec <container> nslookup example.com 8.8.8.8
```

Check the generated unbound config:

```sh
docker exec <container> cat /run/unbound/unbound.conf
docker exec <container> unbound-checkconf /run/unbound/unbound.conf
```

### DNS Blocklist not blocking / failed to load

Check if the blocklist loaded successfully:

```sh
docker logs <container> | grep "blocklist\|dns_blocklist"
# → {"component":"dns_blocklist","msg":"loaded 50000 domains"}
```

Verify the blocklist files were created:

```sh
# Check if compiled blocklist exists
docker exec <container> ls -lh /tmp/blocklist.*

# View a sample of domains
docker exec <container> head -20 /tmp/blocklist.hosts
```

If the blocklist exists but domains are not being blocked:

1. **Verify dnsmasq reloaded the config**:
   ```sh
   docker exec <container> cat /run/dnsmasq.conf | grep "addn-hosts"
   ```

2. **Test a known blocked domain**:
   ```sh
   docker exec <container> nslookup ads.google.com 127.0.0.1
   # Should return 0.0.0.0 or 127.0.0.1 (sinkhole response)
   ```

3. **Check if the domain is in the allowlist**:
   ```sh
   docker exec <container> grep -F "example.com" /tmp/blocklist.allowlist
   ```

### DNS Blocklist download failure / cache fallback

If blocklist URLs are unreachable, the container falls back to cached copies. Check logs:

```sh
docker logs <container> | grep -i "download\|cache\|blocklist"
# → {"component":"dns_blocklist","msg":"download failed, using cache from 2025-01-15T10:23:01Z"}
```

To manually retry the download:

```sh
docker exec <container> curl -sL -o /tmp/test.list "https://example.com/blocklist.txt"
docker exec <container> wc -l /tmp/test.list
```

If all blocklist URLs fail to download:

1. Check container internet connectivity:
   ```sh
   docker exec <container> curl -sL https://www.google.com -I
   ```

2. Check if the URLs are reachable:
   ```sh
   docker exec <container> curl -sL -I "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
   ```

3. Disable blocklist and confirm other DNS functions work:
   ```yaml
   ENABLE_DNS_BLOCKLIST: "false"
   ```

### DNS Blocklist too large / memory issues

If the compiled blocklist is very large (>100MB), consider:

1. **Use fewer sources**:
   ```yaml
   DNS_BLOCKLIST_URLS: "https://adaway.org/hosts.txt"
   ```

2. **Use dnsmasq-format sources when available** (`local=/domain/` lists such as HaGeZi dnsmasq): they parse faster and avoid extra conversion overhead.

3. **Increase container memory**:
   ```yaml
   deploy:
     resources:
       limits:
         memory: 256M
   ```

4. **Monitor compiled list size**:
   ```sh
   docker exec <container> du -h /tmp/blocklist.*
   ```

### False positives — legitimate domain blocked

Add the domain to the allowlist and restart/refresh:

```yaml
DNS_BLOCKLIST_ALLOWLIST: "trusted.local,example.com,cdn.trusted.com"
```

The allowlist is recompiled on the next refresh cycle (or immediately on container restart).

### DNSSEC failures (`SERVFAIL` on valid domains)

If `ENABLE_DNSSEC=true` causes resolution failures, the domain is likely not DNSSEC-signed or the root key is stale. Disable strict mode:

```yaml
ENABLE_DNSSEC: "false"
```

Or re-initialise the root trust anchor:

```sh
docker exec <container> unbound-anchor -a /var/lib/unbound/root.key -v
```

### Recursive resolver SERVFAILs everything (UDP/53 hijacked at the exit)

If `ENABLE_DNS_RECURSIVE=true` SERVFAILs every name while plain `nslookup` through the tunnel still works, check the recursive instance logs for every root-server reply being dropped as `query response was categorized as THROWAWAY`: the VPN provider is intercepting all outbound UDP/53 at its exit server. Its resolver answers client queries but refuses the `RD=0` / root-zone queries unbound sends, so iteration never gets past the root prime (and the RFC 5011 anchor never provisions). Confirm with the raw probe in [Recursive DNS Resolver (Optional)](#recursive-dns-resolver-optional); if confirmed, switch exit/provider or fall back to `ENABLE_DOT=true`.

### Metrics endpoint not responding

```sh
# Check socat is running
docker exec <container> ps aux | grep socat

# Test directly inside the container (default bind/port)
docker exec <container> curl -s http://127.0.0.1:9100/metrics

# Check startup log (also shows the effective bind:port)
docker logs <container> | grep metrics
```

If you scrape from another machine: `ENABLE_METRICS` must be `true`, `METRICS_BIND` must be `0.0.0.0` (the default `127.0.0.1` is unreachable through a Docker port mapping), and the port must be published in docker-compose with the same value as `METRICS_PORT`. Also verify you are not hitting the proxy port by mistake — a `400 Invalid header received from client` page is the **proxy** (tinyproxy) answering, not the metrics endpoint.

### Capability errors (`Operation not permitted`)

`DROP_CAPS` has no effect (deprecated — it only logs a warning). Capabilities are managed at the container level with `cap_drop` / `cap_add` (see [Capability Drop](#capability-drop-optional)). If a feature fails with `Operation not permitted` after the hardening, re-add the missing capability to `cap_add:` in `docker-compose.yml` and re-test (`make up` + healthcheck).

### Tailscale not starting

```sh
docker logs vpn_proxy | grep tailscale
```

Make sure `ENABLE_TAILSCALE=true` and a valid, non-expired `TAILSCALE_AUTHKEY` is provided.

### NetBird not starting

```sh
docker logs vpn_proxy | grep netbird
```

Check that `ENABLE_NETBIRD=true` and either a valid `NETBIRD_SETUP_KEY` or a persisted identity in `/var/lib/netbird` are provided. NetBird also needs the `SYS_ADMIN` and `SYS_RESOURCE` capabilities in addition to `NET_ADMIN` (see [NetBird Integration](#netbird-integration-optional)). The peer registers under the container hostname — set `hostname:` if the name looks wrong. NetBird only starts once the VPN tunnel is healthy: check the tunnel first if there is no NetBird log at all.

---

## Project File Reference

| File | Location in container | Description |
|---|---|---|
| `scripts/start.sh` | `/start.sh` | Main entrypoint — supervisor, iptables setup, service orchestration, JSON logging, metrics, DoT IP refresh |
| `scripts/openvpn.sh` | `/usr/local/bin/openvpn.sh` | Thin wrapper: `openvpn --cd /vpn --config /vpn/vpn.conf` |
| `scripts/vpn-selector.sh` | `/usr/local/bin/vpn-selector.sh` | VPN type selection (OpenVPN / WireGuard) |
| `scripts/vpn-dns-up.sh` | `/usr/local/bin/vpn-dns-up.sh` | OpenVPN `--up`/`--route-up` hook: captures the `dhcp-option DNS` servers pushed by the VPN server (`DNS_FROM_VPN`) |
| `lib/*.sh` | `/usr/local/lib/` | Shared libraries: firewall (kill switch), DNS runtime, DoT, blocklist, WireGuard, supervisor |
| `scripts/healthcheck.sh` | `/usr/local/bin/healthcheck.sh` | Container healthcheck script |
| `config/privoxy/privoxy.config` | `/etc/privoxy/privoxy.config` | Privoxy HTTP proxy main config |
| `config/privoxy/default.action` | `/etc/privoxy/default.action` | Privoxy default action rules |
| `config/privoxy/user.action` | `/etc/privoxy/user.action` | Privoxy user-defined action overrides |
| `config/privoxy/default.filter` | `/etc/privoxy/default.filter` | Privoxy default content filters |
| `config/privoxy/user.filter` | `/etc/privoxy/user.filter` | Privoxy user-defined content filters |
| `Dockerfile` | — | Multi-stage build: `alpine:3.24` base + Tailscale and NetBird binary stages (pinned versions, SHA256-verified) |
| `docker-compose.yml` | — | Full example compose file with all options |
| `.github/workflows/docker-publish.yml` | — | CI/CD — builds and pushes to Docker Hub on `main` and `v*` tags |
| `tests/` | — | bats test suite — `tests/security_regression.bats` and `tests/parse_tests.sh` run in CI (see [docs/CI_LINT_TESTS.md](docs/CI_LINT_TESTS.md)) |
| `docs/` | — | Project documentation — CI/lint/tests guide and [security review](docs/SECURITY_REVIEW.md) |

**Volume mounts:**

| Mount | Usage |
|---|---|
| `/vpn` | **Required** — place `vpn.conf`, `vpn.auth`, and any cert files here (mounted read-only) |
| `/var/lib/tailscale` | Optional — persist Tailscale identity across container recreations |
| `/var/lib/netbird` | Optional — persist the NetBird peer identity across container recreations (see [NetBird Integration](#netbird-integration-optional)) |

---

## Roadmap

### 🔐 Security & Privacy

| Idea | Status |
|---|---|
| DNSSEC validation | ✅ Implemented — `ENABLE_DNSSEC=true` |
| Recursive resolver | ✅ Implemented — `ENABLE_DNS_RECURSIVE=true` (dedicated unbound resolving from the DNS root, strict DNSSEC, refuse-by-default ACL) |
| DoT certificate pinning | ✅ Implemented — `DOT_TLS_CERT_BUNDLE` |
| DNS-over-HTTPS (DoH) | ✅ Implemented — `https://` prefix in `DOT_DNS_SERVERS` |
| Capability drop | ✅ Implemented at the container level — `cap_drop` / `cap_add` in compose (`DROP_CAPS` is deprecated and has no effect) |
| Proxy TLS (HTTPS proxy) | 💡 Expose the proxy over TLS to protect credentials in transit (TLS terminator + mounted certificate) |
| Read-only filesystem | ✅ Implemented — `read_only: true` + targeted tmpfs mounts; runtime configs generated in `/run`, `/etc` never written (see [Read-only Filesystem](#read-only-filesystem-hardening)) |

### 🧰 Operational & Reliability

| Idea | Status |
|---|---|
| Dynamic DoT IP refresh | ✅ Implemented — `DOT_IP_REFRESH_INTERVAL` |
| Prometheus metrics | ✅ Implemented — `ENABLE_METRICS=true` |
| Structured JSON logs | ✅ Implemented |
| Split DNS | ✅ Implemented — `DNS_SPLIT` |
| Graceful reload via `SIGHUP` | 💡 Reload dnsmasq/unbound config without a full restart |
| Lightweight OpenVPN reconnect | 💡 Attempt `SIGUSR1` reconnect before triggering a full supervisor restart |

### 🐳 Docker & Deployment

| Idea | Status |
|---|---|
| Docker secrets support | ✅ Implemented — `PROXY_PASS_FILE`, `TAILSCALE_AUTHKEY_FILE`, `NETBIRD_SETUP_KEY_FILE` |
| ARM32v7 support | ✅ Implemented — `linux/arm/v7` published by CI |
| Healthcheck via DoT | 💡 Verify the full resolver chain (dnsmasq → unbound) when DoT is enabled |
| Config validation at startup | ✅ Implemented — variables, VPN modes, mounts, incompatibilities and port collisions |

### 🌐 Proxy Features

| Idea | Status |
|---|---|
| SOCKS5 proxy | 💡 Expose a SOCKS5 proxy (`dante` or `microsocks`) in addition to HTTP — supports UDP and broader app compatibility |
| Per-container proxy routing | 💡 Use Privoxy `forward` directives to split-tunnel specific domains at the proxy level |
| Bandwidth / connection limits | rate limiting to prevent a single client from saturating the VPN uplink |

---

## License

See the [LICENSE](LICENSE) file in this repository.


