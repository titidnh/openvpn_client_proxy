# ===========================================================================
# Dockerfile for openvpn_client_proxy
# 
# Lightweight Docker image with:
# - OpenVPN client
# - HTTP proxy (Privoxy)
# - Local DNS resolver (dnsmasq)
# - DNS-over-TLS (Unbound)
# - Optionally Tailscale / NetBird
# 
# Author: Vibe Code (2026 improvement)
# License: MIT
# Version: 3.3.0
# ===========================================================================

# ===========================================================================
# Stage 1 - Downloading the Tailscale binaries
# ===========================================================================
# Download only the two binaries we need (tailscale + tailscaled).
# Using a dedicated stage avoids including the build tool in the final
# image and lets BuildKit cache the download layer independently.
# ===========================================================================
FROM alpine:3.25 AS tailscale-dl

ARG TARGETARCH
# S6: pinned version + verified SHA256 fingerprint (the binaries run as
# root with NET_ADMIN). To update: read "TarballsVersion" at
# https://pkgs.tailscale.com/stable/?mode=json then copy the contents of
# https://pkgs.tailscale.com/stable/tailscale_<version>_<arch>.tgz.sha256
ARG TAILSCALE_VERSION=1.106.6
ARG TAILSCALE_SHA256_AMD64=c5913f5e0ffe507759df6bdc318c6668b808dd798dd48ccdb085403c3b702eb7
ARG TAILSCALE_SHA256_ARM64=76acc25127c51ea02241030e996e986144d8b9e1097140bba84bd37853ed0c28
# ARM32 (linux/arm/v7, older Raspberry Pi): "arm" archive from the same channel.
ARG TAILSCALE_SHA256_ARM=ea9d0c86cc5018233ad4a0669e0ddda5de9b38c97d86782ff59cbfee04d620fc

RUN apk add --no-cache curl tar \
 && ARCH="${TARGETARCH:-amd64}" \
 && case "${ARCH}" in \
      amd64) SHA="${TAILSCALE_SHA256_AMD64}" ;; \
      arm64) SHA="${TAILSCALE_SHA256_ARM64}" ;; \
      arm)   SHA="${TAILSCALE_SHA256_ARM}" ;; \
      *) echo "Unsupported TARGETARCH=${ARCH} - add its SHA256 build arg" >&2; exit 1 ;; \
    esac \
 && URL="https://pkgs.tailscale.com/stable/tailscale_${TAILSCALE_VERSION}_${ARCH}.tgz" \
 && echo "Downloading: ${URL}" \
 && curl -fsSL "${URL}" -o tailscale.tgz \
 && echo "${SHA}  tailscale.tgz" | sha256sum -c - \
 && PREFIX=$(tar -tz -f tailscale.tgz | head -1 | cut -d/ -f1) \
 && echo "Tailscale version: ${PREFIX}" \
 && tar -xz -f tailscale.tgz "${PREFIX}/tailscale" "${PREFIX}/tailscaled" \
 && mv "${PREFIX}/tailscale" "${PREFIX}/tailscaled" . \
 && rm -rf tailscale.tgz "${PREFIX}" \
 && chmod 755 tailscale tailscaled

# ===========================================================================
# Stage 2 - Downloading the NetBird binary
# ===========================================================================
# Same approach as Tailscale: dedicated stage, pinned version + verified
# SHA256 fingerprint (the binary runs as root with NET_ADMIN). To update:
# read the fingerprint of netbird_<version>_linux_<arch>.tar.gz at
# https://github.com/netbirdio/netbird/releases (asset
# netbird_<version>_checksums.txt) then copy the matching value.
# ===========================================================================
FROM alpine:3.25 AS netbird-dl

ARG TARGETARCH
ARG NETBIRD_VERSION=0.86.1
ARG NETBIRD_SHA256_AMD64=c9a4aa27aaa67e0a01f0c2f09f9e6936256860a0c2d829c979424f5af7a36180
ARG NETBIRD_SHA256_ARM64=7715a3e396af81231412bfe63dbbd5ce6d1121532b8a56d0302f8a811da5b065
# ARM32 (linux/arm/v7): NetBird does not publish an "arm" asset for the main
# binary; the linux_armv6 asset (GOARM=6, fingerprint below) is used instead -
# a GOARM=6 binary runs natively on any armv7 CPU (Raspberry Pi 2/3/4 on a
# 32-bit OS, etc.). NB_ASSET_ARCH handles the arch mapping.
# NetBird 0.86.1 note: the client invocation stays compatible - `netbird up
# --foreground-mode` still exists and `up` still honors NB_SETUP_KEY /
# NB_MANAGEMENT_URL (re-verified at the v0.86.1 tag: client/cmd/up.go still
# registers the foreground-mode / -F flag, client/cmd/root.go
# PersistentPreRunE still calls SetFlagsFromEnvVars). The opt-in ML-KEM
# post-quantum key exchange (`netbird up --enable-pq-mlkem`, registered in
# client/cmd/pqkem.go) as well as `--disable-dns` and
# `--disable-client-routes` (both registered in client/cmd/system.go) are
# still present at that tag.
ARG NETBIRD_SHA256_ARM=f348872aa0434ada8d3e20913fff897952531088967fde6c1851fffbdecd29d6

RUN apk add --no-cache curl tar \
 && ARCH="${TARGETARCH:-amd64}" \
 && case "${ARCH}" in \
      amd64) SHA="${NETBIRD_SHA256_AMD64}"; NB_ASSET_ARCH="amd64" ;; \
      arm64) SHA="${NETBIRD_SHA256_ARM64}"; NB_ASSET_ARCH="arm64" ;; \
      arm)   SHA="${NETBIRD_SHA256_ARM}";   NB_ASSET_ARCH="armv6" ;; \
      *) echo "Unsupported TARGETARCH=${ARCH} - add its SHA256 build arg" >&2; exit 1 ;; \
    esac \
 && URL="https://github.com/netbirdio/netbird/releases/download/v${NETBIRD_VERSION}/netbird_${NETBIRD_VERSION}_linux_${NB_ASSET_ARCH}.tar.gz" \
 && echo "Downloading: ${URL}" \
 && curl -fsSL "${URL}" -o netbird.tgz \
 && echo "${SHA}  netbird.tgz" | sha256sum -c - \
 && tar -xz -f netbird.tgz netbird \
 && rm -f netbird.tgz \
 && chmod 755 netbird

# ===========================================================================
# Stage 3 - Final image
# ===========================================================================
FROM alpine:3.25

# ---------------------------------------------------------------------------
# Image metadata
# ---------------------------------------------------------------------------
LABEL org.opencontainers.image.title="openvpn-client-proxy" \
      org.opencontainers.image.description="Lightweight Docker container running an OpenVPN client, an HTTP proxy (Privoxy), and a local DNS resolver (dnsmasq) — featuring a network kill switch, DNS leak protection, optional proxy authentication, and optional Tailscale and NetBird integration." \
      org.opencontainers.image.version="3.3.0" \
      org.opencontainers.image.authors="titidnh" \
      org.opencontainers.image.url="https://github.com/titidnh/openvpn_client_proxy" \
      org.opencontainers.image.licenses="MIT"

# ---------------------------------------------------------------------------
# Default environment variables
# ---------------------------------------------------------------------------
ENV ENABLE_TAILSCALE=false \
    TAILSCALE_AUTHKEY="" \
    TAILSCALE_AUTHKEY_FILE="" \
    TAILSCALE_FLAGS="" \
    TAILSCALE_ACCEPT_ROUTES=false \
    TAILSCALE_HOSTNAME="openvpn-client-proxy" \
    TAILSCALE_ADVERTISE_EXIT_NODE=false \
    ENABLE_NETBIRD=false \
    NETBIRD_SETUP_KEY="" \
    NETBIRD_SETUP_KEY_FILE="" \
    NETBIRD_MANAGEMENT_URL="" \
    NETBIRD_FLAGS="" \
    NETBIRD_ACCEPT_DNS=false \
    NETBIRD_ACCEPT_CLIENT_ROUTES=false \
    NETBIRD_DATA_DIR="/var/lib/netbird" \
    VPN_TYPE="openvpn" \
    OPENVPN_ENABLED="true" \
    WIREGUARD_ENABLED="false" \
    # Security review 2026-10: openvpn drops its privileges after creating
    # the tun device (--user vpn --group vpn, see openvpn.sh).
    OPENVPN_DROP_PRIVILEGES="true" \
    DNS_SERVER_1="94.140.14.14" \
    DNS_SERVER_2="94.140.15.15" \
    # DNS_FROM_VPN: switches dnsmasq to the DNS pushed by the provider
    # (OpenVPN dhcp-option / DNS line of wg0.conf) once the tunnel is up.
    DNS_FROM_VPN="false" \
    VPN_PUSHED_DNS_FILE="/run/vpn-pushed-dns" \
    PROXY_USER="" \
    PROXY_PASS="" \
    PROXY_PASS_FILE="" \
    PROXY_PROFILE="normal" \
    ENABLE_DOT=false \
    DOT_DNS_SERVERS="tls://dns.adguard-dns.com" \
    ENABLE_DNSSEC=false \
    DOT_TLS_CERT_BUNDLE="" \
    DOT_IP_REFRESH_INTERVAL=3600 \
    ENABLE_DNS_BLOCKLIST=false \
    DNS_BLOCKLIST_URLS="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts" \
    DNS_BLOCKLIST_REFRESH_INTERVAL=86400 \
    DNS_BLOCKLIST_MIN_AGE=3600 \
    DNS_BLOCKLIST_ALLOWLIST="" \
    DNS_SPLIT="" \
    ENABLE_METRICS=false \
    DROP_CAPS=false \
    HEALTHCHECK_IP="9.9.9.9" \
    ROUTE_TEST_IP="9.9.9.9" \
    PROXY_TEST_HOST="connectivitycheck.gstatic.com" \
    PROXY_TEST_URL="http://connectivitycheck.gstatic.com/generate_204" \
    SKIP_HEALTHCHECK_FIRST_MINUTES=2

# ---------------------------------------------------------------------------
# System user
# Alpine uses addgroup / adduser instead of groupadd / useradd
# ---------------------------------------------------------------------------
RUN addgroup -S vpn && adduser -S -G vpn -H -s /sbin/nologin vpn \
 && addgroup -S webproxy && adduser -S -G webproxy -H -s /sbin/nologin webproxy
RUN id tinyproxy >/dev/null 2>&1 || (addgroup -S tinyproxy && adduser -S -G tinyproxy -H -s /sbin/nologin tinyproxy)

# ---------------------------------------------------------------------------
# Runtime packages
# Notes:
#   - busybox (included in the Alpine base) provides nslookup → no need for dnsutils
#   - tini is in Alpine's main repository
#   - ip6tables is grouped with iptables on Alpine
#   - tinyproxy for optional proxy authentication (native CONNECT + 407)
#   - socat for the metrics server (better than nc for the fallback)
# ---------------------------------------------------------------------------
RUN apk upgrade --no-cache \
 && apk add --no-cache \
      bash \
      bind-tools \
      ca-certificates \
      curl \
      dnsmasq \
      iptables \
      ip6tables \
      iproute2 \
      netcat-openbsd \
      tinyproxy \
      openvpn \
      privoxy \
      tini \
      unbound \
      libcap \
      socat \
      wireguard-tools \
      wireguard-go

# Make sure unbound's runtime directories exist and are owned by the unbound user
RUN mkdir -p /var/lib/unbound /etc/unbound \
 && chown -R unbound:unbound /var/lib/unbound /etc/unbound 2>/dev/null || true

# D1/D2: DNSSEC root anchor. As of October 11, 2026 the root zone is only
# signed by KSK-2024 (key tag 38696); unbound-anchor from an older Alpine
# image may only ship 20326. We generate root.key with unbound-anchor
# (which embeds 20326) then guarantee the presence of the new official
# anchor 38696 if it is missing. RFC 5011 will add future anchors
# automatically as long as root.key stays writable by the unbound user
# (chown at runtime, see lib/dot.sh).
RUN unbound-anchor -a /var/lib/unbound/root.key 2>/dev/null || true \
 && grep -q 38696 /var/lib/unbound/root.key 2>/dev/null \
    || sed -i '1i . IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16' /var/lib/unbound/root.key 2>/dev/null || true \
 && chown unbound:unbound /var/lib/unbound/root.key \
 && chmod 644 /var/lib/unbound/root.key

# ---------------------------------------------------------------------------
# Tailscale binaries from stage 1
# ---------------------------------------------------------------------------
COPY --from=tailscale-dl /tailscale  /usr/local/bin/tailscale
COPY --from=tailscale-dl /tailscaled /usr/local/bin/tailscaled

# ---------------------------------------------------------------------------
# NetBird binary from stage 2
# ---------------------------------------------------------------------------
COPY --from=netbird-dl /netbird /usr/local/bin/netbird

# ---------------------------------------------------------------------------
# Application scripts and Privoxy configuration
# ---------------------------------------------------------------------------
# Create the lib directory
RUN mkdir -p /usr/local/lib

# Copy the scripts with the right permissions
# Security review 2026-10: vpn-startup.sh (legacy daemon, weak WireGuard
# parsing) removed from the image - the supervisor uses openvpn.sh + lib/wireguard.sh.
COPY --chmod=0755 scripts/openvpn.sh      /usr/local/bin/openvpn.sh
COPY --chmod=0755 scripts/vpn-selector.sh /usr/local/bin/vpn-selector.sh
COPY --chmod=0755 scripts/vpn-dns-up.sh  /usr/local/bin/vpn-dns-up.sh
COPY --chmod=0755 scripts/healthcheck.sh  /usr/local/bin/healthcheck.sh
COPY --chmod=0755 scripts/start.sh        /start.sh

# Copy the function libraries
COPY --chmod=0755 lib/common.sh        /usr/local/lib/common.sh
COPY --chmod=0755 lib/dns_blocklist.sh /usr/local/lib/dns_blocklist.sh
COPY --chmod=0755 lib/firewall.sh     /usr/local/lib/firewall.sh
COPY --chmod=0755 lib/dot.sh          /usr/local/lib/dot.sh
COPY --chmod=0755 lib/recursive_dns.sh /usr/local/lib/recursive_dns.sh
COPY --chmod=0755 lib/dns_runtime.sh  /usr/local/lib/dns_runtime.sh
COPY --chmod=0755 lib/wireguard.sh    /usr/local/lib/wireguard.sh
COPY --chmod=0755 lib/supervisor.sh   /usr/local/lib/supervisor.sh
COPY --chmod=0755 lib/selftest.sh     /usr/local/lib/selftest.sh

# Remove carriage returns (for Windows CRLF → LF compatibility)
RUN find /usr/local/bin /usr/local/lib /start.sh -type f \( -name '*.sh' -o -name 'start.sh' \) -exec sed -i 's/\r$//' {} \; 2>/dev/null || true

# Copy the Privoxy configuration and filter files
COPY --chown=webproxy:webproxy \
     config/privoxy/privoxy.config \
     config/privoxy/default.action \
     config/privoxy/default.filter \
     config/privoxy/user.action \
     config/privoxy/user.filter \
     /etc/privoxy/

# Read-only rootfs (roadmap "Read-only filesystem"): the Alpine privoxy
# package ships /etc/privoxy as 0770 root:root (files 0660). After privoxy's
# privilege drop (--user vpn), the actionsfiles/filterfiles are no longer
# readable ("can't load re_filterfile ...: Permission denied"): the
# directory is not traversable by vpn. On a writable rootfs, start.sh hid
# the problem with a runtime chmod a+rx /etc/privoxy; in read-only mode
# /etc is no longer modifiable -> normalization at BUILD time.
# Same for templates/ (error/block pages, read by the vpn user).
RUN chmod 0755 /etc/privoxy /etc/privoxy/templates \
 && chmod 0644 /etc/privoxy/privoxy.config \
               /etc/privoxy/default.action \
               /etc/privoxy/user.action \
               /etc/privoxy/default.filter \
               /etc/privoxy/user.filter \
 && find /etc/privoxy/templates -maxdepth 1 -type f -exec chmod 0644 {} +

# ---------------------------------------------------------------------------
# Volumes and healthcheck
# ---------------------------------------------------------------------------
VOLUME ["/vpn", "/var/lib/tailscale", "/var/lib/netbird"]

HEALTHCHECK --interval=30s --timeout=20s --start-period=30s --retries=3 \
  CMD /usr/local/bin/healthcheck.sh || exit 1

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
ENTRYPOINT ["/sbin/tini", "--", "/start.sh"]
