# ===========================================================================
# Dockerfile pour openvpn_client_proxy
# 
# Image Docker légère avec :
# - OpenVPN client
# - HTTP proxy (Privoxy)
# - Local DNS resolver (dnsmasq)
# - DNS-over-TLS (Unbound)
# - Optionnellement Tailscale / NetBird
# 
# Auteur: Vibe Code (amélioration 2026)
# Licence: MIT
# Version: 3.1.0
# ===========================================================================

# ===========================================================================
# Stage 1 - Téléchargement des binaires Tailscale
# ===========================================================================
# Download seulement les deux binaires dont nous avons besoin (tailscale + tailscaled).
# L'utilisation d'un stage dédié évite d'inclure l'outil de construction dans
# l'image finale et permet à BuildKit de mettre en cache la couche de téléchargement
# indépendamment.
# ===========================================================================
FROM alpine:3.24 AS tailscale-dl

ARG TARGETARCH
# S6 : version FIGEE + empreinte SHA256 verifiee (les binaires tournent en
# root avec NET_ADMIN). Pour mettre a jour : lire "TarballsVersion" sur
# https://pkgs.tailscale.com/stable/?mode=json puis recopier le contenu de
# https://pkgs.tailscale.com/stable/tailscale_<version>_<arch>.tgz.sha256
ARG TAILSCALE_VERSION=1.102.5
ARG TAILSCALE_SHA256_AMD64=65e6d7f19ad7e1c87d20c2a21e92f38a96795cb897af54b04536590e1c148d12
ARG TAILSCALE_SHA256_ARM64=60d60109e33d097318c66adc1f1b4e78e528fa1c0357e8bfe82af99f21a18b89
# ARM32 (linux/arm/v7, anciens Raspberry Pi) : archive "arm" du meme canal.
ARG TAILSCALE_SHA256_ARM=18435a88651dc69cb762cdcbe4910b05d8b8c038604cb17e1492770a58e2feb0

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
# Stage 2 - Téléchargement du binaire NetBird
# ===========================================================================
# Même approche que Tailscale : stage dédié, version FIGÉE + empreinte
# SHA256 vérifiée (le binaire tourne en root avec NET_ADMIN). Pour mettre à
# jour : lire l'empreinte de netbird_<version>_linux_<arch>.tar.gz sur
# https://github.com/netbirdio/netbird/releases (asset
# netbird_<version>_checksums.txt) puis recopier la valeur correspondante.
# ===========================================================================
FROM alpine:3.24 AS netbird-dl

ARG TARGETARCH
ARG NETBIRD_VERSION=0.81.3
ARG NETBIRD_SHA256_AMD64=cbdea310068e35449f034544d5137fefee8f6d948fffd020883ffc8b3bab63b1
ARG NETBIRD_SHA256_ARM64=980eef938177108bdfa7d802566b6309123592a58631349a78f11cd97c76c22d
# ARM32 (linux/arm/v7) : NetBird ne publie pas d'asset "arm" pour le binaire
# principal ; l'asset linux_armv6 (GOARM=6, empreinte ci-dessous) est utilise -
# un binaire compile GOARM=6 tourne nativement sur tout CPU armv7 (Raspberry
# Pi 2/3/4 en OS 32 bits, etc.). NB_ASSET_ARCH fait la traduction archee.
ARG NETBIRD_SHA256_ARM=d3f8b25610bbd5bff86aa70cc5e11334c43589c5ff1873c9536732cbec616f01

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
# Stage 3 - Image finale
# ===========================================================================
FROM alpine:3.24

# ---------------------------------------------------------------------------
# Métadonnées de l'image
# ---------------------------------------------------------------------------
LABEL org.opencontainers.image.title="openvpn-client-proxy" \
      org.opencontainers.image.description="Lightweight Docker container running an OpenVPN client, an HTTP proxy (Privoxy), and a local DNS resolver (dnsmasq) — featuring a network kill switch, DNS leak protection, optional proxy authentication, and optional Tailscale and NetBird integration." \
      org.opencontainers.image.version="3.1.0" \
      org.opencontainers.image.authors="titidnh" \
      org.opencontainers.image.url="https://github.com/titidnh/openvpn_client_proxy" \
      org.opencontainers.image.licenses="MIT"

# ---------------------------------------------------------------------------
# Variables d'environnement par défaut
# ---------------------------------------------------------------------------
ENV ENABLE_TAILSCALE=false \
    TAILSCALE_AUTHKEY="" \
    TAILSCALE_FLAGS="" \
    TAILSCALE_ACCEPT_ROUTES=false \
    TAILSCALE_HOSTNAME="openvpn-client-proxy" \
    TAILSCALE_ADVERTISE_EXIT_NODE=false \
    ENABLE_NETBIRD=false \
    NETBIRD_MANAGEMENT_URL="" \
    NETBIRD_FLAGS="" \
    NETBIRD_DATA_DIR="/var/lib/netbird" \
    VPN_TYPE="openvpn" \
    OPENVPN_ENABLED="true" \
    WIREGUARD_ENABLED="false" \
    # Review sécurité 2026-10 : openvpn abandonne ses privilèges après la
    # création du tun (--user vpn --group vpn, voir openvpn.sh).
    OPENVPN_DROP_PRIVILEGES="true" \
    DNS_SERVER_1="94.140.14.14" \
    DNS_SERVER_2="94.140.15.15" \
    # DNS_FROM_VPN : bascule dnsmasq sur le DNS poussé par le fournisseur
    # (dhcp-option OpenVPN / ligne DNS du wg0.conf) une fois le tunnel actif.
    DNS_FROM_VPN="false" \
    VPN_PUSHED_DNS_FILE="/run/vpn-pushed-dns" \
    PROXY_USER="" \
    PROXY_PASS="" \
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
# Utilisateur système
# Alpine utilise addgroup / adduser au lieu de groupadd / useradd
# ---------------------------------------------------------------------------
RUN addgroup -S vpn && adduser -S -G vpn -H -s /sbin/nologin vpn
RUN id tinyproxy >/dev/null 2>&1 || (addgroup -S tinyproxy && adduser -S -G tinyproxy -H -s /sbin/nologin tinyproxy)

# ---------------------------------------------------------------------------
# Paquets runtime
# Notes:
#   - busybox (inclus dans Alpine base) fournit nslookup → pas besoin de dnsutils
#   - tini est dans le repo principal d'Alpine
#   - ip6tables est regroupé avec iptables sur Alpine
#   - tinyproxy pour l'authentification proxy optionnelle (CONNECT + 407 natifs)
#   - socat pour le serveur de métriques (meilleur que nc pour le fallback)
# ---------------------------------------------------------------------------
RUN apk add --no-cache \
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

# S'assurer que les répertoires runtime d'unbound existent et sont détenus par l'utilisateur unbound
RUN mkdir -p /var/lib/unbound /etc/unbound \
 && chown -R unbound:unbound /var/lib/unbound /etc/unbound 2>/dev/null || true

# D1/D2 : ancre racine DNSSEC. Le 11 octobre 2026 la zone racine n'est plus
# signee que par KSK-2024 (key tag 38696) ; unbound-anchor d'une image Alpine
# plus ancienne peut ne livrer que 20326. On genere root.key avec unbound-anchor
# (qui embarque 20326) puis on garantit la presence de la nouvelle ancre
# officielle 38696 si elle manque. RFC 5011 ajoutera les ancres futures
# automatiquement tant que root.key reste inscriptible par l'utilisateur
# unbound (chown au runtime, voir lib/dot.sh).
RUN unbound-anchor -a /var/lib/unbound/root.key 2>/dev/null || true \
 && grep -q 38696 /var/lib/unbound/root.key 2>/dev/null \
    || sed -i '1i . IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16' /var/lib/unbound/root.key 2>/dev/null || true \
 && chown unbound:unbound /var/lib/unbound/root.key \
 && chmod 644 /var/lib/unbound/root.key

# ---------------------------------------------------------------------------
# Binaires Tailscale depuis le stage 1
# ---------------------------------------------------------------------------
COPY --from=tailscale-dl /tailscale  /usr/local/bin/tailscale
COPY --from=tailscale-dl /tailscaled /usr/local/bin/tailscaled

# ---------------------------------------------------------------------------
# Binaire NetBird depuis le stage 2
# ---------------------------------------------------------------------------
COPY --from=netbird-dl /netbird /usr/local/bin/netbird

# ---------------------------------------------------------------------------
# Scripts d'application et configuration Privoxy
# ---------------------------------------------------------------------------
# Créer le répertoire lib
RUN mkdir -p /usr/local/lib

# Copier les scripts avec les bonnes permissions
# Review sécurité 2026-10 : vpn-startup.sh (legacy daemon, parsing WireGuard
# faible) retiré de l'image - le superviseur utilise openvpn.sh + lib/wireguard.sh.
COPY --chmod=0755 scripts/openvpn.sh      /usr/local/bin/openvpn.sh
COPY --chmod=0755 scripts/vpn-selector.sh /usr/local/bin/vpn-selector.sh
COPY --chmod=0755 scripts/vpn-dns-up.sh  /usr/local/bin/vpn-dns-up.sh
COPY --chmod=0755 scripts/healthcheck.sh  /usr/local/bin/healthcheck.sh
COPY --chmod=0755 scripts/start.sh        /start.sh

# Copier les bibliothèques de fonctions
COPY --chmod=0755 lib/common.sh        /usr/local/lib/common.sh
COPY --chmod=0755 lib/dns_blocklist.sh /usr/local/lib/dns_blocklist.sh
COPY --chmod=0755 lib/firewall.sh     /usr/local/lib/firewall.sh
COPY --chmod=0755 lib/dot.sh          /usr/local/lib/dot.sh
COPY --chmod=0755 lib/dns_runtime.sh  /usr/local/lib/dns_runtime.sh
COPY --chmod=0755 lib/wireguard.sh    /usr/local/lib/wireguard.sh
COPY --chmod=0755 lib/supervisor.sh   /usr/local/lib/supervisor.sh

# Supprimer les retours chariot (pour compatibilité Windows CRLF → LF)
RUN find /usr/local/bin /usr/local/lib /start.sh -type f \( -name '*.sh' -o -name 'start.sh' \) -exec sed -i 's/\r$//' {} \; 2>/dev/null || true

# Copier la configuration Privoxy et les fichiers de filtres
COPY --chown=vpn:vpn \
     config/privoxy/privoxy.config \
     config/privoxy/default.action \
     config/privoxy/default.filter \
     config/privoxy/user.action \
     config/privoxy/user.filter \
     /etc/privoxy/

# Read-only rootfs (roadmap "Read-only filesystem") : le paquet Alpine privoxy
# livre /etc/privoxy en 0770 root:root (fichiers 0660). Apres le drop de
# privileges de privoxy (--user vpn), les actionsfiles/filterfiles ne sont
# plus lisibles ("can't load re_filterfile ...: Permission denied") : le
# repertoire n'est pas traversable par vpn. Sur un rootfs inscriptible,
# start.sh masquait le probleme par un chmod a+rx /etc/privoxy au runtime ;
# en mode read-only /etc n'est plus modifiable -> normalisation au BUILD.
# Idem pour templates/ (pages d'erreur/blocage, lues par le user vpn).
RUN chmod 0755 /etc/privoxy /etc/privoxy/templates \
 && chmod 0644 /etc/privoxy/privoxy.config \
               /etc/privoxy/default.action \
               /etc/privoxy/user.action \
               /etc/privoxy/default.filter \
               /etc/privoxy/user.filter \
 && find /etc/privoxy/templates -maxdepth 1 -type f -exec chmod 0644 {} +

# ---------------------------------------------------------------------------
# Volumes et healthcheck
# ---------------------------------------------------------------------------
VOLUME ["/vpn", "/var/lib/tailscale", "/var/lib/netbird"]

HEALTHCHECK --interval=30s --timeout=20s --start-period=30s --retries=3 \
  CMD /usr/local/bin/healthcheck.sh || exit 1

# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------
ENTRYPOINT ["/sbin/tini", "--", "/start.sh"]
