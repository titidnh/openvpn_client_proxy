#!/bin/bash
# ===========================================================================
# common.sh - Common functions for openvpn_client_proxy
# 
# This file contains the functions shared between start.sh and healthcheck.sh
# to avoid code duplication and improve maintainability.
# 
# Author: Vibe Code (2026 improvement)
# License: MIT (same license as the parent project)
# ===========================================================================

# ===========================================================================
# Guard against double sourcing
# ===========================================================================
if [ -n "${COMMON_SH_LOADED+x}" ]; then
    return 0
fi
COMMON_SH_LOADED=true

# NOTE: no "set -e" here: common.sh is sourced by the long-lived supervisor,
# which must not die on a command failure. One-shot scripts
# (healthcheck.sh) enable strict mode themselves.

# ===========================================================================
# Global constants
# ===========================================================================

# Script version for tracking
readonly SCRIPT_VERSION="3.3.0"
readonly SCRIPT_DATE="2026-10-07"

# Default paths
readonly DEFAULT_VPN_DIR="/vpn"
readonly DEFAULT_VPN_CONF="${DEFAULT_VPN_DIR}/vpn.conf"
readonly DEFAULT_RESOLV_CONF="/etc/resolv.conf"
# Read-only rootfs (roadmap "Read-only filesystem"): the configs generated
# at runtime live in /run (tmpfs in --read-only mode / read_only: true),
# never in /etc - the image is not written at startup.
readonly DEFAULT_DNSMASQ_CONF="/run/dnsmasq.conf"
# Privoxy runtime config: copy of the image config (DEFAULT_PRIVOXY_SOURCE_CONF)
# adapted at startup (listen-address) - /etc/privoxy is never modified.
readonly DEFAULT_PRIVOXY_CONF="/run/privoxy.config"
readonly DEFAULT_PRIVOXY_SOURCE_CONF="/etc/privoxy/privoxy.config"
readonly DEFAULT_METRICS_DIR="/var/tmp/metrics"

# Default DNS (AdGuard DNS - still valid in 2026)
readonly DEFAULT_DNS_SERVER_1="94.140.14.14"
readonly DEFAULT_DNS_SERVER_2="94.140.15.15"

# Exchange file for the DNS servers pushed by the VPN (DNS_FROM_VPN):
# filled by scripts/vpn-dns-up.sh (OpenVPN hook) or lib/wireguard.sh (DNS
# line of wg0.conf), consumed by apply_vpn_pushed_dns (lib/dns_runtime.sh).
readonly DEFAULT_VPN_PUSHED_DNS_FILE="/run/vpn-pushed-dns"

# Default test IPs
readonly DEFAULT_HEALTHCHECK_IP="9.9.9.9"      # Quad9
readonly DEFAULT_ROUTE_TEST_IP="9.9.9.9"        # Quad9
readonly DEFAULT_PROXY_TEST_HOST="connectivitycheck.gstatic.com"
readonly DEFAULT_PROXY_TEST_URL="http://connectivitycheck.gstatic.com/generate_204"

# Default ports
readonly DEFAULT_VPN_PORT="1194"
readonly DEFAULT_VPN_PROTO="udp"
readonly DEFAULT_PROXY_PORT="3128"
readonly DEFAULT_DNS_PORT="53"
readonly DEFAULT_DOT_PORT="853"
readonly DEFAULT_METRICS_PORT="9100"
# Recursive resolver (opt-in second unbound instance): 5335 stays clear of
# dnsmasq (127.0.0.1:53), the DoT unbound (127.0.0.1:5053) and the proxy.
readonly DEFAULT_RECURSIVE_DNS_PORT="5335"
# unbound ACL allowlist: refuse by default, allow loopback + these nets.
readonly DEFAULT_RECURSIVE_DNS_ALLOWED_NETS="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

# ===========================================================================
# Environment variable validation
# ===========================================================================

# Validates that a variable is a number
# Usage: validate_number VAR_NAME VAR_VALUE
validate_number() {
    local var_name="$1"
    local var_value="$2"
    
    if [[ ! "$var_value" =~ ^(0|[1-9][0-9]*)$ ]]; then
        log_json WARN "validate_environment" \
            "Invalid ${var_name}: must be a decimal number without leading zeroes, got '${var_value}'" \
            "expected=decimal number" "actual=${var_value}"
        return 1
    fi
    return 0
}

# Validates that a variable is a boolean
# Usage: validate_boolean VAR_NAME VAR_VALUE
validate_boolean() {
    local var_name="$1"
    local var_value="$2"
    
    case "$var_value" in
        true|false|True|False|TRUE|FALSE|1|0|yes|no|Yes|No|YES|NO)
            return 0
            ;;
        *)
            log_json WARN "validate_environment" \
                "Invalid ${var_name}: must be boolean, got '${var_value}'" \
                "expected=boolean" "actual=${var_value}"
            return 1
            ;;
    esac
}

# Validates that a variable is a valid IP (IPv4 or IPv6)
# Usage: validate_ip VAR_NAME VAR_VALUE
validate_ip() {
    local var_name="$1"
    local var_value="$2"
    
    # S10: strict IPv4 (each octet <= 255) - the old regex accepted
    # 999.1.1.1 ; IPv6: at least two ':' (the old one accepted "abc").
    if [[ "$var_value" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local i octets_valid=1
        for i in 1 2 3 4; do
            [ "$((10#${BASH_REMATCH[$i]}))" -le 255 ] || octets_valid=0
        done
        [ "$octets_valid" -eq 1 ] && return 0
    elif [[ "$var_value" == *:*:* ]] && [[ "$var_value" =~ ^[0-9a-fA-F:]+$ ]]; then
        return 0
    fi
    
    log_json WARN "validate_environment" \
        "Invalid ${var_name}: must be valid IP, got '${var_value}'" \
        "expected=IPv4 or IPv6" "actual=${var_value}"
    return 1
}

# Validates that a variable is a valid port (1-65535)
# Usage: validate_port VAR_NAME VAR_VALUE
validate_port() {
    local var_name="$1"
    local var_value="$2"
    
    if [[ "$var_value" =~ ^(0|[1-9][0-9]*)$ ]] &&
       [ "$var_value" -ge 1 ] && [ "$var_value" -le 65535 ]; then
        return 0
    fi
    
    log_json WARN "validate_environment" \
        "Invalid ${var_name}: must be valid port (1-65535), got '${var_value}'" \
        "expected=1-65535" "actual=${var_value}"
    return 1
}

# Validates a value against an explicit set of supported values.
# Usage: validate_choice VAR_NAME VAR_VALUE CHOICE...
validate_choice() {
    local var_name="$1"
    local var_value="$2"
    shift 2
    local choice

    for choice in "$@"; do
        [ "$var_value" = "$choice" ] && return 0
    done

    log_json WARN "validate_environment" \
        "Invalid ${var_name}: unsupported value '${var_value}'" \
        "expected=$(IFS=,; echo "$*")" "actual=${var_value}"
    return 1
}

# Validates all the critical environment variables
# Usage: validate_environment
validate_environment() {
    local validation_failed=0
    local bool_var

    # Every boolean consumed by the runtime must be validated. Keep the
    # canonical true/false values documented, while accepting the legacy
    # spellings supported by validate_boolean.
    for bool_var in \
        ENABLE_DOT DNS_BYPASS_VPN DNS_FROM_VPN ENABLE_DNS_BLOCKLIST \
        ENABLE_DNSSEC ENABLE_TAILSCALE ENABLE_NETBIRD \
        TAILSCALE_ACCEPT_ROUTES TAILSCALE_ADVERTISE_EXIT_NODE \
        TAILSCALE_NO_LOGS_NO_SUPPORT NETBIRD_PQ_MLKEM \
        NETBIRD_PQ_MLKEM_STRICT NETBIRD_ACCEPT_DNS \
        NETBIRD_ACCEPT_CLIENT_ROUTES ENABLE_DNS_RECURSIVE \
        ALLOW_EXTERNAL_RECURSIVE_ACCESS ENABLE_METRICS DROP_CAPS \
        OPENVPN_DROP_PRIVILEGES ALLOW_EXTERNAL_PROXY_ACCESS \
        ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY PROXY_ALLOW_PRIVATE_NETWORKS \
        COLLECT_REAL_IP OPENVPN_ENABLED WIREGUARD_ENABLED; do
        validate_boolean "$bool_var" "${!bool_var:-false}" || validation_failed=1
    done

    validate_choice "VPN_TYPE" "${VPN_TYPE_SELECTED:-${VPN_TYPE:-openvpn}}" \
        openvpn wireguard || validation_failed=1

    # Validate the ports
    validate_number "PROXY_PORT" "${PROXY_PORT:-3128}" || validation_failed=1
    validate_port "PROXY_PORT" "${PROXY_PORT:-3128}" || validation_failed=1
    # PROXY_PORT+1 is used as the internal Privoxy port when auth is active.
    if [[ "${PROXY_PORT:-3128}" =~ ^(0|[1-9][0-9]*)$ ]] &&
       [ "${PROXY_PORT:-3128}" -ge 65535 ]; then
        log_json WARN "validate_environment" \
            "Invalid PROXY_PORT: must be <= 65534 (PROXY_PORT+1 is used internally)"
        validation_failed=1
    fi

    # S10: any variable used in an arithmetic expression $(( ))
    # must be an integer - otherwise bash evaluates its content (injection).
    local num_var
    for num_var in VPN_REMOTE_REFRESH_INTERVAL SKIP_HEALTHCHECK_FIRST_MINUTES \
                   DOT_IP_REFRESH_INTERVAL DNS_BLOCKLIST_REFRESH_INTERVAL \
                   DNS_BLOCKLIST_MIN_AGE METRICS_PORT \
                   HEALTHCHECK_INTERVAL RECURSIVE_DNS_VERBOSITY; do
        if [ -n "${!num_var:-}" ]; then
            validate_number "$num_var" "${!num_var}" || validation_failed=1
        fi
    done
    if [[ "${RECURSIVE_DNS_VERBOSITY:-1}" =~ ^[0-9]+$ ]] &&
       [ "${RECURSIVE_DNS_VERBOSITY:-1}" -gt 5 ]; then
        log_json WARN "validate_environment" \
            "Invalid RECURSIVE_DNS_VERBOSITY: must be between 0 and 5" \
            "actual=${RECURSIVE_DNS_VERBOSITY:-1}"
        validation_failed=1
    fi

    # Validate the DNS servers
    if [ -n "${DNS_SERVER_1:-}" ]; then
        validate_ip "DNS_SERVER_1" "$DNS_SERVER_1" || validation_failed=1
    fi
    
    if [ -n "${DNS_SERVER_2:-}" ]; then
        validate_ip "DNS_SERVER_2" "$DNS_SERVER_2" || validation_failed=1
    fi

    # Recursive DNS resolver (opt-in second unbound instance): validate its
    # port even before checking all listener collisions below.
    if [ "${ENABLE_DNS_RECURSIVE:-false}" = "true" ]; then
        local recursive_port="${RECURSIVE_DNS_PORT:-$DEFAULT_RECURSIVE_DNS_PORT}"
        validate_number "RECURSIVE_DNS_PORT" "$recursive_port" || validation_failed=1
        validate_port "RECURSIVE_DNS_PORT" "$recursive_port" || validation_failed=1

        if [ "${ALLOW_EXTERNAL_RECURSIVE_ACCESS:-false}" = "true" ]; then
            if [ -z "${RECURSIVE_DNS_ALLOWED_NETS:-}" ]; then
                log_json ERROR "validate_environment" \
                    "ALLOW_EXTERNAL_RECURSIVE_ACCESS=true requires RECURSIVE_DNS_ALLOWED_NETS"
                validation_failed=1
            fi
            log_json WARN "validate_environment" \
                "recursive resolver reachable from the network (explicit opt-in) - restrict to a trusted LAN: the unbound ACL limits clients to RECURSIVE_DNS_ALLOWED_NETS, an Internet-exposed port stays refused"
        fi
    fi

    # Prometheus metrics: valid port + valid listen address
    # (METRICS_BIND must be an IP; 0.0.0.0 triggers a warning).
    if [ "${ENABLE_METRICS:-false}" = "true" ]; then
        validate_port "METRICS_PORT" "${METRICS_PORT:-9100}" || validation_failed=1
        validate_ip "METRICS_BIND" "${METRICS_BIND:-127.0.0.1}" || validation_failed=1
        if [ "${METRICS_BIND:-127.0.0.1}" = "0.0.0.0" ]; then
            log_json WARN "validate_environment" \
                "METRICS_BIND=0.0.0.0 exposes the metrics endpoint to the network - restrict to trusted LAN"
        fi
    fi

    # Every local listener is registered below, including the two fixed
    # internal DNS ports. This catches collisions before a daemon fails later
    # with a bind error.
    local -a listener_names=(dnsmasq unbound-dot)
    local -a listener_ports=(53 5053)
    if [[ "${PROXY_PORT:-3128}" =~ ^(0|[1-9][0-9]*)$ ]]; then
        listener_names+=("PROXY_PORT")
        listener_ports+=("${PROXY_PORT:-3128}")
        if [ "${PROXY_PORT:-3128}" -le 65534 ] &&
           [ -n "${PROXY_USER:-}" ] && [ -n "${PROXY_PASS:-}" ]; then
            listener_names+=("Privoxy auth backend")
            listener_ports+=("$((PROXY_PORT + 1))")
        else
            # Reserve the conventional backend even before credentials are
            # configured, matching the documented port layout and historical
            # recursive-resolver guard.
            listener_names+=("PROXY_PORT+1 (reserved)")
            listener_ports+=("$((PROXY_PORT + 1))")
        fi
    fi
    if [ "${ENABLE_METRICS:-false}" = "true" ]; then
        listener_names+=("METRICS_PORT")
        listener_ports+=("${METRICS_PORT:-9100}")
    fi
    if [ "${ENABLE_DNS_RECURSIVE:-false}" = "true" ]; then
        listener_names+=("RECURSIVE_DNS_PORT")
        listener_ports+=("${RECURSIVE_DNS_PORT:-$DEFAULT_RECURSIVE_DNS_PORT}")
    fi

    local i j
    for ((i = 0; i < ${#listener_ports[@]}; i++)); do
        [[ "${listener_ports[i]}" =~ ^[0-9]+$ ]] || continue
        for ((j = i + 1; j < ${#listener_ports[@]}; j++)); do
            [[ "${listener_ports[j]}" =~ ^[0-9]+$ ]] || continue
            if [ "${listener_ports[i]}" = "${listener_ports[j]}" ]; then
                log_json ERROR "validate_environment" \
                    "Port collision: ${listener_names[i]} and ${listener_names[j]} both use ${listener_ports[i]}"
                validation_failed=1
            fi
        done
    done

    if [ -n "${PROXY_USER:-}" ] && [ -z "${PROXY_PASS:-}" ] ||
       [ -z "${PROXY_USER:-}" ] && [ -n "${PROXY_PASS:-}" ]; then
        log_json ERROR "validate_environment" \
            "PROXY_USER and PROXY_PASS must be configured together"
        validation_failed=1
    fi
    if [ -n "${PROXY_PASS:-}" ] &&
       [[ ! "${PROXY_PASS}" =~ ^[A-Za-z0-9._-]+$ ]]; then
        log_json ERROR "validate_environment" \
            "Invalid PROXY_PASS: tinyproxy BasicAuth accepts only [A-Za-z0-9._-]"
        validation_failed=1
    fi

    if [ "${ENABLE_DOT:-false}" = "true" ] &&
       [ -z "${DOT_DNS_SERVERS:-}" ]; then
        log_json ERROR "validate_environment" \
            "ENABLE_DOT=true requires DOT_DNS_SERVERS"
        validation_failed=1
    fi
    if [ "${ENABLE_DNSSEC:-false}" = "true" ] &&
       [ "${ENABLE_DOT:-false}" != "true" ]; then
        log_json ERROR "validate_environment" \
            "ENABLE_DNSSEC=true requires ENABLE_DOT=true"
        validation_failed=1
    fi
    if [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ] &&
       [ -z "${DNS_BLOCKLIST_URLS:-}" ]; then
        log_json ERROR "validate_environment" \
            "ENABLE_DNS_BLOCKLIST=true requires DNS_BLOCKLIST_URLS"
        validation_failed=1
    fi
    if [ "${NETBIRD_PQ_MLKEM_STRICT:-false}" = "true" ] &&
       [ "${NETBIRD_PQ_MLKEM:-false}" != "true" ]; then
        log_json ERROR "validate_environment" \
            "NETBIRD_PQ_MLKEM_STRICT=true requires NETBIRD_PQ_MLKEM=true"
        validation_failed=1
    fi

    # Two simultaneous mesh VPNs is unusual (routing conflicts
    # possible): allowed but explicitly reported.
    if [ "${ENABLE_TAILSCALE:-false}" = "true" ] &&
       [ "${ENABLE_NETBIRD:-false}" = "true" ]; then
        log_json WARN "validate_environment" \
            "both Tailscale and NetBird are enabled - two mesh VPNs will run concurrently, verify routing requirements"
    fi

# DNS_FROM_VPN assumes classic DNS mode: DoT to a third party
# (unbound -> AdGuard/Quad9) would short-circuit the servers pushed
# by the provider and break the geographic consistency of the
# tunnel. Explicit refusal (fail-closed) rather than a silent
# switchover: one of the two must be disabled.
    if [ "${DNS_FROM_VPN:-false}" = "true" ] &&
       [ "${ENABLE_DOT:-false}" = "true" ]; then
        log_json WARN "validate_environment" \
            "DNS_FROM_VPN=true requires ENABLE_DOT=false - DoT to a third party would override the VPN-pushed DNS"
        validation_failed=1
    fi

    if [ "$validation_failed" -eq 1 ]; then
        log_json WARN "validate_environment" \
            "Some environment variables are invalid - check logs above"
        return 1
    fi

    log_json INFO "validate_environment" \
        "All environment variables validated successfully"
    return 0
}

# Validates a mounted file and emits a stable, actionable startup error.
# Usage: validate_mounted_file VAR_NAME FILE_PATH
validate_mounted_file() {
    local var_name="$1"
    local file="$2"

    if [ -z "$file" ] || [ ! -f "$file" ]; then
        log_json ERROR "validate_startup" \
            "${var_name} file is missing" \
            "path=${file}" "hint=mount the file into the container read-only"
        return 1
    fi
    if [ ! -r "$file" ]; then
        log_json ERROR "validate_startup" \
            "${var_name} file is not readable" \
            "path=${file}"
        return 1
    fi
    if [ ! -s "$file" ]; then
        log_json ERROR "validate_startup" \
            "${var_name} file is empty" \
            "path=${file}"
        return 1
    fi
    return 0
}

# Validates file references from an OpenVPN profile. Inline blocks and
# inline-valued directives are intentionally skipped.
# Usage: validate_openvpn_profile CONFIG_FILE
validate_openvpn_profile() {
    local conf="$1"
    local failed=0 directive referenced_path
    local conf_dir
    conf_dir=$(dirname "$conf")

    while IFS=$'\t' read -r directive referenced_path; do
        if [ -z "$referenced_path" ] ||
           [ "$referenced_path" = "inline" ] ||
           [ "$referenced_path" = "[inline]" ]; then
            continue
        fi
        case "$referenced_path" in
            /*) ;;
            *) referenced_path="${conf_dir}/${referenced_path}" ;;
        esac
        validate_mounted_file "OpenVPN ${directive}" "$referenced_path" || failed=1
    done < <(awk '
        BEGIN { file_directive="^(ca|cert|key|dh|pkcs12|tls-auth|tls-crypt|tls-crypt-v2|secret|crl-verify|auth-user-pass|http-proxy-user-pass|extra-certs)$" }
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*</ { next }
        {
            line=$0
            sub(/^[[:space:]]+/, "", line)
            directive=line
            sub(/[[:space:]].*$/, "", directive)
            if (directive !~ file_directive) next
            path=line
            sub(/^[^[:space:]]+[[:space:]]+/, "", path)
            sub(/[[:space:]]+#.*$/, "", path)
            sub(/^[[:space:]]+/, "", path)
            sub(/[[:space:]]+$/, "", path)
            if (path ~ /^"/) {
                quoted=substr(path, 2)
                end=index(quoted, "\"")
                if (end) path=substr(quoted, 1, end-1)
            } else if (path ~ /^\047/) {
                quoted=substr(path, 2)
                end=index(quoted, "\047")
                if (end) path=substr(quoted, 1, end-1)
            } else {
                sub(/[[:space:]].*$/, "", path)
            }
            print directive "\t" path
        }
    ' "$conf")

    local missing_directive
    missing_directive=$(awk '
        BEGIN { d="^(ca|cert|key|dh|pkcs12|tls-auth|tls-crypt|tls-crypt-v2|secret|crl-verify|auth-user-pass|http-proxy-user-pass|extra-certs)$" }
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*</ { next }
        {
            line=$0; sub(/^[[:space:]]+/, "", line)
            option=line; sub(/[[:space:]].*$/, "", option)
            if (option !~ d) next
            path=line; sub(/^[^[:space:]]+[[:space:]]+/, "", path)
            if (path == line || path == "") {
                print option; exit
            }
        }
    ' "$conf")
    [ -z "$missing_directive" ] || failed=1

    if ! awk '
        /^[[:space:]]*#/ { next }
        { sub(/^[[:space:]]+/, ""); if ($1 == "remote" && NF >= 2) found=1 }
        END { exit !found }
    ' "$conf"; then
        log_json ERROR "validate_startup" \
            "OpenVPN profile has no remote directive" \
            "config=${conf}"
        failed=1
    fi

    [ "$failed" -eq 0 ]
}

# Performs full preflight validation after secrets and defaults are loaded.
# Usage: validate_startup
validate_startup() {
    local failed=0
    validate_environment || failed=1

    case "${VPN_TYPE_SELECTED:-}" in
        openvpn)
            validate_mounted_file "VPN_CONF (OpenVPN)" "${VPN_CONF:-}" || failed=1
            if [ -f "${VPN_CONF:-}" ]; then
                validate_openvpn_profile "$VPN_CONF" || failed=1
            fi
            ;;
        wireguard)
            validate_mounted_file "VPN_CONF (WireGuard)" "${VPN_CONF:-}" || failed=1
            if [ -f "${VPN_CONF:-}" ]; then
                local required
                for required in Address PrivateKey Endpoint PublicKey; do
                    if ! awk -F= -v key="$required" '
                        { k=$1; gsub(/[[:space:]]/, "", k) }
                        tolower(k) == tolower(key) {
                            v=$0; sub(/^[^=]*=/, "", v)
                            gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
                            if (length(v)) found=1
                        }
                        END { exit !found }
                    ' "$VPN_CONF"; then
                        log_json ERROR "validate_startup" \
                            "WireGuard profile is missing a required value" \
                            "key=${required}" "config=${VPN_CONF}"
                        failed=1
                    fi
                done
            fi
            ;;
        *)
            log_json ERROR "validate_startup" \
                "Invalid VPN mode - use openvpn or wireguard" \
                "provided=${VPN_TYPE_SELECTED:-${VPN_TYPE:-}}"
            failed=1
            ;;
    esac

    if [ -n "${DOT_TLS_CERT_BUNDLE:-}" ]; then
        validate_mounted_file "DOT_TLS_CERT_BUNDLE" "$DOT_TLS_CERT_BUNDLE" || failed=1
    fi

    check_proxy_exposure || failed=1

    if [ "$failed" -ne 0 ]; then
        log_json ERROR "validate_startup" \
            "Startup validation failed - refusing to start"
        return 1
    fi

    log_json INFO "validate_startup" \
        "Startup validation completed successfully" \
        "vpn_type=${VPN_TYPE_SELECTED}" "vpn_conf=${VPN_CONF}"
    return 0
}

# S2: refuses to expose a proxy WITHOUT authentication outside the Docker network.
# Returns 1 if ALLOW_EXTERNAL_PROXY_ACCESS=true without PROXY_USER/PROXY_PASS,
# except with the explicit opt-out ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY=true.
# Usage: check_proxy_exposure
check_proxy_exposure() {
    [ "${ALLOW_EXTERNAL_PROXY_ACCESS:-false}" = "true" ] || return 0

    if [ -n "${PROXY_USER:-}" ] && [ -n "${PROXY_PASS:-}" ]; then
        return 0
    fi

    if [ "${ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY:-false}" = "true" ]; then
        log_json WARN "check_proxy_exposure" \
            "OPEN PROXY: external access enabled WITHOUT authentication (ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY=true)"
        return 0
    fi

    log_json ERROR "check_proxy_exposure" \
        "ALLOW_EXTERNAL_PROXY_ACCESS=true requires PROXY_USER and PROXY_PASS - refusing to start an open proxy" \
        "hint=set PROXY_USER/PROXY_PASS, or ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY=true to explicitly accept an open proxy"
    return 1
}

# ===========================================================================
# Structured JSON logging (compatible with start.sh)
# ===========================================================================

# Log a message in JSON format
# Usage: log_json LEVEL COMPONENT MESSAGE [key1=value1 key2=value2 ...]
log_json() {
    local level="$1"
    local component="$2"
    local message="$3"
    shift 3

    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    local extra=""
    for kv in "$@"; do
        local k v
        k="${kv%%=*}"
        v="${kv#*=}"
        # Escape special characters for JSON
        v="${v//\\/\\\\}"
        v="${v//\"/\\\"}"
        v="${v//$'\n'/\\n}"
        v="${v//$'\t'/\\t}"
        extra="${extra}, \"${k}\": \"${v}\""
    done

    local escaped_message
    escaped_message="${message//\\/\\\\}"
    escaped_message="${escaped_message//\"/\\\"}"
    escaped_message="${escaped_message//$'\n'/\\n}"
    escaped_message="${escaped_message//$'\t'/\\t}"

    # stderr: stdout is sometimes captured by the caller (build_tailscale_up_flags)
    printf '{"ts":"%s","level":"%s","component":"%s","msg":"%s"%s}\n' \
        "$ts" "$level" "$component" "$escaped_message" "$extra" >&2
}

# ===========================================================================
# Network functions
# ===========================================================================

# Finds the active VPN interface (tun or tap)
# Returns the interface name, or empty if not found
# Usage: find_vpn_interface
find_vpn_interface() {
    local dev

    while read -r dev; do
        case "$dev" in
            tun*|tap*|wg*)
                # Check that the interface has a valid IP address
                if ip -4 addr show dev "$dev" up scope global 2>/dev/null | grep -q 'inet '; then
                    printf '%s\n' "$dev"
                    return 0
                fi
                ;;
        esac
    done < <(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1)

    return 1
}

# Checks whether the VPN tunnel is ready
# Usage: vpn_tunnel_ready
vpn_tunnel_ready() {
    local dev
    dev=$(find_vpn_interface) || return 1
    ip -4 addr show dev "$dev" up scope global 2>/dev/null | grep -q 'inet '
}

# Waits for the VPN tunnel to be ready
# Usage: wait_for_vpn_tunnel TIMEOUT_SECONDS
wait_for_vpn_tunnel() {
    local timeout_s="$1"
    local elapsed=0

    while [ "$elapsed" -lt "$timeout_s" ]; do
        if vpn_tunnel_ready; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done

    return 1
}

# ===========================================================================
# DNS functions
# ===========================================================================

# Resolves a hostname to an IP using several fallback DNS servers
# Returns ONLY the first IP
# Usage: resolve_hostname HOSTNAME [DNS_SERVER_1 DNS_SERVER_2 ...]
resolve_hostname() {
    local hostname="$1"
    shift
    local dns_servers=("$@")
    
    # If no DNS server provided, use the default servers
    if [ ${#dns_servers[@]} -eq 0 ]; then
        dns_servers=("$DEFAULT_DNS_SERVER_1" "$DEFAULT_DNS_SERVER_2")
    fi

    local ip=""
    
    # Try dig first
    for dns in "${dns_servers[@]}"; do
        ip=$(dig +short "$hostname" @"$dns" A 2>/dev/null | grep -E '^[0-9.]+$' | head -1 || true)
        if [ -n "$ip" ]; then
            echo "$ip"
            return 0
        fi
    done
    
    # Try nslookup
    for dns in "${dns_servers[@]}"; do
        ip=$(nslookup "$hostname" "$dns" 2>/dev/null | awk '/^Address: /{ if ($2 !~ /:/) {print $2; exit} }' || true)
        if [ -n "$ip" ]; then
            echo "$ip"
            return 0
        fi
    done
    
    return 1
}

# Resolves a hostname to ALL its IPs (returns one IP per line)
# STABILITY FIX #10 (continued): resolves ALL IPs for a hostname
# Usage: resolve_hostname_all HOSTNAME [DNS_SERVER_1 DNS_SERVER_2 ...]
resolve_vpn_ips() {
    local hostname="$1"
    shift
    local dns_servers=("$@")

    if [ ${#dns_servers[@]} -eq 0 ]; then
        dns_servers=("$DEFAULT_DNS_SERVER_1" "$DEFAULT_DNS_SERVER_2")
    fi

    local dns ips
    if command -v dig >/dev/null 2>&1; then
        # B1: "dig host A AAAA" is invalid - only the last type is
        # taken into account (only IPv6 came back). Two explicit queries
        # per server. +time=2 +tries=1: otherwise ~4 s per silent server,
        # several minutes for a .ovpn with some ten remotes.
        for dns in "${dns_servers[@]}"; do
            ips=$(dig +short +time=2 +tries=1 @"$dns" "$hostname" A "$hostname" AAAA 2>/dev/null |
                grep -E '^[0-9a-fA-F.:]+$' || true)
            if [ -n "$ips" ]; then
                echo "$ips"
                return 0
            fi
        done
        return 1
    fi

    # nslookup fallback: only if dig is missing (3.1 - otherwise we double
    # the wait on a silent DNS). Handle the busybox format ("Address 1: ip
    # host"), the classic one ("Addresses:  ip, ip") and skip the server itself.
    # busybox nslookup has no -timeout=; we bound it with timeout(1).
    for dns in "${dns_servers[@]}"; do
        ips=$(timeout 5 nslookup "$hostname" "$dns" 2>/dev/null |
            awk -v srv="$dns" '
                /^Name:/ { inans = 1 }
                inans && /Address/ {
                    for (i = 1; i <= NF; i++) {
                        ip = $i
                        sub(/^Addresses?:?/, "", ip)
                        sub(/^[0-9]+:/, "", ip)
                        sub(/,$/, "", ip)
                        if (ip != srv && ip != "" && ip ~ /^[0-9a-fA-F.:]+$/ && ip !~ /#/) print ip
                    }
                }' || true)
        if [ -n "$ips" ]; then
            echo "$ips"
            return 0
        fi
    done

    return 1
}

resolve_hostname_all() {
    local hostname="$1"
    shift
    local dns_servers=("$@")
    
    # If no DNS server provided, use the default servers
    if [ ${#dns_servers[@]} -eq 0 ]; then
        dns_servers=("$DEFAULT_DNS_SERVER_1" "$DEFAULT_DNS_SERVER_2")
    fi

    local ips=""
    
    # Try dig first - returns ALL IPs
    for dns in "${dns_servers[@]}"; do
        ips=$(dig +short +time=2 +tries=1 "$hostname" @"$dns" A 2>/dev/null | grep -E '^[0-9.]+$' || true)
        if [ -n "$ips" ]; then
            echo "$ips"
            return 0
        fi
    done
    
    # Try nslookup - returns ALL IPs
    for dns in "${dns_servers[@]}"; do
        ips=$(timeout 4 nslookup "$hostname" "$dns" 2>/dev/null | awk '/^Address: /{ if ($2 !~ /:/) print $2 }' || true)
        if [ -n "$ips" ]; then
            echo "$ips"
            return 0
        fi
    done
    
    return 1
}

# ===========================================================================
# Process management functions
# ===========================================================================

# Kills a process if it is running
# Usage: kill_if_running PID
kill_if_running() {
    local pid="${1:-}"
    # Refuses empty, 0 and non-numeric: "kill 0" would kill the whole
    # process group of the caller (supervisor) and stop the container.
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 0
    kill "$pid" 2>/dev/null || true
}

# Checks whether a process is running
# Usage: is_process_running PID
is_process_running() {
    local pid="${1:-}"
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null
}

# Waits for a process to terminate
# Usage: wait_for_process PID [TIMEOUT]
wait_for_process() {
    local pid="${1:-}"
    local timeout="${2:-60}"

    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 0
    local elapsed=0

    while [ "$elapsed" -lt "$timeout" ]; do
        if ! is_process_running "$pid"; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done

    return 1
}

# ===========================================================================
# OpenVPN configuration functions
# ===========================================================================

# Extract port and protocol from VPN configuration (OpenVPN or WireGuard)
# Usage: get_vpn_port_proto [CONFIG_FILE]
get_vpn_port_proto() {
    local conf="${1:-$DEFAULT_VPN_CONF}"
    
    VPN_PORT="$DEFAULT_VPN_PORT"
    VPN_PROTO="$DEFAULT_VPN_PROTO"
    
    # If VPN_TYPE is wireguard, set WireGuard-specific values
    if [ "${VPN_TYPE:-openvpn}" = "wireguard" ]; then
        VPN_PORT="51820"
        VPN_PROTO="udp"
        return 0
    fi
    
    # Otherwise, extract from OpenVPN configuration
    if [ -f "$conf" ]; then
        # Extract port from remote directive
        VPN_PORT=$(awk '
            /^remote / {
                for (i=1; i<=NF; i++)
                    if ($i ~ /:/) { split($i, a, ":"); print a[2]; exit }
                if (NF >= 3) { print $3; exit }
            }' "$conf" | head -1)
        VPN_PORT=${VPN_PORT:-$DEFAULT_VPN_PORT}
        
        # Extract protocol
        VPN_PROTO=$(awk '/^proto /{print $2; exit}' "$conf")
        VPN_PROTO=${VPN_PROTO:-$DEFAULT_VPN_PROTO}
    fi

    # Normalization for iptables: udp4/tcp4/udp6/tcp6/tcp-client/-server
    case "$VPN_PROTO" in
        udp*) VPN_PROTO="udp" ;;
        tcp*) VPN_PROTO="tcp" ;;
        *) VPN_PROTO="$DEFAULT_VPN_PROTO" ;;
    esac
}

# Extracts the endpoints (remote) of an OpenVPN configuration.
# Robust (R3): ignores CR (Windows .ovpn files), handles the "port"
# directive, a remote without an explicit port (conf default port, else
# 1194), and normalizes the protocol (udp/tcp, 4/6/-client/-server suffixes).
# Prints "ip port proto" per remote (port never empty).
# Usage: parse_vpn_remotes [CONFIG_FILE]
parse_vpn_remotes() {
    local conf="${1:-$DEFAULT_VPN_CONF}"
    [ -f "$conf" ] || return 0

    # B5: two passes - the 1st memorizes the default values (port/proto)
    # regardless of their order relative to the remotes. The values carried
    # by the remote line itself always take priority (OpenVPN standard).
    # 3.3: <connection> blocks carry their own port/proto -
    # memorize the values PER BLOCK in the 1st pass and restore them in the
    # 2nd, otherwise the 1st block inherits the values of the last (wrong rule
    # -> remote blocked by the kill switch).
    awk '
        function emit(host, port, proto) {
            if (port == "") port = "1194"
            if (proto == "") proto = "udp"
            # Normalization: udp4/udp6/tcp4/tcp6/tcp-client/tcp-server -> udp/tcp
            if (proto ~ /^udp/) proto = "udp"
            else if (proto ~ /^tcp/) proto = "tcp"
            else return
            print host, port, proto
        }
        # v6-3.2: UTF-8 BOM - otherwise the 1st directive of the file
        # is not recognized. The sub is unconditional and has no effect
        # on the following lines.
        { sub(/^\xef\xbb\xbf/, ""); sub(/\r$/, "") }
        FNR == NR {
            if ($1 == "<connection>") { inblock = 1; bport = ""; bproto = ""; brport = ""; blkstart = nblk + 1 }
            if ($1 == "</connection>") {
                for (i = blkstart; i <= nblk; i++) { blkport[i] = bport; blkproto[i] = bproto; blkrport[i] = brport }
                inblock = 0
            }
            if ($1 == "port" && $2 != "") {
                if (inblock) bport = $2; else dport = $2
            }
            # v6-3.1: rport sets the REMOTE port (priority over port)
            if ($1 == "rport" && $2 != "") {
                if (inblock) brport = $2; else drport = $2
            }
            if ($1 == "proto" && $2 != "") {
                if (inblock) bproto = $2; else dproto = $2
            }
            if ($1 == "remote" && inblock) { nblk++ }
            next
        }
        $1 == "<connection>" { inblock2 = 1; next }
        $1 == "</connection>" { inblock2 = 0; next }
        $1 == "remote" {
            host = $2
            if (inblock2) {
                # v5-3.2: an option missing from the block inherits the
                # global value (OpenVPN standard) - otherwise global tcp proto + block
                # without proto gave udp (wrong rule, VPN blocked).
                k = ++blkseen
                proto = blkproto[k]
                if (proto == "") proto = dproto
                # v7: port resolution PER SCOPE, the most local one wins
                # (rport = explicit remote port, priority over port within
                # the same scope). v6 applied the global rport at the end of
                # the computation and overrode the block-specific port.
                if (blkrport[k] != "") port = blkrport[k]
                else if (blkport[k] != "") port = blkport[k]
                else if (drport != "") port = drport
                else port = dport
            } else {
                proto = dproto
                if (drport != "") port = drport
                else port = dport
            }
            # An explicit port on the remote line still wins over everything
            # (OpenVPN standard).
            if ($3 ~ /^[0-9]+$/) {
                port = $3
                if ($4 != "") proto = $4
            } else if ($3 != "") {
                proto = $3
            }
            emit(host, port, proto)
        }' "$conf" "$conf"
}

# Extracts the port and protocol of the WireGuard Endpoint (wg0.conf)
# Usage: get_wireguard_endpoint [CONFIG_FILE]
get_wireguard_endpoint() {
    local conf="${1:-${VPN_DIR}/wg0.conf}"
    [ -f "$conf" ] || return 1

    awk -F'=' '
        /^[[:space:]]*Endpoint[[:space:]]*=/ {
            ep = $2
            gsub(/[[:space:]]/, "", ep)
            # B4/sec. 4-4: "host:port" for IPv4/hostname, "[v6]:port" for IPv6.
            # The old split(:) broke on IPv6 addresses.
            if (ep ~ /^\[/) {
                match(ep, /^\[[^]]*\]/)
                host = substr(ep, 2, RLENGTH - 2)
                port = substr(ep, RLENGTH + 2)
            } else {
                n = split(ep, a, ":")
                host = a[1]
                port = (n > 1) ? a[n] : ""
            }
            print host, port
            exit
        }' "$conf"
}

# ===========================================================================
# dnsmasq configuration functions
# ===========================================================================

# Extracts the upstream DNS servers from the dnsmasq configuration
# Usage: get_dns_upstreams [CONFIG_FILE]
get_dns_upstreams() {
    local conf="${1:-$DEFAULT_DNSMASQ_CONF}"
    [ -f "$conf" ] || return 0
    
    grep -E '^[[:space:]]*server=' "$conf" \
        | sed 's/.*server=\([^#]*\).*/\1/' \
        | awk -F'[#@]' '{print $1}'
}

# ===========================================================================
# Privoxy configuration functions
# ===========================================================================

# Extracts the Privoxy listen port from its configuration
# Usage: get_privoxy_port [CONFIG_FILE]
get_privoxy_port() {
    local conf="${1:-$DEFAULT_PRIVOXY_CONF}"
    local port="$DEFAULT_PROXY_PORT"
    
    if [ -f "$conf" ]; then
        local addr
        addr=$(awk '/^[[:space:]]*listen-address/{print $2; exit}' "$conf" || true)
        [ -n "$addr" ] && port=$(echo "$addr" | awk -F: '{print $NF}')
    fi
    
    echo "$port"
}

# Configures the Privoxy runtime config (with or without authentication).
# Read-only rootfs (roadmap "Read-only filesystem"): the image config
# ($PRIVOXY_SOURCE_CONF, /etc/privoxy/privoxy.config) is NEVER modified.
# The 1st run copies it to $PRIVOXY_CONF (/run, tmpfs in --read-only mode);
# supervisor restarts re-sed the same file
# (idempotent: the listen-address line is replaced, never duplicated).
# Usage: configure_privoxy_auth
configure_privoxy_auth() {
    log_json INFO "configure_privoxy_auth" \
        "Configuring Privoxy authentication"

    # Read-only rootfs: /etc/privoxy/privoxy.config is never edited.
    # 1st start: copy of the image config to $PRIVOXY_CONF (/run,
    # tmpfs in read_only mode). Supervisor restart: the file already exists,
    # we re-sed the same instance (idempotent).
    if [ ! -f "$PRIVOXY_CONF" ]; then
        if [ -f "${PRIVOXY_SOURCE_CONF:-$DEFAULT_PRIVOXY_SOURCE_CONF}" ]; then
            mkdir -p "$(dirname "$PRIVOXY_CONF")" 2>/dev/null || true
            cp "${PRIVOXY_SOURCE_CONF:-$DEFAULT_PRIVOXY_SOURCE_CONF}" \
                "$PRIVOXY_CONF" 2>/dev/null || true
        fi
    fi

    local user="${PROXY_USER:-}"
    local pass="${PROXY_PASS:-}"
    local privoxy_port
    local privoxy_addr

    if [ -n "$user" ] && [ -n "$pass" ]; then
        privoxy_port=$((PROXY_PORT + 1))
        privoxy_addr="127.0.0.1"

        sed -i \
            "s|^listen-address .*|listen-address ${privoxy_addr}:${privoxy_port}|" \
            "$PRIVOXY_CONF"

        log_json INFO "configure_privoxy_auth" \
            "auth enabled - privoxy on ${privoxy_addr}:${privoxy_port}"
    else
        privoxy_port="$PROXY_PORT"
        privoxy_addr="0.0.0.0"

        sed -i \
            "s|^listen-address .*|listen-address ${privoxy_addr}:${privoxy_port}|" \
            "$PRIVOXY_CONF"

        log_json INFO "configure_privoxy_auth" \
            "no auth - privoxy on ${privoxy_addr}:${privoxy_port}"
    fi

    # S3: sed -i recreates the file -> it becomes root:root again. Privoxy
    # launched with --user refuses a config owned by root (check_file_rights).
    # Restore the owner expected by the daemon. The file is opened
    # wide for reading (644): the Privoxy config contains no secret
    # (auth is handled by tinyproxy) and stat() requires traversing the
    # directory - a mode too strict makes the daemon startup fail.
    chown "${PROXY_RUN_USER:-webproxy}":"${PROXY_RUN_USER:-webproxy}" "$PRIVOXY_CONF" 2>/dev/null || true
    chmod 644 "$PRIVOXY_CONF" 2>/dev/null || true
    chmod a+rx "$(dirname "$PRIVOXY_CONF")" 2>/dev/null || true
    log_json DEBUG "configure_privoxy_auth" \
        "privoxy config ownership" \
        "file=${PRIVOXY_CONF}" "owner=$(stat -c '%U:%G' "$PRIVOXY_CONF" 2>/dev/null || echo '?')" \
        "mode=$(stat -c '%a' "$PRIVOXY_CONF" 2>/dev/null || echo '?')" \
        "dir_mode=$(stat -c '%a' "$(dirname "$PRIVOXY_CONF")" 2>/dev/null || echo '?')"
}

# ===========================================================================
# Connectivity test functions
# ===========================================================================

# Tests HTTP connectivity through the proxy
# Usage: test_http_proxy [PROXY_URL] [TEST_URL]
test_http_proxy() {
    local proxy_url="${1:-http://127.0.0.1:$DEFAULT_PROXY_PORT}"
    local test_url="${2:-$DEFAULT_PROXY_TEST_URL}"
    
    if ! command -v curl >/dev/null 2>&1; then
        log_json WARN "test_http_proxy" "curl not available"
        return 1
    fi
    
    if curl -fsS --connect-timeout 3 --max-time 5 --proxy "$proxy_url" "$test_url" >/dev/null 2>&1; then
        return 0
    fi
    
    return 1
}

# Tests local DNS resolution
# Usage: test_dns_resolution [HOSTNAME] [DNS_SERVER]
test_dns_resolution() {
    local hostname="${1:-$DEFAULT_PROXY_TEST_HOST}"
    local dns_server="${2:-127.0.0.1}"
    
    if command -v getent >/dev/null 2>&1; then
        if getent ahosts "$hostname" >/dev/null 2>&1; then
            return 0
        fi
    fi

    if command -v nslookup >/dev/null 2>&1; then
        if nslookup "$hostname" "$dns_server" >/dev/null 2>&1; then
            return 0
        fi
    elif command -v dig >/dev/null 2>&1; then
        if dig @"$dns_server" "$hostname" +short >/dev/null 2>&1; then
            return 0
        fi
    fi

    return 1
}

# ===========================================================================
# Utility functions
# ===========================================================================

# Checks whether a command exists
# Usage: command_exists COMMAND
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Generates a unique temporary file name
# Usage: temp_file [PREFIX]
temp_file() {
    local prefix="${1:-tmp}"
    mktemp "/tmp/${prefix}.XXXXXX"
}

# Reads a file and returns its content
# Usage: read_file FILE
read_file() {
    local file="$1"
    [ -f "$file" ] && cat "$file" || echo ""
}

# Writes to a file atomically
# Usage: write_file FILE CONTENT
write_file() {
    local file="$1"
    local content="$2"
    local tmp
    
    tmp=$(temp_file "write_file")
    echo "$content" > "$tmp"
    mv -f "$tmp" "$file"
}

# ===========================================================================
# Initialization
# ===========================================================================

# Loads a secret from VAR_FILE into VAR, then removes it from exported env.
# Usage: load_secret VAR
load_secret() {
    local var="$1" file_var="${1}_FILE" file
    file="${!file_var:-}"
    [ -n "$file" ] || return 0
    if [ -n "${!var:-}" ]; then
        log_json WARN "load_secret" \
            "${file_var} overrides the value from ${var}" \
            "var=${var}" "file_var=${file_var}"
    fi
    if [ ! -f "$file" ]; then
        log_json ERROR "load_secret" "secret file is missing" \
            "var=${file_var}" "path=${file}"
        return 1
    fi
    if [ ! -r "$file" ]; then
        log_json ERROR "load_secret" "secret file is unreadable" \
            "var=${file_var}" "path=${file}"
        return 1
    fi
    if [ ! -s "$file" ]; then
        log_json ERROR "load_secret" "secret file is empty" \
            "var=${file_var}" "path=${file}"
        return 1
    fi
    printf -v "$var" '%s' "$(<"$file")"
    export -n "$var"
    unset "$file_var"
}

# Initializes environment variables with default values
# Usage: init_environment
init_environment() {
    local _v
    for _v in PROXY_PASS TAILSCALE_AUTHKEY NETBIRD_SETUP_KEY; do
        load_secret "$_v" || return 1
    done

    # VPN configuration
    : "${VPN_TYPE:=openvpn}"
    case "${VPN_TYPE,,}" in
        openvpn|ovpn)
            VPN_TYPE_SELECTED="openvpn"
            ;;
        wireguard|wg)
            VPN_TYPE_SELECTED="wireguard"
            ;;
        *)
            VPN_TYPE_SELECTED="${VPN_TYPE}"
            ;;
    esac
    VPN_TYPE="$VPN_TYPE_SELECTED"
    : "${OPENVPN_ENABLED:=true}"
    : "${WIREGUARD_ENABLED:=false}"
    : "${VPN_PROTO:=$DEFAULT_VPN_PROTO}"
    : "${VPN_PORT:=$DEFAULT_VPN_PORT}"
    
    # Proxy configuration
    : "${PROXY_PORT:=$DEFAULT_PROXY_PORT}"
    : "${PROXY_USER:=}"
    : "${PROXY_PASS:=}"
    : "${PROXY_PROFILE:=normal}"
    : "${ALLOW_EXTERNAL_PROXY_ACCESS:=false}"
    : "${PROXY_TEST_HOST:=$DEFAULT_PROXY_TEST_HOST}"
    : "${PROXY_TEST_URL:=$DEFAULT_PROXY_TEST_URL}"
    
    # DNS
    : "${DNS_SERVER_1:=$DEFAULT_DNS_SERVER_1}"
    : "${DNS_SERVER_2:=$DEFAULT_DNS_SERVER_2}"
    : "${DNS_PORT:=$DEFAULT_DNS_PORT}"
    : "${HEALTHCHECK_IP:=$DEFAULT_HEALTHCHECK_IP}"
    : "${ROUTE_TEST_IP:=$DEFAULT_ROUTE_TEST_IP}"
    # false = DNS via the tunnel only (historical behavior).
    # true  = DNS_SERVER_1/2 and DoT/DoH servers reached via the local network.
    : "${DNS_BYPASS_VPN:=false}"
    # DNS_FROM_VPN: false = dnsmasq keeps DNS_SERVER_1/2 as upstreams.
    # true  = once the tunnel is up, dnsmasq switches to the DNS servers
    #         provided by the VPN provider: dhcp-option pushed by OpenVPN
    #         (hook scripts/vpn-dns-up.sh) or DNS line of wg0.conf
    #         (lib/wireguard.sh). DNS_SERVER_1/2 remain the bootstrap
    #         (remote resolution) and fallback upstreams.
    : "${DNS_FROM_VPN:=false}"
    
    # DoT
    : "${ENABLE_DOT:=false}"
    : "${DOT_DNS_SERVERS:=tls://dns.adguard-dns.com,tls://dns.quad9.net}"
    : "${DOT_IP_REFRESH_INTERVAL:=3600}"
    : "${DOT_PORT:=$DEFAULT_DOT_PORT}"
    : "${ENABLE_DNSSEC:=false}"
    : "${DOT_TLS_CERT_BUNDLE:=}"
    : "${DNS_SPLIT:=}"

    # Recursive DNS resolver (opt-in, independent of ENABLE_DOT)
    : "${ENABLE_DNS_RECURSIVE:=false}"
    : "${RECURSIVE_DNS_PORT:=$DEFAULT_RECURSIVE_DNS_PORT}"
    : "${RECURSIVE_DNS_ALLOWED_NETS:=$DEFAULT_RECURSIVE_DNS_ALLOWED_NETS}"
    : "${ALLOW_EXTERNAL_RECURSIVE_ACCESS:=false}"
    : "${RECURSIVE_DNS_VERBOSITY:=1}"
    : "${RECURSIVE_ANCHOR_FILE:=/var/lib/unbound/root-recursive.key}"
    : "${UNBOUND_RECURSIVE_CONF:=/run/unbound/unbound-recursive.conf}"

    # DNS ad/tracking blocking
    : "${ENABLE_DNS_BLOCKLIST:=false}"
    : "${DNS_BLOCKLIST_URLS:=https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts}"
    : "${DNS_BLOCKLIST_REFRESH_INTERVAL:=86400}"
    : "${DNS_BLOCKLIST_MIN_AGE:=3600}"
    : "${DNS_BLOCKLIST_ALLOWLIST:=}"
    
    # Healthcheck
    : "${SKIP_HEALTHCHECK_FIRST_MINUTES:=2}"
    : "${HEALTHCHECK_INTERVAL:=60}"
    
    # Tailscale
    : "${ENABLE_TAILSCALE:=false}"
    : "${TAILSCALE_AUTHKEY:=}"
    : "${TAILSCALE_FLAGS:=}"
    : "${TAILSCALE_ACCEPT_ROUTES:=false}"
    : "${TAILSCALE_HOSTNAME:=openvpn-client-proxy}"
    : "${TAILSCALE_ADVERTISE_EXIT_NODE:=false}"
    : "${TAILSCALE_NO_LOGS_NO_SUPPORT:=true}"
    
    # NetBird (alternative mesh VPN, see start.sh / README)
    : "${ENABLE_NETBIRD:=false}"
    : "${NETBIRD_SETUP_KEY:=}"
    : "${NETBIRD_MANAGEMENT_URL:=}"
    : "${NETBIRD_FLAGS:=}"
    : "${NETBIRD_DATA_DIR:=/var/lib/netbird}"
    : "${NETBIRD_PQ_MLKEM:=false}"
    : "${NETBIRD_PQ_MLKEM_STRICT:=false}"
    : "${NETBIRD_ACCEPT_DNS:=false}"
    : "${NETBIRD_ACCEPT_CLIENT_ROUTES:=false}"
    
    # Metrics
    : "${ENABLE_METRICS:=false}"
    : "${METRICS_PORT:=$DEFAULT_METRICS_PORT}"
    : "${METRICS_BIND:=127.0.0.1}"
    : "${METRIC_VPN_UP:=0}"
    : "${METRIC_RESTART_COUNT:=0}"
    : "${METRIC_DOT_ACTIVE:=0}"
    : "${METRIC_START_TS:=$(date +%s)}"
    : "${METRIC_LAST_RESTART_TS:=0}"
    
    # Security
    : "${DROP_CAPS:=false}"
    : "${COLLECT_REAL_IP:=false}"
    : "${PROXY_RUN_USER:=webproxy}"
    : "${PROXY_ALLOW_PRIVATE_NETWORKS:=false}"
    : "${ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY:=false}"
    
    # Directories and file paths
    : "${VPN_DIR:=$DEFAULT_VPN_DIR}"
    if [ -z "${VPN_CONF:-}" ]; then
        case "$VPN_TYPE_SELECTED" in
            wireguard) VPN_CONF="${VPN_DIR}/wg0.conf" ;;
            *) VPN_CONF="${VPN_DIR}/vpn.conf" ;;
        esac
    fi
    : "${conf:=$VPN_CONF}"
    : "${VPN_PUSHED_DNS_FILE:=$DEFAULT_VPN_PUSHED_DNS_FILE}"
    : "${TAILSCALE_RUN_DIR:=/var/run/tailscale}"
    : "${METRICS_DIR:=$DEFAULT_METRICS_DIR}"
    : "${VPN_HEALTHY_FILE:=/tmp/vpn_healthy}"
    : "${RESOLV_CONF:=$DEFAULT_RESOLV_CONF}"
    : "${DNSMASQ_CONF:=$DEFAULT_DNSMASQ_CONF}"
    : "${PRIVOXY_CONF:=$DEFAULT_PRIVOXY_CONF}"
    : "${PRIVOXY_SOURCE_CONF:=$DEFAULT_PRIVOXY_SOURCE_CONF}"
    : "${DOT_IP_MAP_FILE:=/tmp/dot_ip_map}"
    : "${DOT_FORWARD_ADDRS_FILE:=/tmp/dot_forward_addrs}"
    : "${UNBOUND_CONF:=/run/unbound/unbound.conf}"
    : "${DNS_BLOCKLIST_COMPILED_UNBOUND:=/tmp/dns_blocklist_unbound.conf}"
    : "${DNS_BLOCKLIST_COMPILED_DNSMASQ:=/tmp/dns_blocklist_dnsmasq.conf}"
    : "${DNS_BLOCKLIST_RAW_DIR:=/tmp/dns_blocklist_raw}"
    : "${DNS_BLOCKLIST_STATE_FILE:=/tmp/dns_blocklist_last_download}"

    # The runtime compares canonical values. Normalize legacy boolean spellings
    # once at the boundary, while leaving invalid values intact for validation.
    for _v in \
        ENABLE_DOT DNS_BYPASS_VPN DNS_FROM_VPN ENABLE_DNS_BLOCKLIST \
        ENABLE_DNSSEC ENABLE_TAILSCALE ENABLE_NETBIRD TAILSCALE_ACCEPT_ROUTES \
        TAILSCALE_ADVERTISE_EXIT_NODE TAILSCALE_NO_LOGS_NO_SUPPORT \
        NETBIRD_PQ_MLKEM NETBIRD_PQ_MLKEM_STRICT NETBIRD_ACCEPT_DNS \
        NETBIRD_ACCEPT_CLIENT_ROUTES ENABLE_DNS_RECURSIVE \
        ALLOW_EXTERNAL_RECURSIVE_ACCESS ENABLE_METRICS DROP_CAPS \
        OPENVPN_DROP_PRIVILEGES ALLOW_EXTERNAL_PROXY_ACCESS \
        ALLOW_UNAUTHENTICATED_EXTERNAL_PROXY PROXY_ALLOW_PRIVATE_NETWORKS \
        COLLECT_REAL_IP OPENVPN_ENABLED WIREGUARD_ENABLED; do
        case "${!_v,,}" in
            true|1|yes) printf -v "$_v" '%s' true ;;
            false|0|no) printf -v "$_v" '%s' false ;;
        esac
    done

    # Global maps/counters must be initialized for strict mode (set -u).
    declare -gA SERVICE_PIDS
    declare -gA DOT_HOST_IP_MAP

    : "${DOT_RESOLVED_IPS:=}"

    SERVICE_PIDS[vpn]="${SERVICE_PIDS[vpn]:-0}"
    SERVICE_PIDS[privoxy]="${SERVICE_PIDS[privoxy]:-0}"
    SERVICE_PIDS[nginx]="${SERVICE_PIDS[nginx]:-0}"
    SERVICE_PIDS[dnsmasq]="${SERVICE_PIDS[dnsmasq]:-0}"
    SERVICE_PIDS[unbound]="${SERVICE_PIDS[unbound]:-0}"
    SERVICE_PIDS[unbound_recursive]="${SERVICE_PIDS[unbound_recursive]:-0}"
    SERVICE_PIDS[tailscaled]="${SERVICE_PIDS[tailscaled]:-0}"
    SERVICE_PIDS[netbird]="${SERVICE_PIDS[netbird]:-0}"
    SERVICE_PIDS[metrics]="${SERVICE_PIDS[metrics]:-0}"
    SERVICE_PIDS[dot_refresh]="${SERVICE_PIDS[dot_refresh]:-0}"
    SERVICE_PIDS[blocklist_refresh]="${SERVICE_PIDS[blocklist_refresh]:-0}"
}

# ===========================================================================
# End of file
# ===========================================================================

# Loading completion message
if [ "${COMMON_SH_LOADED+x}" != "true" ]; then
    COMMON_SH_LOADED=true
    log_json DEBUG "common.sh" "Common functions loaded" "version=${SCRIPT_VERSION}" "date=${SCRIPT_DATE}"
fi


