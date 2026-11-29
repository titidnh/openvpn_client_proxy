#!/bin/bash

# ===========================================================================
# vpn-selector.sh - VPN type detection and configuration
#
# This script determines which VPN type to use (OpenVPN or WireGuard) based
# on the VPN_TYPE environment variable and configures the settings needed
# for iptables and interfaces.
#
# License: MIT
# ===========================================================================

set -euo pipefail

# Source common functions
source "/usr/local/lib/common.sh"

# ===========================================================================
# VPN type validation
# ===========================================================================
validate_vpn_type() {
    local vpn_type="${1:-openvpn}"
    
    case "${vpn_type,,}" in
        openvpn|ovpn)
            echo "openvpn"
            return 0
            ;;
        wireguard|wg)
            echo "wireguard"
            return 0
            ;;
        *)
            log_json ERROR "validate_vpn_type" \
                "Invalid VPN type. Use: openvpn or wireguard" \
                "provided=${vpn_type}"
            return 1
            ;;
    esac
}

# ===========================================================================
# Export VPN configuration variables
# ===========================================================================
export_vpn_config() {
    local vpn_type="$1"
    
    case "$vpn_type" in
        openvpn)
            export VPN_TYPE="openvpn"
            export VPN_INTERFACE_PATTERN="tun\|tap"
            export VPN_CONF="/vpn/vpn.conf"
            export OPENVPN_ENABLED="true"
            export WIREGUARD_ENABLED="false"
            
            log_json INFO "export_vpn_config" \
                "OpenVPN configuration loaded" \
                "interface_pattern=${VPN_INTERFACE_PATTERN}"
            ;;
        wireguard)
            export VPN_TYPE="wireguard"
            export VPN_INTERFACE_PATTERN="wg0"
            export VPN_CONF="/vpn/wg0.conf"
            export OPENVPN_ENABLED="false"
            export WIREGUARD_ENABLED="true"
            
            log_json INFO "export_vpn_config" \
                "WireGuard configuration loaded" \
                "interface_pattern=${VPN_INTERFACE_PATTERN}"
            ;;
    esac
}

# ===========================================================================
# Check required configuration files
# ===========================================================================
check_vpn_config_files() {
    local vpn_type="$1"
    local vpn_dir="${2:-/vpn}"
    
    case "$vpn_type" in
        openvpn)
            if [ ! -f "${vpn_dir}/vpn.conf" ]; then
                log_json ERROR "check_vpn_config_files" \
                    "OpenVPN config file not found" \
                    "path=${vpn_dir}/vpn.conf"
                return 1
            fi
            log_json INFO "check_vpn_config_files" \
                "OpenVPN config file found" \
                "path=${vpn_dir}/vpn.conf"
            ;;
        wireguard)
            if [ ! -f "${vpn_dir}/wg0.conf" ]; then
                log_json WARN "check_vpn_config_files" \
                    "WireGuard config file not found" \
                    "path=${vpn_dir}/wg0.conf"
                log_json INFO "check_vpn_config_files" \
                    "Expected format - see skill documentation"
                return 1
            fi
            log_json INFO "check_vpn_config_files" \
                "WireGuard config file found" \
                "path=${vpn_dir}/wg0.conf"
            ;;
    esac
}

# ===========================================================================
# Main entry point
# ===========================================================================
main() {
    local vpn_type="${VPN_TYPE:-openvpn}"
    
    log_json INFO "main" "Starting VPN selector" "vpn_type=${vpn_type}"
    
    # Validate the VPN type
    if ! vpn_type=$(validate_vpn_type "$vpn_type"); then
        return 1
    fi
    
    # Export the configuration
    export_vpn_config "$vpn_type"
    
    # Check the configuration files
    if ! check_vpn_config_files "$vpn_type"; then
        log_json WARN "main" \
            "Configuration file check failed, continuing anyway"
    fi
    
    log_json INFO "main" "VPN selector completed successfully"
    return 0
}

# Run only if invoked directly (not sourced)
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
