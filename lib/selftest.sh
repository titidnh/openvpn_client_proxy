#!/bin/bash

# Return 0 = OK (direct egress blocked), 1 = LEAK.

killswitch_selftest() {
    local phys target=1.1.1.1
    phys=$(get_physical_iface)
    phys="${phys:-eth0}"
    case " ${VPN_REMOTE_IPS:-} " in
        *" ${target}|"*) target=9.9.9.9 ;;
    esac
    if curl -s --interface "$phys" --connect-timeout 3 -o /dev/null "https://${target}/" 2>/dev/null; then
        log_json ERROR "selftest" "KILL SWITCH LEAK: direct egress via ${phys} succeeded" "target=${target}"
        return 1
    fi
    log_json INFO "selftest" "kill switch verified: direct egress blocked" "iface=${phys}"
    return 0
}
