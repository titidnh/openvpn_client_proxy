#!/bin/bash
# Supervisor orchestration extracted from start.sh

# Interruptible wait: the INT/TERM trap runs during the sleep
# instead of waiting for the command to finish (H9).
sleep_wait() {
    sleep "$1" &
    wait $! 2>/dev/null || true
}

# B3: clean stack shutdown. The supervisor's "continue" statements must
# clean up the services already started, otherwise a transient failure leaves
# orphan processes (privoxy can no longer bind on the next
# iteration -> permanent blockage until the container restarts).
stop_stack() {
    local s
    for s in vpn nginx privoxy unbound unbound_recursive dnsmasq; do
        kill_if_running "${SERVICE_PIDS[$s]:-0}"
        SERVICE_PIDS[$s]=0
    done
    pkill -x privoxy 2>/dev/null
    pkill -x tinyproxy 2>/dev/null
    return 0
}

# State flags for background tasks: do not depend on the attempt
# counter, otherwise a DNS failure at iteration 1 prevents metrics/refresh
# from starting for the whole life of the container (C7).
_BG_METRICS_STARTED=0
_BG_DOT_REFRESH_STARTED=0
_BG_BLOCKLIST_REFRESH_STARTED=0

supervise_all() {
    log_json INFO "supervisor" \
        "Starting supervisor" \
        "version=3.2.0"

    local attempt=0
    local FW_FAIL_MAX=5
    local FW_FAIL_COUNT=0

    # S10: an invalid configuration is no longer ignored - the values
    # end up in arithmetic expressions and iptables rules.
    if ! validate_environment; then
        log_json ERROR "supervisor" \
            "invalid configuration - refusing to start (see errors above)"
        return 1
    fi

    # S2: never an open proxy without authentication.
    if ! check_proxy_exposure; then
        return 1
    fi

    # Kill switch from the first second (H5): without it the container
    # runs in default ACCEPT during the blocklist/dnsmasq/unbound phases.
    # sec. 4-6: without a kill switch, the container would leak - explicit stop
    # rather than a silent default-ACCEPT startup.
    if ! firewall_early_lockdown; then
        log_json ERROR "supervisor" \
            "early lockdown failed - aborting (no kill switch possible)"
        return 1
    fi

    # Memorize the physical default route before any VPN: allows restoring it
    # if it disappears (cleanup_routes_on_restart, v10 analysis para. 2).
    snapshot_default_route

    # Memorize the real public IP (anti-leak reference for check_vpn_ip)
    capture_real_ip

    cp "$RESOLV_CONF" /tmp/resolv.conf.bak 2>/dev/null || true

    echo "nameserver ${DNS_SERVER_1}" > "$RESOLV_CONF"
    echo "nameserver ${DNS_SERVER_2}" >> "$RESOLV_CONF"

    while true; do
        attempt=$((attempt + 1))

        # Monotonic Prometheus counter: never goes down (M1).
        # The initial iteration (attempt=1) is NOT a restart.
        if [ "$attempt" -gt 1 ]; then
            METRIC_RESTART_COUNT=$((METRIC_RESTART_COUNT + 1))
            METRIC_LAST_RESTART_TS=$(date +%s)
            # S1: the final kill switch only allows DNS via the tunnel,
            # but this cycle restarts dnsmasq/unbound BEFORE the VPN. The proxy is
            # stopped at this point: re-opening the bootstrap DNS is leak-free.
            firewall_open_bootstrap_dns
        fi

        # Phase 0: DNS blocklist
        if [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ]; then
            if download_blocklists; then
                compile_blocklists || true
            fi
        fi

        # v10 analysis para. 3: from iteration 2 on, if the DoT IP cache
        # exists (validated at bootstrap), the WHOLE classic resolution
        # phase is useless and blocking under the kill switch (external port 53
        # is closed). We load DOT_RESOLVED_IPS from the cache and
        # go straight to unbound (~10 s instead of several minutes).
        if [ "${ENABLE_DOT:-false}" = "true" ] && [ -s "$DOT_IP_MAP_FILE" ]; then
            log_json INFO "supervisor" \
                "cached DoT IPs found - skipping classic DNS bootstrap phases"
            DOT_RESOLVED_IPS=$(awk -F= '{printf "%s ", $2}' "$DOT_IP_MAP_FILE" 2>/dev/null || true)
            unset DOT_HOST_IP_MAP 2>/dev/null || true
            declare -gA DOT_HOST_IP_MAP=()
            local map_host map_ips
            for map_host in $(awk -F= '{print $1}' "$DOT_IP_MAP_FILE" 2>/dev/null); do
                map_ips=$(grep "^${map_host}=" "$DOT_IP_MAP_FILE" 2>/dev/null | cut -d= -f2- || true)
                DOT_HOST_IP_MAP["$map_host"]="$map_ips"
            done
        fi

        # Phase 1: classic DNS (only if no usable DoT cache)
        if [ "${ENABLE_DOT:-false}" != "true" ] || [ ! -s "$DOT_IP_MAP_FILE" ]; then
            start_dnsmasq_classic

            if ! wait_for_dns_ready 30; then
                log_json WARN "supervisor" "classic dns not ready - continuing"
            else
                sleep_wait 2
            fi

            # Phase 1.5: Pre-load DoT IPs
            if [ "${ENABLE_DOT:-false}" = "true" ]; then
                preload_dot_ips
            fi
        fi

        # Phase 2: Unbound / DoT
        start_unbound

        if [ "${ENABLE_DOT:-false}" = "true" ] && [ -s "$DOT_FORWARD_ADDRS_FILE" ]; then
            log_json INFO "supervisor" "DoT configured - waiting for stabilization..."
            sleep_wait 3
        fi

        # DNS readiness check
        if [ "${ENABLE_DOT:-false}" = "true" ]; then
            log_json INFO "supervisor" "waiting for DNS services to be ready..."

            local dns_ready=0
            local i

            for i in $(seq 1 90); do
                if nc -z -w 2 127.0.0.1 5053 >/dev/null 2>&1; then
                    if test_unbound_dns_robust; then
                        dns_ready=1
                        log_json INFO "supervisor" "DoT DNS ready" "wait_cycles=${i}"
                        break
                    fi
                elif [ $((i % 10)) -eq 0 ]; then
                    log_json DEBUG "supervisor" "DoT DNS still initializing" "cycles=${i}"
                fi

                sleep_wait 2
            done

            if [ "$dns_ready" -ne 1 ]; then
                log_json ERROR "supervisor" "DNS services (unbound/dnsmasq) not ready - retrying"
                kill_if_running "${SERVICE_PIDS[dnsmasq]}"
                kill_if_running "${SERVICE_PIDS[unbound]}"

                SERVICE_PIDS[dnsmasq]=0
                SERVICE_PIDS[unbound]=0

                sleep_wait 5
                continue
            fi
        else
            local dns_ready=0
            local i

            for i in $(seq 1 15); do
                if nslookup example.com 127.0.0.1 >/dev/null 2>&1 || \
                   dig @127.0.0.1 example.com +short 2>/dev/null | grep -q .; then
                    dns_ready=1
                    break
                fi

                sleep_wait 1
            done

            if [ "$dns_ready" -ne 1 ]; then
                log_json ERROR "supervisor" "dnsmasq not ready after 15s - retrying"
                kill_if_running "${SERVICE_PIDS[dnsmasq]}"
                SERVICE_PIDS[dnsmasq]=0

                sleep_wait 5
                continue
            fi
        fi

        # Firewall and services
        # H4: no more set -e - every critical return value is checked.
        # If the kill switch cannot be set, we do NOT start the
        # services (fail-closed): a proxy without a kill switch would leak.
        if ! setup_iptables; then
            # 3.2: VPN_REMOTE_IPS is computed only once at bootstrap.
            # If the DNS was unavailable at boot, retrying in the loop
            # will not re-resolve anything (frozen empty list) -> infinite loop. After
            # FW_FAIL_MAX consecutive failures, we exit: the Docker
            # restart policy will relaunch a full bootstrap (which
            # will re-resolve the remotes).
            FW_FAIL_COUNT=$((FW_FAIL_COUNT + 1))
            log_json ERROR "supervisor" \
                "setup_iptables failed - refusing to start services (fail-closed)" \
                "consecutive_failures=${FW_FAIL_COUNT}/${FW_FAIL_MAX}"
            if [ "$FW_FAIL_COUNT" -ge "$FW_FAIL_MAX" ]; then
                log_json ERROR "supervisor" \
                    "giving up after ${FW_FAIL_COUNT} consecutive firewall failures - exiting for full re-bootstrap"
                stop_stack
                return 1
            fi
            stop_stack
            sleep_wait 30
            continue
        fi
        # S5: the IPv6 failure is also blocking (fail-closed).
        if ! setup_ip6tables; then
            FW_FAIL_COUNT=$((FW_FAIL_COUNT + 1))
            log_json ERROR "supervisor" \
                "setup_ip6tables failed - refusing to start services (fail-closed)" \
                "consecutive_failures=${FW_FAIL_COUNT}/${FW_FAIL_MAX}"
            stop_stack
            if [ "$FW_FAIL_COUNT" -ge "$FW_FAIL_MAX" ]; then
                return 1
            fi
            sleep_wait 30
            continue
        fi
        FW_FAIL_COUNT=0
        if ! killswitch_selftest; then
            log_json ERROR "supervisor" "kill switch self-test failed - refusing to start services (fail-closed)"
            stop_stack
            return 1
        fi
        setup_proxy_routing

        if ! start_privoxy; then
            log_json ERROR "supervisor" "privoxy failed to start"
            stop_stack
            sleep_wait 10
            continue
        fi
        if ! start_nginx_auth; then
            log_json ERROR "supervisor" "auth proxy failed to start"
            stop_stack
            sleep_wait 10
            continue
        fi
        if ! start_vpn_service; then
            log_json ERROR "supervisor" "VPN service failed to start"
            stop_stack
            sleep_wait 10
            continue
        fi

        # Opt-in recursive resolver (ENABLE_DNS_RECURSIVE): independent
        # auxiliary service - a failure must not compromise the VPN stack
        # (non-fatal by design; queries also need the tunnel to answer).
        if recursive_dns_enabled; then
            if ! start_unbound_recursive; then
                log_json ERROR "supervisor" \
                    "recursive resolver failed to start (non-fatal)"
            fi
        fi

        if [ "$_BG_METRICS_STARTED" -eq 0 ]; then
            start_metrics
            _BG_METRICS_STARTED=1
        fi
        if [ "$_BG_DOT_REFRESH_STARTED" -eq 0 ]; then
            start_dot_ip_refresh
            _BG_DOT_REFRESH_STARTED=1
        fi
        if [ "$_BG_BLOCKLIST_REFRESH_STARTED" -eq 0 ]; then
            start_blocklist_refresh
            _BG_BLOCKLIST_REFRESH_STARTED=1
        fi

        log_json INFO "supervisor" "waiting for VPN tunnel..."

        local tun_ready=0
        if wait_for_vpn_tunnel 30; then
            tun_ready=1
        fi

        if [ "$tun_ready" -eq 1 ]; then
            setup_return_routes
            check_vpn_ip || true

            log_json INFO "supervisor" "waiting for tunnel to be fully operational..."

            local full_ready=0
            # v12: in DoT mode, unbound must re-establish its TLS
            # connections (853) via the tunnel before curl resolves api.ipify.org -
            # the 15 s window was too short (Tailscale was
            # definitively skipped while the tunnel became healthy ~40 s
            # later, see keepalive "tunnel health confirmed").
            local full_tries=3
            [ "${ENABLE_DOT:-false}" = "true" ] && full_tries=9
            for i in $(seq 1 "$full_tries"); do
                if check_vpn_ip && nslookup example.com 127.0.0.1 >/dev/null 2>&1; then
                    full_ready=1
                    break
                fi
                sleep_wait 5
            done

            if [ "$full_ready" -eq 1 ]; then
                touch "$VPN_HEALTHY_FILE"
                METRIC_VPN_UP=1
                start_tailscale
                start_netbird
            else
                log_json WARN "supervisor" \
                    "tunnel not fully operational yet - Tailscale deferred to keepalive loop"
                rm -f "$VPN_HEALTHY_FILE"
                METRIC_VPN_UP=0
            fi
        else
            log_json WARN "supervisor" "tunnel not ready after 30s - skipping return routes"
            rm -f "$VPN_HEALTHY_FILE"
            METRIC_VPN_UP=0
        fi

        if [ "$attempt" -eq 1 ]; then
            drop_capabilities
        fi

        update_metrics

        log_json INFO "supervisor" "all services running" "vpn=${SERVICE_PIDS[vpn]}" "dnsmasq=${SERVICE_PIDS[dnsmasq]:-unknown}" "privoxy=${SERVICE_PIDS[privoxy]:-unknown}" "nginx_auth=${SERVICE_PIDS[nginx]:-disabled}" "tailscaled=${SERVICE_PIDS[tailscaled]:-disabled}" "netbird=${SERVICE_PIDS[netbird]:-disabled}" "unbound=${SERVICE_PIDS[unbound]:-disabled}" "unbound_recursive=${SERVICE_PIDS[unbound_recursive]:-disabled}" "metrics=${SERVICE_PIDS[metrics]:-disabled}" "dot_refresh=${SERVICE_PIDS[dot_refresh]:-disabled}" "blocklist_refresh=${SERVICE_PIDS[blocklist_refresh]:-disabled}"

        log_json INFO "supervisor" "waiting 40s before first healthcheck for stability..."
        sleep_wait 40

        local fail=0
        local start_time
        start_time=$(date +%s)
        local stable_cycles=0

        log_json INFO "supervisor" "entering keepalive loop - sentinel vpn_healthy will be maintained" "interval=10s"

        local keepalive_cycles=0
        # v12: deferred Tailscale - launched as soon as the tunnel is really
        # healthy if the startup window missed it (DoT: unbound must
        # re-establish its 853 connections via the tunnel). start_tailscale is
        # idempotent (guard on SERVICE_PIDS/tailscaled).
        local tailscale_pending=0
        if [ "${ENABLE_TAILSCALE:-false}" = "true" ] && \
           [ "${SERVICE_PIDS[tailscaled]:-0}" -eq 0 ]; then
            tailscale_pending=1
        fi
        local netbird_pending=0
        if [ "${ENABLE_NETBIRD:-false}" = "true" ] && \
           [ "${SERVICE_PIDS[netbird]:-0}" -eq 0 ]; then
            netbird_pending=1
        fi
        while true; do
            sleep_wait 10
            keepalive_cycles=$((keepalive_cycles + 1))
            fail=0

            local current_time
            local elapsed_minutes
            current_time=$(date +%s)
            elapsed_minutes=$(( (current_time - start_time) / 60 ))

            # "Frozen IPs" debt (v10): periodic re-resolution of the VPN
            # remotes. refresh_vpn_remote_ips already updates the firewall and the
            # VPN_REMOTE_MAP without cutting the current tunnel (rules
            # added BEFORE removal, established connection preserved by conntrack
            # ESTABLISHED,RELATED). A HEALTHY tunnel is THEREFORE NOT restarted
            # here: the new IPs are pinned by openvpn.sh at the next
            # (re)start of the VPN - spontaneous (provider disconnect) or
            # driven by the failure detected by the probes below
            # (check_vpn_routing / healthcheck), the relaunch then using
            # the fresh map. Restarting on any IP change broke
            # a stable tunnel for nothing (hourly DNS rotation of the provider).
            local refresh_interval="${VPN_REMOTE_REFRESH_INTERVAL:-3600}"
            if [ "$refresh_interval" != "0" ] && \
               [ "$((refresh_interval / 10))" -gt 0 ] && \
               [ $((keepalive_cycles % (refresh_interval / 10) )) -eq 0 ]; then
                if ! refresh_vpn_remote_ips; then
                    log_json INFO "supervisor" \
                        "VPN remote IPs changed - firewall updated, new IPs will be pinned on next VPN (re)start"
                fi
            fi

            if ! check_vpn_routing; then

# DNS_FROM_VPN: once the tunnel is really up, switch
# dnsmasq to the DNS pushed by the provider (dhcp-option
# OpenVPN captured by vpn-dns-up.sh, or DNS line of wg0.conf
# captured by start_wireguard). apply_vpn_pushed_dns is
# idempotent: without a file or upstream change, it
# restarts nothing.
            if [ "${DNS_FROM_VPN:-false}" = "true" ] && \
               vpn_tunnel_ready && \
               [ -s "${VPN_PUSHED_DNS_FILE:-/run/vpn-pushed-dns}" ]; then
                apply_vpn_pushed_dns || true
            fi
                log_json WARN "supervisor" "VPN tunnel is down"
                rm -f "$VPN_HEALTHY_FILE"
                METRIC_VPN_UP=0

                if restart_vpn_service; then
                    setup_return_routes
                    if check_vpn_ip && nslookup example.com 127.0.0.1 >/dev/null 2>&1; then
                        touch "$VPN_HEALTHY_FILE"
                        METRIC_VPN_UP=1
                        log_json INFO "supervisor" "VPN tunnel recovered without full service restart"
                        update_metrics
                        continue
                    fi
                fi

                fail=1
            fi

            if [ "$fail" -eq 0 ]; then
                local dns_ok=0
                if [ "${ENABLE_DOT:-false}" = "true" ]; then
                    if nc -z -w 2 127.0.0.1 5053 >/dev/null 2>&1 && test_unbound_dns_robust && nslookup example.com 127.0.0.1 >/dev/null 2>&1; then
                        dns_ok=1
                    fi
                else
                    if nslookup example.com 127.0.0.1 >/dev/null 2>&1 || dig @127.0.0.1 example.com +short 2>/dev/null | grep -q .; then
                        dns_ok=1
                    fi
                fi

                if [ "$dns_ok" -eq 1 ]; then
                    touch "$VPN_HEALTHY_FILE"
                    METRIC_VPN_UP=1
                    if [ "$tailscale_pending" -eq 1 ] && \
                       check_vpn_ip && start_tailscale; then
                        tailscale_pending=0
                        log_json INFO "supervisor" \
                            "tunnel now fully operational - Tailscale started"
                    fi
                    if [ "$netbird_pending" -eq 1 ] && \
                       check_vpn_ip && start_netbird; then
                        netbird_pending=0
                        log_json INFO "supervisor" \
                            "tunnel now fully operational - NetBird started"
                    fi
                    if [ $((keepalive_cycles % 6)) -eq 0 ]; then
                        log_json DEBUG "supervisor" "tunnel health confirmed" "cycles=${keepalive_cycles}" "vpn_healthy=true"
                    fi
                else
                    # Don't remove sentinel if healthcheck is in progress (prevents race condition)
                    if [ ! -f /tmp/healthcheck_in_progress ]; then
                        rm -f "$VPN_HEALTHY_FILE"
                        log_json WARN "supervisor" "local DNS health check failed"
                    else
                        log_json WARN "supervisor" "local DNS health check failed but healthcheck in progress - keeping sentinel"
                    fi
                    METRIC_VPN_UP=0
                    fail=1
                fi
            fi

            local hc_every=$(( ${HEALTHCHECK_INTERVAL:-60} / 10 ))
            [ "$hc_every" -ge 1 ] || hc_every=1
            if [ "$fail" -eq 0 ] && [ "$elapsed_minutes" -ge "$SKIP_HEALTHCHECK_FIRST_MINUTES" ]; then
                if [ $((keepalive_cycles % hc_every)) -eq 0 ] && ! run_service_healthcheck; then
                    fail=1
                fi
            elif [ "$elapsed_minutes" -lt "$SKIP_HEALTHCHECK_FIRST_MINUTES" ]; then
                log_json INFO "supervisor" "skipping healthcheck" "elapsed=${elapsed_minutes}min" "required=${SKIP_HEALTHCHECK_FIRST_MINUTES}min"
            fi

            if [ "$fail" -eq 0 ] && ! is_process_running "${SERVICE_PIDS[vpn]}"; then
                log_json ERROR "supervisor" "openvpn process died"
                fail=1
            fi

            if [ "$fail" -eq 0 ]; then
                local proxy_port
                proxy_port=$(get_privoxy_port)
                if ! nc -z -w 3 127.0.0.1 "$proxy_port" >/dev/null 2>&1; then
                    log_json ERROR "supervisor" "privoxy not listening" "port=${proxy_port}"
                    fail=1
                fi
            fi

            if [ "$fail" -eq 0 ] && [ "${SERVICE_PIDS[nginx]}" -ne 0 ]; then
                if ! is_process_running "${SERVICE_PIDS[nginx]}"; then
                    log_json ERROR "supervisor" "nginx auth proxy died"
                    fail=1
                elif ! nc -z -w 3 127.0.0.1 "${PROXY_PORT:-3128}" >/dev/null 2>&1; then
                    log_json ERROR "supervisor" "nginx auth proxy not listening"
                    fail=1
                fi
            fi

            if [ "$fail" -eq 0 ] && [ "${ENABLE_DOT:-false}" = "true" ]; then
                if ! is_process_running "${SERVICE_PIDS[unbound]}"; then
                    log_json ERROR "supervisor" "unbound process died"
                    METRIC_DOT_ACTIVE=0
                    fail=1
                elif ! nc -z -w 1 127.0.0.1 5053 >/dev/null 2>&1; then
                    log_json ERROR "supervisor" "unbound not listening on 5053"
                    METRIC_DOT_ACTIVE=0
                    fail=1
                fi
            fi

            if [ "$fail" -eq 0 ] && [ "${ENABLE_DNS_RECURSIVE:-false}" = "true" ]; then
                if ! is_process_running "${SERVICE_PIDS[unbound_recursive]:-0}"; then
                    log_json WARN "supervisor" \
                        "recursive unbound process died - restarting in place"
                    restart_unbound_recursive_if_needed || true
                fi
            fi

            if [ "$fail" -eq 0 ]; then
                # C8: the blocklist refresh (subshell) can relaunch dnsmasq
                # without updating SERVICE_PIDS. Re-read the real PID before
                # the test, otherwise false "process died" -> full restart.
                local dnsmasq_pid
                dnsmasq_pid=$(pidof dnsmasq 2>/dev/null | awk '{print $1}')
                if [ -n "$dnsmasq_pid" ]; then
                    SERVICE_PIDS[dnsmasq]="$dnsmasq_pid"
                fi
                if ! is_process_running "${SERVICE_PIDS[dnsmasq]}"; then
                    log_json ERROR "supervisor" "dnsmasq process died"
                    fail=1
                elif ! nslookup example.com 127.0.0.1 >/dev/null 2>&1 && ! dig @127.0.0.1 example.com +short 2>/dev/null | grep -q .; then
                    log_json ERROR "supervisor" "DNS resolution via 127.0.0.1 failed"
                    fail=1
                fi
            fi

            if [ "$fail" -eq 0 ] && [ "${SERVICE_PIDS[tailscaled]}" -ne 0 ]; then
                if ! is_process_running "${SERVICE_PIDS[tailscaled]}"; then
                    log_json ERROR "supervisor" "tailscaled process died"
                    fail=1
                fi
            fi

            if [ "$fail" -eq 0 ] && [ "${SERVICE_PIDS[netbird]:-0}" -ne 0 ]; then
                if ! is_process_running "${SERVICE_PIDS[netbird]}"; then
                    log_json ERROR "supervisor" "netbird process died"
                    fail=1
                fi
            fi

            if [ "$fail" -eq 0 ]; then
                update_metrics
                stable_cycles=$((stable_cycles + 1))
                if [ "$stable_cycles" -ge 6 ] && [ "$attempt" -gt 1 ]; then
                    attempt=1
                    stable_cycles=0
                    # METRIC_RESTART_COUNT is NOT reset: a Prometheus counter
                    # must never decrease (M1).
                    log_json INFO "supervisor" "services stable - backoff counter reset"
                fi
                continue
            fi

            log_json ERROR "supervisor" "failure detected - leaving keepalive loop" "attempt=${attempt}"
            rm -f "$VPN_HEALTHY_FILE"
            METRIC_VPN_UP=0
            update_metrics
            break
        done

        log_json ERROR "supervisor" "failure detected - restarting services" "attempt=${attempt}"
        rm -f "$VPN_HEALTHY_FILE"
        METRIC_VPN_UP=0
        METRIC_LAST_RESTART_TS=$(date +%s)
        update_metrics

        kill_if_running "${SERVICE_PIDS[vpn]}"
        kill_if_running "${SERVICE_PIDS[privoxy]}"
        kill_if_running "${SERVICE_PIDS[nginx]}"
        kill_if_running "${SERVICE_PIDS[dnsmasq]}"
        kill_if_running "${SERVICE_PIDS[tailscaled]}"
        kill_if_running "${SERVICE_PIDS[netbird]}"
        kill_if_running "${SERVICE_PIDS[unbound]}"
        kill_if_running "${SERVICE_PIDS[unbound_recursive]}"

        local pids_to_wait=""
        local pid
        for pid in "${SERVICE_PIDS[vpn]}" "${SERVICE_PIDS[privoxy]}" "${SERVICE_PIDS[nginx]}" "${SERVICE_PIDS[dnsmasq]}" "${SERVICE_PIDS[tailscaled]}" "${SERVICE_PIDS[netbird]}" "${SERVICE_PIDS[unbound]}" "${SERVICE_PIDS[unbound_recursive]}"; do
            if [ -n "$pid" ] && [ "$pid" -ne 0 ]; then
                pids_to_wait="$pids_to_wait $pid"
            fi
        done

        if [ -n "$pids_to_wait" ]; then
            wait $pids_to_wait 2>/dev/null || true
        fi

        cleanup_routes_on_restart

        SERVICE_PIDS[vpn]=0
        SERVICE_PIDS[privoxy]=0
        SERVICE_PIDS[nginx]=0
        SERVICE_PIDS[dnsmasq]=0
        SERVICE_PIDS[tailscaled]=0
        SERVICE_PIDS[netbird]=0
        SERVICE_PIDS[unbound]=0
        SERVICE_PIDS[unbound_recursive]=0

        DOT_RESOLVED_IPS=""
        unset DOT_HOST_IP_MAP
        declare -gA DOT_HOST_IP_MAP=()

        local sleep_s
        sleep_s=$((5 + attempt * 10))
        if [ "$sleep_s" -gt 60 ]; then
            sleep_s=60
        fi

        log_json INFO "supervisor" "stabilization wait ${sleep_s}s" "attempt=${attempt}"
        sleep_wait "$sleep_s"

        # Caps the grace delay increase: before, it grew by 5 at
        # every failure without limit (M12).
        SKIP_HEALTHCHECK_FIRST_MINUTES=$(( ${SKIP_HEALTHCHECK_FIRST_MINUTES:-0} + 5 ))
        if [ "$SKIP_HEALTHCHECK_FIRST_MINUTES" -gt 15 ]; then
            SKIP_HEALTHCHECK_FIRST_MINUTES=15
        fi
    done
}

