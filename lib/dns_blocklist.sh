#!/bin/bash
#
# dns_blocklist.sh - DNS Blocklist management module
# 
# Downloads, compiles, and manages DNS blocklists for dnsmasq/unbound
# Supports multiple formats: hosts, adblock, raw domain lists
#
# Licensed under the same terms as the main project
#

# Source common utilities (no-op if common.sh is already loaded - supervisor,
# bats tests: common.sh protects itself against double sourcing via
# COMMON_SH_LOADED; the /usr/local/lib/common.sh fallback is unchanged in
# the container)
# shellcheck source=/dev/null
if [ "${COMMON_SH_LOADED:-}" != "true" ]; then
    source "${LIB_DIR:-/usr/local/lib}/common.sh"
fi

download_blocklists() {
    [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ] || return 0

    mkdir -p "$DNS_BLOCKLIST_RAW_DIR"

    # Anti-burst: do not re-download on every internal supervisor retry
    # (same causes as the DoT problem). Only re-download if the cache is
    # older than DNS_BLOCKLIST_MIN_AGE, except on a forced call
    # (periodic refresh which deletes the state file beforehand).
    local min_age="${DNS_BLOCKLIST_MIN_AGE:-3600}"

    if [ -f "$DNS_BLOCKLIST_STATE_FILE" ]; then
        local last now age
        last=$(cat "$DNS_BLOCKLIST_STATE_FILE" 2>/dev/null || echo 0)
        now=$(date +%s)
        age=$((now - last))

        if [ "$age" -lt "$min_age" ]; then
            log_json INFO "dns_blocklist" \
                "cache still fresh - download skipped" \
                "age=${age}s" "min_age=${min_age}s"
            return 0
        fi
    fi

    if ! command_exists curl; then
        log_json WARN "dns_blocklist" "curl not available - blocklist disabled"
        return 1
    fi

    local urls
    urls=$(echo "${DNS_BLOCKLIST_URLS:-}" | tr ',' ' ')

    local ok=0
    local idx=0
    local url

    for url in $urls; do
        idx=$((idx + 1))

        local dest="${DNS_BLOCKLIST_RAW_DIR}/list_${idx}.txt"
        local tmp
        tmp=$(temp_file "blocklist_dl")

        if curl -fsSL --max-time 30 --retry 2 --retry-delay 2 \
            "$url" -o "$tmp" 2>/dev/null && [ -s "$tmp" ]; then

            mv -f "$tmp" "$dest"
            ok=$((ok + 1))

            # Remember the source URL next to the file so that compilation
            # can log the number of rules per list.
            printf '%s\n' "$url" > "${DNS_BLOCKLIST_RAW_DIR}/list_${idx}.url"

            log_json INFO "dns_blocklist" \
                "list downloaded" \
                "url=${url}" \
                "bytes=$(wc -c < "$dest" 2>/dev/null || echo 0)"
        else
            rm -f "$tmp"

            log_json WARN "dns_blocklist" \
                "download failed - keeping the previous copy if present" \
                "url=${url}"
        fi
    done

    if [ "$ok" -eq 0 ]; then
        # No source answered this time: if we already have files cached
        # from a previous run, we continue with them.
        if ls "${DNS_BLOCKLIST_RAW_DIR}"/*.txt >/dev/null 2>&1; then
            log_json WARN "dns_blocklist" \
                "all sources failed - reusing the existing cache"
            return 0
        fi

        log_json ERROR "dns_blocklist" \
            "no list available (failure + no cache) - blocklist inactive"
        return 1
    fi

    date +%s > "$DNS_BLOCKLIST_STATE_FILE"

    return 0
}

compile_blocklists() {
    [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ] || return 0

    if ! ls "${DNS_BLOCKLIST_RAW_DIR}"/*.txt >/dev/null 2>&1; then
        log_json WARN "dns_blocklist" "no source file to compile"
        return 1
    fi

    local tmp_all
    tmp_all=$(temp_file "blocklist_all")

    local f source_url tmp_list count_list
    local total_extracted=0

    for f in "${DNS_BLOCKLIST_RAW_DIR}"/*.txt; do
        [ -f "$f" ] || continue

        # Source URL if the .url manifest was written at download time,
        # otherwise the file name (cache from an earlier version)
        source_url=$(cat "${f%.txt}.url" 2>/dev/null || basename "$f")

        tmp_list=$(temp_file "blocklist_list")

        # hosts format: "0.0.0.0 domain" or "127.0.0.1 domain"
        grep -E '^[[:space:]]*(0\.0\.0\.0|127\.0\.0\.1)[[:space:]]+[a-zA-Z0-9]' \
            "$f" 2>/dev/null | awk '{print $2}' >> "$tmp_list" || true

        # Adblock/uBlock format: "||domain^"
        grep -oE '\|\|[a-zA-Z0-9.-]+\^' \
            "$f" 2>/dev/null | sed 's/^||//; s/\^$//' >> "$tmp_list" || true

        # dnsmasq format: "local=/domain/" (e.g. hagezi dnsmasq)
        grep -oE 'local=/[a-zA-Z0-9.-]+/' \
            "$f" 2>/dev/null | sed 's|^local=/||; s|/$||' >> "$tmp_list" || true

        # Raw list format: one domain per line, no comments
        grep -E '^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[[:space:]]*$' \
            "$f" 2>/dev/null | awk '{print $1}' >> "$tmp_list" || true

        count_list=$(wc -l < "$tmp_list" 2>/dev/null || echo 0)
        total_extracted=$((total_extracted + count_list))

        cat "$tmp_list" >> "$tmp_all"
        rm -f "$tmp_list"

        # Per-list visibility: 0 rules extracted = probably an unrecognized
        # format (already seen with dnsmasq lists "local=/domain/")
        if [ "$count_list" -eq 0 ]; then
            log_json WARN "dns_blocklist" \
                "no rule extracted from the list (unrecognized format?)" \
                "list=${source_url}" \
                "rules=${count_list}"
        else
            log_json INFO "dns_blocklist" \
                "rules loaded from the list" \
                "list=${source_url}" \
                "rules=${count_list}"
        fi
    done

    # Normalization: lowercase, sort, dedup, valid domain format
    local tmp_clean
    tmp_clean=$(temp_file "blocklist_clean")

    tr 'A-Z' 'a-z' < "$tmp_all" |
        sort -u |
        grep -E '^[a-z0-9.-]+\.[a-z]{2,}$' \
        > "$tmp_clean" || true

    rm -f "$tmp_all"

    # Safety exclusions: local/reserved/infra domains never blocked
    local tmp_filtered
    tmp_filtered=$(temp_file "blocklist_filtered")

    grep -vE '^(localhost|localhost\.localdomain|local|broadcasthost|ip6-[a-z]+|.*\.arpa|.*\.internal)$' \
        "$tmp_clean" > "$tmp_filtered" || true

    rm -f "$tmp_clean"

    # User allowlist (DNS_BLOCKLIST_ALLOWLIST) - false-positive guard
    local tmp_final
    tmp_final=$(temp_file "blocklist_final")

    if [ -n "${DNS_BLOCKLIST_ALLOWLIST:-}" ]; then
        local allow_pattern
        allow_pattern=$(echo "${DNS_BLOCKLIST_ALLOWLIST}" |
            tr ',' '|' |
            sed 's/\./\\./g')

        grep -vE "(^|\\.)(${allow_pattern})\$" \
            "$tmp_filtered" > "$tmp_final" || true
    else
        mv -f "$tmp_filtered" "$tmp_final"
    fi

    rm -f "$tmp_filtered" 2>/dev/null || true

    local total
    total=$(wc -l < "$tmp_final" 2>/dev/null || echo 0)

    # Guard: an abnormally small list probably signals a parsing problem
    # (unknown format) rather than a genuinely empty list.
    # We prefer keeping the previous valid compilation rather than breaking
    # DNS resolution with a near-empty list.
    if [ "$total" -lt 100 ]; then
        log_json WARN "dns_blocklist" \
            "compiled list abnormally small - keeping the previous version" \
            "count=${total}"

        rm -f "$tmp_final"
        return 1
    fi

    # --- dnsmasq fragment ---
    local tmp_dnsmasq
    tmp_dnsmasq=$(temp_file "blocklist_dnsmasq")

    # dnsmasq understands "address=/domain/#" as a dual-stack sinkhole
    # (A + AAAA) with a single rule. This cuts the compiled rule count by ~2x
    # versus emitting separate 0.0.0.0 and :: entries, and noticeably lowers
    # dnsmasq memory usage on large blocklists.
    awk '{ print "address=/" $0 "/#" }' "$tmp_final" > "$tmp_dnsmasq"

    mv -f "$tmp_dnsmasq" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    chmod 0644 "$DNS_BLOCKLIST_COMPILED_DNSMASQ" 2>/dev/null || true

    # --- unbound fragment ---
    mkdir -p "$(dirname "$DNS_BLOCKLIST_COMPILED_UNBOUND")"

    local tmp_unbound
    tmp_unbound=$(temp_file "blocklist_unbound")

    awk '{ print "local-zone: \"" $0 ".\" always_nxdomain" }' \
        "$tmp_final" > "$tmp_unbound"

    mv -f "$tmp_unbound" "$DNS_BLOCKLIST_COMPILED_UNBOUND"
    chmod 0644 "$DNS_BLOCKLIST_COMPILED_UNBOUND" 2>/dev/null || true
    chown unbound:unbound "$DNS_BLOCKLIST_COMPILED_UNBOUND" 2>/dev/null || true

    rm -f "$tmp_final"

    log_json INFO "dns_blocklist" \
        "blocklist compiled" \
        "domains=${total}" \
        "rules_extracted=${total_extracted}" \
        "duplicates_and_filters=$((total_extracted - total))"

    return 0
}

_blocklist_refresh_loop() {
    local interval="${DNS_BLOCKLIST_REFRESH_INTERVAL:-86400}"

    log_json INFO "dns_blocklist" \
        "periodic refresh started" \
        "interval=${interval}s"

    while true; do
        sleep "$interval"

        local before_hash after_hash
        before_hash=$(md5sum "$DNS_BLOCKLIST_COMPILED_DNSMASQ" 2>/dev/null | awk '{print $1}')

        # Force a real re-download (we ignore the minimum-age cache here
        # since this is precisely the scheduled refresh).
        rm -f "$DNS_BLOCKLIST_STATE_FILE"

        if ! download_blocklists; then
            log_json WARN "dns_blocklist" \
                "periodic refresh: download failed, current list kept"
            continue
        fi

        if ! compile_blocklists; then
            log_json WARN "dns_blocklist" \
                "periodic refresh: compilation failed, current list kept"
            continue
        fi

        after_hash=$(md5sum "$DNS_BLOCKLIST_COMPILED_DNSMASQ" 2>/dev/null | awk '{print $1}')

        if [ "$before_hash" = "$after_hash" ]; then
            log_json INFO "dns_blocklist" \
                "periodic refresh: no change"
            continue
        fi

        log_json INFO "dns_blocklist" \
            "blocklist modified - reloading the DNS service"

        if [ "${ENABLE_DOT:-false}" = "true" ]; then
            # unbound re-reads its whole config file (including the "include:")
            # on SIGHUP, no need to restart it.
            local ub_pid
            ub_pid=$(pidof unbound | awk '{print $1}' || true)

            if [ -n "$ub_pid" ]; then
                kill -HUP "$ub_pid" 2>/dev/null || true

                log_json INFO "dns_blocklist" \
                    "unbound reloaded (new blocklist)" \
                    "pid=${ub_pid}"
            fi
        else
            # WARNING: this loop runs in a subshell. Any write to SERVICE_PIDS
            # would be lost on the supervisor side, which would keep a stale
            # PID and restart the WHOLE stack (C8).
            # We relaunch dnsmasq via pidof here, without touching SERVICE_PIDS:
            # the supervisor will detect the new process by port/DNS.
            local dn_pid
            dn_pid=$(pidof dnsmasq | awk '{print $1}' || true)
            if [ -n "$dn_pid" ]; then
                kill "$dn_pid" 2>/dev/null || true
                sleep 1
            fi
            dnsmasq --no-daemon --conf-file="$DNSMASQ_CONF" --log-facility=- \
                >/dev/null 2>&1 &
            log_json INFO "dns_blocklist" \
                "dnsmasq relaunched (new blocklist)" \
                "pid=$!"
        fi
    done
}

start_blocklist_refresh() {
    [ "${ENABLE_DNS_BLOCKLIST:-false}" = "true" ] || return 0

    _blocklist_refresh_loop &

    SERVICE_PIDS[blocklist_refresh]=$!

    log_json INFO "dns_blocklist" \
        "refresh loop started" \
        "pid=${SERVICE_PIDS[blocklist_refresh]}"
}
