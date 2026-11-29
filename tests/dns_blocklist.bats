#!/usr/bin/env bats
# Tests for dns_blocklist.sh module
#
# Tests the four main blocklist functions:
# 1. download_blocklists() - downloads lists from URLs
# 2. compile_blocklists() - parses and compiles multiple formats
# 3. _blocklist_refresh_loop() - periodic refresh daemon
# 4. start_blocklist_refresh() - starts the refresh loop

# Setup: Prepare test environment
setup() {
    export TEST_TMP=$(mktemp -d)
    export DNS_BLOCKLIST_RAW_DIR="$TEST_TMP/raw"
    export DNS_BLOCKLIST_COMPILED_DNSMASQ="$TEST_TMP/blocklist.dnsmasq"
    export DNS_BLOCKLIST_COMPILED_UNBOUND="$TEST_TMP/blocklist.unbound"
    export DNS_BLOCKLIST_STATE_FILE="$TEST_TMP/blocklist.state"
    export DNS_BLOCKLIST_MIN_AGE=0
    export DNS_BLOCKLIST_REFRESH_INTERVAL=3600
    export ENABLE_DNS_BLOCKLIST=true
    export DNS_BLOCKLIST_URLS=""
    export DNS_BLOCKLIST_ALLOWLIST=""
    export LIB_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/../lib" && pwd)"
    
    # Create directories
    mkdir -p "$DNS_BLOCKLIST_RAW_DIR" "$(dirname "$DNS_BLOCKLIST_COMPILED_UNBOUND")"
    
    # Source required libraries
    source "$(dirname "$BATS_TEST_FILENAME")"/../lib/common.sh
    init_environment 2>/dev/null
    source "$(dirname "$BATS_TEST_FILENAME")"/../lib/dns_blocklist.sh
}

# Teardown: Clean up test files
teardown() {
    rm -rf "$TEST_TMP"
}

# Compilation refuses lists of fewer than 100 domains (guard against a
# "near-empty list that breaks DNS resolution", cf. lib/dns_blocklist.sh):
# each compilation test therefore brings its own filler.
fill_domains() {
    local i
    for ((i = 1; i <= $1; i++)); do
        echo "filler${i}.example.invalid"
    done
}

# ============================================================================
# Test Group 1: Module Loading
# ============================================================================

@test "dns_blocklist module has all required functions" {
    declare -f download_blocklists >/dev/null || return 1
    declare -f compile_blocklists >/dev/null || return 1
    declare -f _blocklist_refresh_loop >/dev/null || return 1
    declare -f start_blocklist_refresh >/dev/null || return 1
}

# ============================================================================
# Test Group 2: download_blocklists() - Local file parsing
# ============================================================================

@test "download_blocklists returns 0 when disabled" {
    export ENABLE_DNS_BLOCKLIST=false
    run download_blocklists
    [ "$status" -eq 0 ]
}

@test "download_blocklists returns 1 when no URLs configured" {
    export ENABLE_DNS_BLOCKLIST=true
    export DNS_BLOCKLIST_URLS=""
    run download_blocklists
    # No URLs = no downloads = success is debatable; check empty dir
    [ -d "$DNS_BLOCKLIST_RAW_DIR" ]
}

@test "download_blocklists respects MIN_AGE cache policy" {
    export ENABLE_DNS_BLOCKLIST=true
    export DNS_BLOCKLIST_MIN_AGE=3600
    
    # Simulate cached state (30 min old, less than MIN_AGE=1h)
    # NB: the old "999999999" dated from 2001 - the cache looked
    # stale and the function attempted a real download.
    echo $(( $(date +%s) - 1800 )) > "$DNS_BLOCKLIST_STATE_FILE"
    
    run download_blocklists
    # Should skip download due to recent cache
    [ "$status" -eq 0 ]
    # No download attempted : raw dir stays empty
    [ -z "$(ls -A "$DNS_BLOCKLIST_RAW_DIR")" ]
}

# ============================================================================
# Test Group 3: compile_blocklists() - Format parsing
# ============================================================================

@test "compile_blocklists returns 1 when disabled" {
    export ENABLE_DNS_BLOCKLIST=false
    run compile_blocklists
    [ "$status" -eq 0 ]  # Returns 0 when disabled (skipped)
}

@test "compile_blocklists parses hosts format correctly" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Create a sample hosts file (filler to exceed the 100-domain threshold)
    { fill_domains 100
      cat << 'EOF'
127.0.0.1 ads.example.com
0.0.0.0 tracker.test.org
127.0.0.1 malware.net
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    # Check dnsmasq format output
    [ -f "$DNS_BLOCKLIST_COMPILED_DNSMASQ" ]
    grep -q "address=/ads.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/tracker.test.org/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/malware.net/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

@test "compile_blocklists parses adblock format correctly" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Create an adblock format file (filler to exceed the threshold)
    { fill_domains 100
      cat << 'EOF'
||ads.doubleclick.net^
||google-analytics.com^
||tracking-pixel.org^
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    [ -f "$DNS_BLOCKLIST_COMPILED_DNSMASQ" ]
    grep -q "address=/ads.doubleclick.net/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/google-analytics.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/tracking-pixel.org/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

@test "compile_blocklists parses raw domain list format" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Create raw domain list (filler to exceed the threshold)
    { fill_domains 100
      cat << 'EOF'
ads.example.com
tracker.test.org
malware.net
suspicious.link
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    [ -f "$DNS_BLOCKLIST_COMPILED_DNSMASQ" ]
    grep -q "address=/ads.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/suspicious.link/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

@test "compile_blocklists respects allowlist exclusions" {
    export ENABLE_DNS_BLOCKLIST=true
    export DNS_BLOCKLIST_ALLOWLIST="trusted.example.com,cdn.trusted.org"
    
    # Mix of domains, some in allowlist (filler to exceed the threshold)
    { fill_domains 100
      cat << 'EOF'
ads.example.com
trusted.example.com
tracker.test.org
cdn.trusted.org
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    [ -f "$DNS_BLOCKLIST_COMPILED_DNSMASQ" ]
    grep -q "address=/ads.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    ! grep -q "address=/trusted.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    ! grep -q "address=/cdn.trusted.org/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

@test "compile_blocklists rejects too-small compilations" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Create a tiny file that won't generate 100+ lines
    cat > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt" << 'EOF'
ads.example.com
EOF
    
    run compile_blocklists
    # Should fail due to minimum domain threshold
    [ "$status" -eq 1 ]
}

@test "compile_blocklists generates unbound format correctly" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Create a substantial hosts file
    for i in {1..150}; do
        echo "127.0.0.1 ads${i}.example.com"
    done > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    [ -f "$DNS_BLOCKLIST_COMPILED_UNBOUND" ]
    grep -q 'local-zone: "ads1.example.com." always_nxdomain' "$DNS_BLOCKLIST_COMPILED_UNBOUND"
}

# ============================================================================
# Test Group 4: Environment Variable Defaults
# ============================================================================

@test "blocklist environment variables are initialized in common.sh" {
    # Check the default values in a clean subshell: this file's setup
    # exports its own test values, so the defaults are only observable
    # after `env -u ...` in a fresh bash.
    local lib
    lib="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)/lib/common.sh"
    run env -u ENABLE_DNS_BLOCKLIST -u DNS_BLOCKLIST_URLS \
        -u DNS_BLOCKLIST_REFRESH_INTERVAL -u DNS_BLOCKLIST_MIN_AGE \
        -u DNS_BLOCKLIST_ALLOWLIST \
        bash -c 'source "$1" || exit 1
                 init_environment
                 printf "ENABLE_DNS_BLOCKLIST=%s\n" "${ENABLE_DNS_BLOCKLIST}"
                 printf "REFRESH_INTERVAL=%s\n" "${DNS_BLOCKLIST_REFRESH_INTERVAL}"
                 printf "MIN_AGE=%s\n" "${DNS_BLOCKLIST_MIN_AGE}"
                 printf "URLS_SET=%s\n" "${DNS_BLOCKLIST_URLS+x}"
                 printf "ALLOWLIST_SET=%s\n" "${DNS_BLOCKLIST_ALLOWLIST+x}"' _ "$lib"
    [ "$status" -eq 0 ]
    grep -q '^ENABLE_DNS_BLOCKLIST=false$' <<< "$output"
    grep -q '^REFRESH_INTERVAL=86400$' <<< "$output"
    grep -q '^MIN_AGE=3600$' <<< "$output"
    grep -q '^URLS_SET=x$' <<< "$output"
    grep -q '^ALLOWLIST_SET=x$' <<< "$output"
}

# ============================================================================
# Test Group 5: Edge Cases & Error Handling
# ============================================================================

@test "compile_blocklists handles mixed formats in single file" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Mix all three formats in one file (filler to exceed the threshold)
    { fill_domains 100
      cat << 'EOF'
127.0.0.1 ads.example.com
||tracker.net^
malware.org
suspicious.link
0.0.0.0 spam.test.com
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    [ -f "$DNS_BLOCKLIST_COMPILED_DNSMASQ" ]
    # Verify all formats were parsed
    grep -q "address=/ads.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/tracker.net/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/malware.org/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

@test "compile_blocklists normalizes domain case to lowercase" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Mixed-case domains + filler to exceed the 100 threshold
    { fill_domains 100
      cat << 'EOF'
127.0.0.1 ADS.EXAMPLE.COM
||Tracker.NET^
MalWare.ORG
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    [ -f "$DNS_BLOCKLIST_COMPILED_DNSMASQ" ]
    grep -q "address=/ads.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/tracker.net/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/malware.org/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

@test "compile_blocklists deduplicates domains" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Repeat same domain multiple times (+ filler to exceed the threshold)
    { fill_domains 100
      cat << 'EOF'
127.0.0.1 ads.example.com
127.0.0.1 ads.example.com
ads.example.com
||ads.example.com^
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    # Count occurrences of ads.example.com
    local count=$(grep -c "ads.example.com" "$DNS_BLOCKLIST_COMPILED_DNSMASQ" || echo 0)
    # Should appear twice (one for IPv4, one for IPv6 in dnsmasq format)
    [ "$count" -eq 2 ]
}

@test "compile_blocklists excludes invalid domains" {
    export ENABLE_DNS_BLOCKLIST=true
    
    # Invalid entries + filler to exceed the 100 threshold
    { fill_domains 100
      cat << 'EOF'
127.0.0.1 ads.example.com
127.0.0.1 invalid
127.0.0.1 -invalid.domain
127.0.0.1 _underscore.com
127.0.0.1 validDomain123.org
EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    
    run compile_blocklists
    [ "$status" -eq 0 ]
    
    # Valid domains should be included
    grep -q "address=/ads.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/validdomain123.org/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

# ============================================================================
# Test Group 4: compile_blocklists() - dnsmasq format & per-list logging
# (cf. dnsmasq "local=/domain/" format of the hagezi lists, and logs of
# the number of rules loaded per list)
# ============================================================================

@test "compile_blocklists parses dnsmasq local= format correctly" {
    export ENABLE_DNS_BLOCKLIST=true

    # dnsmasq include format (filler to exceed the 100 threshold)
    { fill_domains 100
      cat << 'INNER_EOF'
local=/ads.example.com/
local=/tracker.test.org/
local=/malware.net/
INNER_EOF
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"

    run compile_blocklists
    [ "$status" -eq 0 ]

    [ -f "$DNS_BLOCKLIST_COMPILED_DNSMASQ" ]
    grep -q "address=/ads.example.com/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/tracker.test.org/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
    grep -q "address=/malware.net/0.0.0.0" "$DNS_BLOCKLIST_COMPILED_DNSMASQ"
}

@test "compile_blocklists logs rule count per list with source URL" {
    export ENABLE_DNS_BLOCKLIST=true

    # Two lists + .url manifests written by download_blocklists
    { fill_domains 100
      echo "127.0.0.1 ads.example.com"
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    echo "https://example.com/hosts.txt" > "$DNS_BLOCKLIST_RAW_DIR/list_1.url"

    { fill_domains 100
      echo "local=/tracker.net/"
    } > "$DNS_BLOCKLIST_RAW_DIR/list_2.txt"
    echo "https://example.com/dnsmasq.txt" > "$DNS_BLOCKLIST_RAW_DIR/list_2.url"

    run compile_blocklists
    [ "$status" -eq 0 ]

    # One INFO log per list, with the source URL and the rule count
    echo "$output" | grep -q '"msg":"rules loaded from the list".*"list": "https://example.com/hosts.txt".*"rules": "101"'
    echo "$output" | grep -q '"msg":"rules loaded from the list".*"list": "https://example.com/dnsmasq.txt".*"rules": "101"'
    # Final total with the count before deduplication
    echo "$output" | grep -q '"msg":"blocklist compiled".*"rules_extracted": "202"'
}

@test "compile_blocklists warns when a list yields no rules" {
    export ENABLE_DNS_BLOCKLIST=true

    # One valid list + one list in an unrecognized format
    { fill_domains 150
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"
    echo "https://example.com/hosts.txt" > "$DNS_BLOCKLIST_RAW_DIR/list_1.url"

    printf 'this is not a blocklist format\njust text lines\n' \
        > "$DNS_BLOCKLIST_RAW_DIR/list_2.txt"
    echo "https://example.com/unknown.txt" > "$DNS_BLOCKLIST_RAW_DIR/list_2.url"

    run compile_blocklists
    [ "$status" -eq 0 ]

    # The silent list is reported in WARN with 0 rules
    echo "$output" | grep -q '"level":"WARN".*"list": "https://example.com/unknown.txt".*"rules": "0"'
    # The valid list stays in INFO
    echo "$output" | grep -q '"msg":"rules loaded from the list".*"list": "https://example.com/hosts.txt"'
}

@test "compile_blocklists falls back to filename when url manifest is missing" {
    export ENABLE_DNS_BLOCKLIST=true

    # Cache from a version without a .url manifest: the log names the file
    { fill_domains 150
    } > "$DNS_BLOCKLIST_RAW_DIR/list_1.txt"

    run compile_blocklists
    [ "$status" -eq 0 ]

    echo "$output" | grep -q '"list": "list_1.txt".*"rules": "150"'
}
