# Security review — openvpn_client_proxy

- **Date:** October 18, 2026
- **Reviewer:** Vibe (independent review, full repository)
- **Audited commit:** 873800f
- **Hardening PR:** security/hardening-2026-10

## 1. Scope

Full review of the repository: Bash scripts (start.sh, openvpn.sh, vpn-selector.sh,
healthcheck.sh, lib/*.sh), Dockerfile, docker-compose.yml, CI
(.github/workflows/docker-publish.yml), Privoxy configurations (privoxy.config,
default/user action/filter), Makefile, scripts/pre-commit.sh.

## 2. Summary

The code is already largely hardened: fail-closed kill switch (no service
starts if the iptables rules cannot be applied), early lockdown from the
first second, guardrails S2 (refusal of an unauthenticated open proxy),
S10 (integer validation before any arithmetic evaluation), M6 (Tailscale
authkey via a 0600 file, never on the command line), Tailscale binaries
pinned by SHA256, CI with minimal permissions and
"needs: checks". No critical vulnerability identified: no eval, no
shell injection detected, secrets absent from process arguments.

The findings below were fixed in PR security/hardening-2026-10.

## 3. Fixed findings (PR security/hardening-2026-10)

| # | Finding | Severity | Fix |
|---|---------|----------|-----|
| H1 | .env committed to Git — risk that a TAILSCALE_AUTHKEY or PROXY_PASS might one day be committed there; no .gitignore | Medium | .env removed from the repository, replaced by .env.example, .gitignore added (vpn/, keys, .env) |
| H2 | Container started with the default Linux capabilities and without no-new-privileges | Medium | cap_drop ALL + minimal allow-list (NET_ADMIN, NET_RAW, NET_BIND_SERVICE, SETUID, SETGID, CHOWN, DAC_OVERRIDE, FOWNER, KILL), security_opt no-new-privileges:true, pids limit 256 (deploy.resources.limits.pids) |
| H3 | openvpn runs as root for its entire life while it processes options pushed by the VPN server | Medium | --user vpn --group vpn --persist-tun --persist-key (OPENVPN_DROP_PRIVILEGES=true by default) |
| H4 | Dead code: vpn-startup.sh (legacy, weak WireGuard parsing, openvpn in daemon mode), lib/proxy.sh and lib/vpn.sh (TODO skeletons never sourced) | Low | Removed from the repository and from the image (Dockerfile) |
| H5 | The CI references SECURITY_REVIEW.md which did not exist in the repository | Low | This document |

## 4. Remaining recommendations (backlog)

1. **Legacy Bats (Q1)**: the legacy suite (tests/common.bats, dns_blocklist,
   dns_runtime, dot, firewall) is continue-on-error because some tests are
   broken. Fix it and make it blocking.
   **Fixed (October 2026)**: the suite is fixed (40 failures → 0) and
   made blocking in the CI.
2. **wg0.conf**: the /vpn mount is read-only, but its permissions
   depend on the host. Document "chmod 600 ./vpn/wg0.conf" — the private
   key is in clear text there.
3. **Trivy**: the scan added to the CI is informational (exit-code 0);
   make it blocking (exit-code 1, HIGH/CRITICAL threshold) once the
   baseline is established.
4. **read_only: true**: not applicable today (sed -i on /etc, writes
   to /tmp, /run, /var/tmp). Consider a volumes + tmpfs split
   for a future read_only.
5. **Smoke test before merge**: the compose hardening (H2) must be tested
   on a real deployment (make up + healthcheck) before merge — some
   runtime/network combinations may react to the removed capabilities.

## 5. Notable positive points (to preserve)

- Fail-closed kill switch: refuses to start the services if setup_iptables
  or setup_ip6tables fails; early lockdown from boot.
- S2: ALLOW_EXTERNAL_PROXY_ACCESS=true requires authentication; an explicit
  override is required for an open proxy.
- S10: strict integer validation before arithmetic evaluation and
  iptables rules (anti-injection).
- M6/M8: Tailscale authkey read from a 0600 file and explicit --socket.
- DNSSEC anchor 38696 (KSK-2024) + persistent RFC 5011 state via volume.
- Tailscale binaries downloaded with SHA256 verification (anti supply-chain).
- CI: GITHUB_TOKEN read-only, publishing dependent on checks,
  ShellCheck + security regression tests blocking.
- Privoxy runs as an unprivileged user; tinyproxy is now
  explicitly forced to `User/Group tinyproxy` (SEC-3); authkey and passwords
  never exposed in arguments.
