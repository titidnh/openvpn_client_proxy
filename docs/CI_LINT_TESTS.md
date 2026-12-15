# CI / Lint / Tests

Documentation of the project's automated quality checks.

## CI pipeline (`.github/workflows/docker-publish.yml`)

A single workflow, `docker-publish.yml`, runs two jobs:

### Job `checks` (blocks publishing on failure)

1. **Bash syntax** — `bash -n` on all `*.sh` files in the repository
2. **ShellCheck** — `shellcheck -S error` on all scripts + `tests/security_regression.bats`
3. **OpenVPN parser tests** — `CODE="$GITHUB_WORKSPACE" bash tests/parse_tests.sh` (self-contained: no root, no network)
4. **Security regression tests** — `bats tests/security_regression.bats` (blocking)
5. **Legacy bats suite** — `tests/common.bats`, `dns_blocklist.bats`, `dns_runtime.bats`, `dot.bats`, `firewall.bats`, `recursive_dns.bats` — fixed (October 2026, backlog Q1 of docs/SECURITY_REVIEW.md) and now blocking

### Job `build-and-push` (after `checks`, except on pull requests)

- Multi-arch build (`linux/amd64`, `linux/arm64`) via Buildx/QEMU
- Publish to **Docker Hub** (`titidnh/openvpn_client_proxy`): `latest` on `main`, `X.Y.Z` / `X.Y` / `X` on `v*` tags
- **Trivy** scan (HIGH/CRITICAL) — informational (`exit-code 0`) for now; to be made blocking once the baseline is established (docs/SECURITY_REVIEW.md section 4.3)

The `GITHUB_TOKEN` is read-only (`permissions: contents: read`); the Docker Hub push uses its own secrets.

## Local checks

### ShellCheck

`.shellcheckrc` adjusts the checks for this repository:

```bash
shellcheck scripts/*.sh lib/*.sh
```

### shfmt

`.shfmtrc` enforces 4-space indentation:

```bash
shfmt -d scripts/*.sh lib/*.sh       # check (dry-run)
shfmt -i 4 -w scripts/*.sh lib/*.sh  # rewrite
```

### BATS

```bash
sudo apt-get install bats       # Debian/Ubuntu
CODE="$PWD" bash tests/parse_tests.sh # parser tests (no root needed)
bats tests/security_regression.bats
bats tests/*.bats               # full suite (legacy + security regression)
```

### Pre-commit hook

`scripts/pre-commit.sh` runs ShellCheck on staged `.sh` files:

```bash
cp scripts/pre-commit.sh .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## Test overview

| File | Content | CI |
|---|---|---|
| `tests/parse_tests.sh` | OpenVPN `remote` parsing (CRLF, BOM, `<connection>` blocks, `rport`) — self-contained | Blocking |
| `tests/security_regression.bats` | Security regressions | Blocking |
| `tests/common.bats`, `dns_blocklist.bats`, `dns_runtime.bats`, `dot.bats`, `firewall.bats`, `recursive_dns.bats` | Legacy suite — fixed (October 2026) | Blocking |

