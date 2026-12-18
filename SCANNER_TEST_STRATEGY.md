# SecureStack — Scanner Testing Strategy & Verification Requirements

**Document Status:** Quality & Security Testing Specification (Pre-Phase A)

---

## 1. Existing Test Baseline (Verified in Repository)

| Package | Existing Test File | Verified Coverage | Critical Gaps |
| :--- | :--- | :--- | :--- |
| `internal/scanner` | [archive_test.go](file:///home/valentine/projects/SecureStack/internal/scanner/archive_test.go) | Zip-Slip, ZIP symlink, TAR symlink, clean ZIP extraction. | Missing zip-bomb uncompressed byte cap test, >10,000 entries test, depth >32 test, TAR hardlink/FIFO test, `.tar.gz` extraction test. |
| `internal/scanner` | [gitfetch_test.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch_test.go) | Adversarial PATs (`$()`, `;`, backticks, quotes, newlines), failure scrubbing, unsafe URL/branch rejection. | Missing live hostile Git repo tests (`.gitmodules`, `.git/hooks/*`, symlinks, `http.followRedirects=false`, pack byte cap). |
| `internal/scanner/dependency` | [dependency_test.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency_test.go) | `go.mod`, `package-lock.json`, `requirements.txt`, patched boundary non-FPs. | Zero tests for `go.sum`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, multi-interval OSV ranges (`GAP-D06`), PEP 440 pre-releases, YAML bombs (`GAP-M04`). |
| `internal/scanner/secrets` | [secrets_test.go](file:///home/valentine/projects/SecureStack/internal/scanner/secrets/secrets_test.go) | Multi-secret redaction, zero-prefix `[REDACTED]`, tenant HMAC isolation, benign corpus, 900 KiB single-line latency (`<2s`). | Zero tests for `GAP-D07` edge cases (same-line PEM+AWS, `os.getenv` + `AKIA` bypass, DSN non-password placeholder), `stripe-live`, `gitlab-pat`, `slack-token`, JWT/GCP/Azure rules. |
| `internal/worker` | [worker_pat_test.go](file:///home/valentine/projects/SecureStack/internal/worker/worker_pat_test.go) | Preserved project ID PAT decryption during scan setup. | Zero tests for `processScan` archive flow, lease heartbeat, cancellation, retry backoff, category-scoped reconciliation. |
| `internal/netguard` | [netguard_test.go](file:///home/valentine/projects/SecureStack/internal/netguard/netguard_test.go) | Repo URL/branch validation, private IP & DNS rebinding block, redirect blocks. | Missing `ConnectProxy` byte cap test, hop-0 `allowedHosts` test (`GAP-D12`), proxy auth test (`GAP-M05`). |
| `internal/storage` | [blobstore_test.go](file:///home/valentine/projects/SecureStack/internal/storage/blobstore_test.go) | Put/Open/Delete, size cap, checksum mismatch, path traversal. | Missing `ListExpiredKeys` & symlink parent rejection edge tests. |
| `internal/store` | [store_test.go](file:///home/valentine/projects/SecureStack/internal/store/store_test.go) | `CreateProject` ID preservation (`MemStore`, SQL bind, gated live PG test). | Missing live PG 16 RLS isolation tests, `claim_next_scan`, `fail_exhausted_scans`, `ReconcileScanResults` category scoping, `PurgeRetention`. |
| `internal/advisory`, `internal/retention`, `cmd/admin` | *(none)* | **0 tests** | No automated coverage for OSV sync/import, >50% sanity gate, retention sweep, or admin CLI. |
| `web/src/__tests__` | `authClient`, `loginPage`, `landingPage`, `overview`, `findingsTriage`, `themeSwitch` | Login hygiene, landing CTAs/no mock data, overview KPIs, finding triage & `[REDACTED]`. | No tests for `FindingsPage` new filters, `accepted_risk`, SBOM download, or scan diff UI. |

---

## 2. Standardized Test Fixture Structure

All rule and scanner tests must use a deterministic, version-controlled fixture hierarchy under `internal/scanner/testdata/fixtures/`:

```text
internal/scanner/testdata/fixtures/
  <category>/                          # sast, sca, secrets, iac, dast, container, auth, crypto, supply_chain, network_cloud, web_config, monitoring
    <rule_id>/
      expected.json                    # Expected findings: rule_id, severity, confidence, classification, cwe_id, line_start, forbidden_substrings
      positive/                        # Vulnerable inputs that MUST trigger detection
      negative/                        # Secure alternatives (e.g., parameterized SQL, crypto/rand) that MUST yield 0 findings
      benign/                          # Look-alike safe patterns (non-security SHA-1 checksum, placeholders, test fixtures)
      malformed/                       # Truncated syntax, invalid UTF-8, broken YAML/JSON/HCL (must fail gracefully, never panic)
      adversarial/                     # Zip-Slip, YAML alias bombs, deeply nested ASTs, 1 MiB single lines, symlink escapes
```

Each `expected.json` manifest asserts:
- Exact `rule_id`, `category`, `cwe_id`, `severity`, `confidence`, `classification`, `file_path`, and `line_start`.
- Non-empty `remediation` and `evidence`.
- `forbidden_substrings` (for Secrets/Auth/Crypto, ensuring raw secret material never appears anywhere in serialized JSON).

---

## 3. Per-Category Mandatory Test Matrix (10 Test Types Across All 12 Categories)

Every scanner category implemented across Phases A–E **must** provide automated tests covering all 10 required dimensions before acceptance:

| Category | 1. True Positive | 2. True Negative | 3. False-Positive Prevention | 4. Malformed Input | 5. Adversarial Input | 6. Performance Limits | 7. Regression Testing | 8. Resource Exhaustion | 9. Evidence Accuracy | 10. Severity Accuracy |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. SAST** | Vulnerable sinks per language (SQLi, XSS, cmd, path, SSRF, etc.) | Parameterized SQL, `filepath.Rel` check, `exec.Command` args | Commented code, string docs, safe wrappers | Broken syntax/UTF-8 files skipped cleanly | ReDoS input, 1 MiB minified JS, 128-deep nested AST | `< 2s` per 10 MiB repo native; Semgrep bounded timeout | Golden fixture per closed bug | Subprocess `RLIMIT_AS`/timeout kill leaves 0 orphans | Exact `file_path`, `line_start`, snippet, CWE | Context-based severity & confidence separation |
| **2. SCA** | Vulnerable Go/npm/PyPI/etc. lockfile versions | Patched `== fixed` and `> fixed` versions | `go.sum` inactive modules, dev-only scopes marked | Truncated `go.mod`, invalid JSON/YAML | YAML alias bomb in `pnpm-lock.yaml`, 10 MiB lockfile | `< 500ms` for 5,000 dependencies | `GAP-D06` multi-interval + PEP 440 corpus | Rejects >10 MiB manifests & alias bombs | Exact `package_name`, `installed_version`, `fixed_versions` | CVSS v3.1/v4.0 mapping & `severity_source` |
| **3. Secrets** | All 12 secret types detected | `os.Getenv`, clean config templates | UUIDs, SRI hashes, `data:image/`, placeholders | Binary files with NUL bytes, non-UTF8 | Same-line PEM+AWS, 900 KiB single line, secret in comment | `< 2s` on 1 MiB single line | `GAP-D07` bypass & redaction regressions | Bounded `MaxFileSizeBytes` (`1 MiB`) | Zero-prefix `[REDACTED]`, 0 raw substrings `>= 6` chars | Test-path downgrade vs critical real keys |
| **4. IaC** | Public S3, `*` IAM, privileged pod, `0.0.0.0/0` DB | Encrypted private S3, restricted SG, non-root pod | Terraform variables/modules with safe defaults | Invalid HCL/YAML/Dockerfile syntax | YAML alias bomb in K8s/Compose, 10k-line HCL | `< 1s` for 500 IaC files | Real-world Helm/Compose fixtures | Bounded YAML node/depth guard | `resource_type`, `resource_name`, `attribute` | `0.0.0.0/0` DB High/Crit vs missing `HEALTHCHECK` Low |
| **5. DAST** | Safe canary XSS, missing headers, open redirect on `httptest` server | Proper CSP/HSTS/cookies, encoded output | Non-HTML JSON APIs not flagged for DOM XSS | Non-HTTP/malformed status/headers, huge bodies | Redirect to `169.254.169.254` / `127.0.0.1`, slowloris | Enforces `10 req/s`, `4` conc, `500` URLs | Unverified target rejected (`403`) | Body read caps + request timeout abort | `target_url`, `method`, `status_code`, redacted headers | Auth cookie vs static asset header context |
| **6. Container** | Vulnerable Alpine/Debian pkg, `USER root`, `:latest` | Distroless non-root `@sha256:` pinned image | Fixed distro backport versions via Trivy DB | Corrupt OCI manifest / invalid `Dockerfile` | Huge layer tar / symlink inside image | Bounded image pull & scan timeout | Adapter golden JSON tests | Rejects oversized image layers; `SIGKILL` cleanup | `image_ref`, `os_distro`, `pkg_name`, `fixed_versions` | CVE CVSS vs hardening `low`/`medium` |
| **7. Auth/Authz** | `alg:none` JWT, missing middleware, plaintext password | Argon2id + RBAC middleware + constant-time compare | Helper-wrapped auth checks | Partial/uncompilable auth files | Deeply nested router trees | `< 1s` native Go auth pass | `CanManageRole` / IDOR regression cases | AST recursion depth cap | `classification: potential` when uncertain | Potential auth gap capped below `critical` |
| **8. Crypto** | AES-ECB, `InsecureSkipVerify: true`, `math/rand` token | AES-GCM + `crypto/rand` + TLS 1.3 | SHA-1 for non-security cache key/checksum | Broken Go/Python/JS crypto syntax | Large key-material arrays | `< 1s` native crypto pass | Non-security SHA-1 contextual downgrade test | Bounded file/AST size | Algorithm/API call & context snippet | Non-security hash `info`/`low` vs `InsecureSkipVerify` High |
| **9. Supply Chain** | Missing lockfile, `curl \| sh`, suspicious `postinstall`, `MAL-*` | Pinned lockfile + SHA-256 verified downloads | Benign `npm run build` scripts | Corrupt `package.json` / `Cargo.toml` | Deeply nested dependency trees (cycles) | `< 1s` SBOM generation for 5k deps | CycloneDX/SPDX schema validation | Cycle detection in dep graph prevents OOM | Dependency path, script snippet, provenance gap | Suspicious (`low`/`med`) vs `MAL-*` (`critical`) |
| **10. Network/Cloud** | `0.0.0.0/0:5432`, open SSH `:22`, public bucket | Private VPC CIDR, bastion/VPN restricted | Internal Docker bridge vs `0.0.0.0` host binding | Broken Compose/TF/Nginx network config | Thousands of CIDR rules | `< 1s` | Live vs `repository_config` attribution test | Bounded rule/graph size | `evidence_source` (`repository_config` vs `live`) | Public DB Critical vs internal unsegmented Medium |
| **11. Web Config** | Nginx missing CSP/`nosniff`, CORS `*` + creds, `/debug/pprof` | Strict CSP, `nosniff`, `no-store` on `/auth` | Static public assets exempt from `no-store` | Broken `nginx.conf` / HTTP headers | Oversized header lists (`>1 MiB`) | `< 500ms` static + passive HTTP | `nginx.conf` regression corpus | Bounded response header/body read | Matched directive/header + URL/file | Auth endpoint `high`/`medium` vs static asset `info` |
| **12. Monitoring** | Raw token in `log.Info`, missing `audit_logs` immutability | Scrubbed logs, `audit_logs` append-only trigger | Redacted `[REDACTED]` log messages | Incomplete SQL/code snippets | Huge log-heavy source files | `< 500ms` | `GAP-D09` token-in-log regression | Bounded file read | `evidence_source` (`code_observation` vs `operational_control`) | `operational_control` strictly `info` + `low` confidence |

---

## 4. Testing Pyramid & Suite Requirements

1. **Unit Tests (`go test ./internal/scanner/...`):**
   - Pure, fast, deterministic tests running against `testdata/fixtures/` without DB or network access.
2. **External Adapter Contract & Isolation Tests (`internal/scanner/adapters/...`):**
   - Golden JSON/SARIF parsing tests using captured version-pinned outputs from `Semgrep` and `Trivy` (runnable even when external binaries are absent in minimal CI).
   - Binary integration tests (build-tag or binary-present check) verifying timeout `SIGKILL -pgid`, empty environment stripping, `--metrics=off`/`--offline-scan`, and crash tolerance.
3. **Scanner Pipeline & Worker Tests (`internal/worker/...`):**
   - End-to-end `Runner.processScan` tests using `MemStore` and local bare Git repos / test `.zip` & `.tar.gz` archives verifying: `.git/` removal, lease renewal, cancellation, partial scanner failure preserving other categories, and category-scoped auto-resolution.
4. **Live PostgreSQL 16 Database & RLS Tests (`internal/store/...`):**
   - Gated via `SECURESTACK_TEST_PG_URL` (enabled in CI with PostgreSQL 16 service container):
     - Apply `000001`, `000002`, and future `000003` migrations cleanly.
     - Negative RLS tests: verify `securestack_api` and `securestack_worker` receive 0 rows / permission errors without `app.current_org_id`, and cannot cross-read/write another org.
     - `pgxpool` `MaxConns=1` concurrent multi-org `WithTenantTx` isolation test.
     - `claim_next_scan` (`SKIP LOCKED`, `max_org_running` bounds, soft-deleted project/org exclusion) and `fail_exhausted_scans`.
5. **Security Regression & Adversarial Tests:**
   - Dedicated tests for every closed and newly fixed `GAP-*` item (Zip-Slip, zip bomb, YAML alias bomb, Git PAT shell injection, DNS rebinding via custom `HostResolver`, zero-prefix `[REDACTED]`, CSV formula escaping).
6. **Multi-Tenant Isolation Tests (`internal/httpapi/...`, `internal/auth/...`):**
   - Non-member `404` responses, RBAC role enforcement (`viewer`/`member`/`admin`/`owner`), write-only PATs, SBOM/report download tenant scoping, DAST target verification tenant scoping.
7. **Performance & Benchmark Tests (`go test -bench`):**
   - Benchmark `secrets`, `dependency`, `sast`, and `inventory` on synthetic 10,000-file / 100 MiB repositories with explicit latency and allocation ceilings (`-benchmem`).
8. **Frontend Tests (`cd web && npm test`):**
   - Vitest + React Testing Library tests covering new category/CWE/CVE/confidence filters, `accepted_risk` triage flow, SBOM download actions, scan diff view, and zero raw-secret rendering.
