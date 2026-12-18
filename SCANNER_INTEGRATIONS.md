# SecureStack — External Tools, Vulnerability Intelligence & Standards Evaluation

**Document Status:** Integration & Build-vs-Buy Architecture Decision Record (Pre-Phase A)

---

## 1. Guiding Integration Philosophy

- Do **not** blindly integrate every external tool as a runtime dependency; each binary increases container attack surface, memory footprint, license compliance obligations, and operational complexity.
- Prefer **native Go** implementations where Go libraries are fast, deterministic, and safe (Go AST SAST, Secret Detection, Dependency Lockfiles, CycloneDX/SPDX SBOMs, Dockerfile/Compose/K8s YAML checks, Passive/Safe-Active HTTP Web Config checks).
- Integrate **battle-tested OSS tools** inside isolated offline worker subprocesses where re-implementing multi-language parsers or OS CVE databases in Go would be prohibitively error-prone (Semgrep CE for non-Go SAST; Trivy for Container OS packages + Terraform/IaC; OSV for advisory intelligence).
- **External AI APIs must never be mandatory.**

---

## 2. Detailed Tool & Intelligence Evaluations

### 2.1 Semgrep CE (SAST)
- **What It Detects:** Multi-language AST pattern + intra-file taint SAST across JS, TS, Python, Ruby, Java, PHP, Go, and IaC.
- **Go Integration:** Subprocess invocation (`semgrep scan --json --metrics=off --no-git-ignore --config <pinned-local-rules-dir> -- <workDir>`) via `internal/scanner/adapters/semgrep`.
- **Binary / Service:** Requires `semgrep` CLI + Python runtime inside the static worker image (or dedicated SAST worker image) and pinned offline OSS rulepack directory.
- **Licensing:** Semgrep CE (OSS) is **LGPL-2.1**; Semgrep Pro rules/engine are proprietary and **must NOT be bundled**. Using Semgrep CE as an external CLI process over JSON stdout preserves LGPL-2.1 boundary cleanly.
- **Operational Costs:** Higher worker image size (`~400–600 MiB` with Python + semgrep-core) and RAM (`1–1.5 GiB` peak per job).
- **Network Requirements:** **Zero at scan time** when using `--metrics=off` and pre-bundled offline OSS rules.
- **Data Privacy:** Zero source code leaves the worker when `--metrics=off` is strictly enforced and verified in adapter tests.
- **Version Management:** Pin `semgrep` version in `Dockerfile` + pin rulepack Git commit/tarball SHA-256; record version in `scans.scanner_versions`.
- **Failure Behavior:** Timeout (`2m`) triggers `SIGKILL -pgid`; non-zero fatal exit isolates failure to `sast` category without aborting `sca`/`secrets`.
- **Resource Requirements:** `1.5 GiB` RAM limit, `-j 2` max worker jobs, `32 MiB` stdout JSON cap.
- **Security Risks:** Crafted files triggering parser bugs or huge memory in `semgrep-core`; mitigated by `inventory` file-size pre-filtering (`<= 1 MiB`), `--max-target-bytes`, `RLIMIT_AS`, and offline execution (`HTTP_PROXY` disabled).
- **Recommendation:** **Integrate (Hybrid)** — Use native Go AST analyzers for Go (fast, zero Python overhead) and isolated Semgrep CE OSS for JS, TS, Python, Ruby, Java, and PHP.

### 2.2 Gitleaks (Secret Detection)
- **What It Detects:** Regex + entropy-based hardcoded credentials across source trees and Git history.
- **Go Integration:** Go module (`github.com/zricethezav/gitleaks/v8`) or CLI binary.
- **Binary / Service:** Can be embedded as Go library or CLI, though its CLI expects `.git` history and TOML rule loading.
- **Licensing:** **MIT**.
- **Operational Costs:** Low if embedded, moderate rule-tuning maintenance.
- **Network Requirements:** None.
- **Data Privacy:** High sensitivity—Gitleaks' default JSON output includes `Secret` and `Match` fields unless `--redact=100` is enforced everywhere.
- **Version Management:** Go module / binary tag pinning.
- **Failure Behavior:** Regex/TOML load error or excessive line scan time.
- **Resource Requirements:** Low CPU/memory, though huge commits can spike RAM during Git log scanning.
- **Security Risks:** Risk of raw secret exposure in intermediate structs (`Match`/`Secret` fields) violating SecureStack's strict zero-prefix `[REDACTED]` and `defer clear(rawBytes)` invariants.
- **Recommendation:** **Do Not Integrate Directly.** SecureStack already has a verified, linear-time Go RE2 + Shannon entropy + tenant-HMAC + zero-prefix `[REDACTED]` engine in [internal/scanner/secrets/secrets.go](file:///home/valentine/projects/SecureStack/internal/scanner/secrets/secrets.go). Expand it natively using curated MIT-compatible regex rule definitions while preserving full memory-wiping and redaction guarantees.

### 2.3 Trivy (Container & IaC Scanning)
- **What It Detects:** OS package CVEs (Alpine/Debian/Ubuntu/RHEL/Distroless), container language dependencies, container misconfigurations, and IaC checks (Terraform, K8s, Dockerfile, CloudFormation).
- **Go Integration:** Subprocess invocation (`trivy image --format json --offline-scan --skip-db-update --cache-dir ...` or `trivy config --format json --offline-scan`) via `internal/scanner/adapters/trivy`. (Avoid importing Trivy's massive Go dependency tree directly into `go.mod` to keep `api`/`worker` builds clean and avoid transitive CVE bloat.)
- **Binary / Service:** Single Go binary (`trivy`) + locally cached `trivy-db` (`OCI` artifact synced periodically by advisory sync).
- **Licensing:** **Apache-2.0**.
- **Operational Costs:** Minimal CPU/RAM for `trivy config` (`~256 MiB`); moderate disk (`~200 MiB` compressed / `~700 MiB` unpacked) + `1–1.5 GiB` RAM for `trivy image` layer inspection.
- **Network Requirements:** Offline during Phase 2 scans (`--offline-scan`); periodic HTTPS DB sync + authorized OCI registry pulls via `netguard.PinnedDialer` (for `container_image` scans).
- **Data Privacy:** Zero source/image upload to third parties; all matching happens locally against `trivy-db`.
- **Version Management:** Pin `trivy` binary SHA-256 in Dockerfile and track `trivy-db` schema/updated timestamp in `scans.scanner_versions`.
- **Failure Behavior:** Bounded timeout (`PerScannerTimeout` / `ContainerDeadline`) + `SIGKILL -pgid`; corrupt OCI layers fail only the `container` job cleanly.
- **Security Risks:** OCI image bombs (huge layers, symlink escapes, whiteout traversal) and SSRF on arbitrary registry URLs. Mitigate by enforcing registry URL validation + `PinnedDialer` + max layer size/file limits before passing image tarballs to `trivy --input`.
- **Recommendation:** **Integrate (Phase B)** via isolated `trivy` CLI subprocess for **Container image scanning** (and optionally Terraform/CloudFormation IaC alongside native Go Dockerfile/Compose/K8s checks).

### 2.4 OSV (Open Source Vulnerabilities)
- **What It Detects:** Package vulnerabilities across Go, npm, PyPI, RubyGems, Maven, NuGet, Cargo, and malicious package advisories (`MAL-*`).
- **Go Integration:** **Already partially integrated** via [internal/advisory/service.go](file:///home/valentine/projects/SecureStack/internal/advisory/service.go) (`osv-vulnerabilities.storage.googleapis.com`, `api.osv.dev`) and PostgreSQL `vulnerability_advisories` + `advisory_dataset_state`.
- **Binary / Service:** None; pure Go HTTPS client + PostgreSQL generation-keyed storage.
- **Licensing:** **Apache-2.0** (OSV schema/tools) / **CC-BY-4.0** (data).
- **Operational Costs:** Low; periodic background sync into PostgreSQL (`GAP-M01`).
- **Network Requirements:** Online sync via `netguard.SafeHTTPClient` (must fix `GAP-D12` hop-0 allowlist) OR air-gapped offline bundle via `cmd/admin osv-import`.
- **Data Privacy:** **Zero source/dependency list leakage** during scans—matching happens locally against PostgreSQL `vulnerability_advisories`.
- **Version Management:** Atomic `active_version` generation counter in `advisory_dataset_state` + `advisory_sync_runs`.
- **Failure Behavior:** Sanity gate aborts swaps dropping >50% count; missing DB causes `503` on `/ready` and fails SCA clearly with `ADVISORY_DATASET_MISSING`.
- **Recommendation:** **Keep & Complete (Phase 0/A)** — Fix `GAP-M01` (schedule online sync for `go`, `npm`, `pypi`, then Phase B/C ecosystems), fix `GAP-D06` range/PEP 440 logic, and add `/api/v1/advisories/sync-runs` (`GAP-M10`).

### 2.5 GitHub Advisory Database (GHSA)
- **What It Detects:** Curated CVEs and GHSAs for npm, PyPI, Go, RubyGems, Maven, NuGet, Cargo, including malicious npm/PyPI advisories and CVSS v3.1/v4.0 vectors.
- **Go Integration:** Consumed directly through OSV's ecosystem feeds (`npm`, `PyPI`, `RubyGems`, `Maven`, `NuGet`, `crates.io` in OSV mirror GHSA automatically in OSV JSON schema) — avoiding a separate GitHub GraphQL API token or duplicate parser.
- **Licensing:** **CC-BY-4.0** (advisory data).
- **Operational Costs / Network / Privacy:** Identical to OSV when ingested via OSV ecosystem ZIP feeds; zero runtime API calls per scan.
- **Recommendation:** **Consume via OSV Ecosystem Feeds** (no separate GitHub API dependency required).

### 2.6 OWASP ZAP (DAST)
- **What It Detects:** Active & passive web application vulnerabilities (XSS, SQLi, CSRF, headers, TLS, server misconfigurations, OpenAPI/AJAX spidering).
- **Go Integration:** Separate JVM/Docker daemon controlled via REST API (`zap.sh -daemon`) or `zap-baseline.py` subprocess.
- **Binary / Service:** Heavy Java runtime (`>1 GiB` RAM idle, separate container/sidecar service).
- **Licensing:** **Apache-2.0**.
- **Operational Costs:** High RAM/CPU footprint and complex multi-tenant queue isolation if shared across orgs.
- **Network Requirements:** Active outbound HTTP/HTTPS to target; **requires custom outbound proxy/hook** because ZAP's native HTTP sender does not automatically inherit `netguard.PinnedDialer` DNS-rebinding protections.
- **Data Privacy:** High risk if one persistent ZAP daemon caches session/cookies/history across tenants—must be single-use ephemeral container per scan.
- **Security Risks:** High SSRF/DNS-rebinding/scope-escape risk if not forced through an egress proxy implementing `netguard.PinnedDialer` + verified target scope.
- **Recommendation:** **Defer ZAP.** Build **Phase D DAST & Web Security Configuration natively in Go** first (using `netguard.PinnedDialer` + `SafeHTTPClient` directly for passive header/cookie/CORS/disclosure checks + safe non-destructive canary probes). Re-evaluate isolated ephemeral ZAP containers only if deep JS-rendered AJAX crawling is needed later.

### 2.7 CycloneDX & SPDX (SBOM Standards)
- **What They Represent:** Industry-standard machine-readable Software Bill of Materials formats (**CycloneDX 1.5/1.6 JSON**, **SPDX 2.3 JSON**).
- **Go Integration:** Native Go JSON serialization directly from SecureStack's parsed `dependency.parsedDep` inventory (or `github.com/CycloneDX/cyclonedx-go`, Apache-2.0, in Phase C if full schema validation helpers are desired).
- **Binary / Service / Network / Privacy:** Zero external binaries, zero network calls, zero third-party data exposure.
- **Recommendation:** **Implement Natively in Go (Phase C)** using deterministic PURL (`pkg:golang/...`, `pkg:npm/...`, `pkg:pypi/...`) generation.

### 2.8 OWASP Top 10, CWE & CVSS (Standards)
- **OWASP Top 10 (2021):** Classification taxonomy (`A01:2021` Broken Access Control through `A10:2021` SSRF) mapped statically on `RuleMetadata.OWASP` for dashboard reporting and executive summaries.
- **CWE (MITRE Common Weakness Enumeration):** Canonical weakness identifier (`cwe_id`, e.g., `CWE-89`, `CWE-798`) attached to all rules and imported from OSV/GHSA `database_specific.cwe_ids` where present.
- **CVSS v3.1 / v4.0:** Severity scoring standard. Retain `MapCVSSSeverity` in `dependency.go` and extend to parse CVSS v4.0 vectors/scores when provided by OSV/GHSA without inventing scores.
- **Licensing / Cost:** Open standards (free to reference and embed mappings).

- **Architecture Decision — Worker Packaging & Sync Separation:**
  - Heavy external binaries (`Semgrep CE` + Python, `Trivy`) are packaged **only** in dedicated heavy-scanner worker images with separate queues and resource limits—never forced onto lightweight native Go workers.
  - OSV and `trivy-db` updates run via **dedicated scheduled synchronization jobs** performing versioned, validated, atomic swaps that preserve the last known good database on failure and keep scanning independent of live sync availability.

---

## 3. Summary Decision Matrix

| Capability | Recommended Approach | Phase | Rationale |
| :--- | :--- | :--- | :--- |
| **Go SAST / Auth / Crypto / Monitoring** | **Build natively in Go** (`go/ast`, `go/types`) | Phase A–B | Zero subprocess overhead, fast, type-aware, full precision on Go idioms. |
| **Multi-Language SAST (JS/TS/Py/Ruby/Java/PHP)** | **Integrate Semgrep CE (LGPL-2.1)** offline subprocess | Phase A–B | Vastly higher accuracy than regex without writing 6 language parsers from scratch. |
| **SCA & Vulnerability Intelligence** | **Keep native Go parsers + OSV (incl. GHSA feeds)** | Phase 0–A | Already built, 100% offline matching against PG, zero runtime package-manager execution. |
| **Secret Detection** | **Keep & expand native Go RE2 + entropy engine** | Phase A | Preserves strict zero-prefix `[REDACTED]`, memory wiping, and tenant HMAC invariants. |
| **IaC (Dockerfile / Compose / K8s)** | **Build natively in Go** (bounded YAML/Dockerfile) | Phase B | Small, fast, enforces YAML alias-bomb protections directly. |
| **Container Image & Terraform/CFN IaC** | **Integrate Trivy (Apache-2.0)** offline subprocess | Phase B | Reliable Alpine/Debian/RHEL/Distroless OS CVE matching + HCL/Terraform rules. |
| **SBOM Generation** | **Build natively in Go** (CycloneDX 1.5 + SPDX 2.3) | Phase C | Direct reuse of parsed lockfile inventory and PURLs; zero external runtime. |
| **Web Config & Controlled DAST** | **Build natively in Go** on `netguard.PinnedDialer` | Phase D | Guarantees SSRF/DNS-rebinding/scope safety natively; avoids heavy ZAP JVM daemon. |
| **AI Explanations / Diffs** | **Optional, off by default, never authoritative** | Optional | Keeps core detection deterministic, reproducible, and offline-capable. |
