# SecureStack — Central Detection Engine & Scanner Architecture

**Document Status:** Technical Architecture Specification (Pre-Phase A)  
**Preserved Platform Stack:** Go `1.25`, PostgreSQL 16 (`pgx/v5` + `FORCE ROW LEVEL SECURITY`), REST `/api/v1`, `internal/worker` poll loop, React 18 SPA.

---

## 1. Architectural Overview

SecureStack already implements a clean 3-phase worker execution model in [internal/worker/worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go) (`Runner.processScan`):
1. **Fetch** untrusted repository/archive into an isolated `0700` workspace (`gitfetch.go` / `archive.go`).
2. **Scan** via a slice of `scanner.Scanner` implementations (`dependency.NewScanner`, `secrets.NewScanner`).
3. **Reconcile** emitted `scanner.RawFinding` records transactionally (`PGStore.ReconcileScanResults`).

To scale across all 12 scanning categories without rewriting the worker, queue, or API pipelines—and without introducing unnecessary framework bloat—the detection engine evolves into a **modular 8-stage pipeline** centered around a lightweight `Scanner` registry, shared file inventory, central rule metadata/execution primitives, and category-scoped reconciliation.

```mermaid
flowchart LR
    Q["1. Acquisition<br/>Git / Archive / Image / DAST Target"] --> D["2. File Discovery<br/>Inventory & Language/Ecosystem Detection"]
    D --> P["3. Parsing<br/>AST / Lockfile / YAML / HCL / Dockerfile"]
    P --> R["4. Rule Execution<br/>Native Rules + Isolated External Adapters"]
    R --> I["5. Vulnerability Intelligence<br/>OSV / GHSA / Trivy DB"]
    I --> N["6. Normalization & Post-Processing<br/>Schema, Severity/Confidence, Redaction, Suppression, Dedup"]
    N --> S["7. Persistence<br/>Category-Scoped ReconcileScanResults (PG RLS)"]
    S --> O["8. Reporting<br/>API /v1, Dashboard, SBOM, SARIF/CSV/JSON"]
```

---

## 2. Clear Pipeline Stage Boundaries

| Stage | Responsibility | Existing Implementation | Proposed Extension |
| :--- | :--- | :--- | :--- |
| **1. Target Acquisition** | Acquire untrusted inputs safely into an isolated workspace or verified target descriptor. | `scanner.CloneGitRepository` ([gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go)), `scanner.ExtractArchive` ([archive.go](file:///home/valentine/projects/SecureStack/internal/scanner/archive.go)), `storage.LocalBlobStore` ([blobstore.go](file:///home/valentine/projects/SecureStack/internal/storage/blobstore.go)). | Add bounded opt-in Git history extractor (only when project enables history scan, before deleting `.git/`); add OCI/registry tarball fetcher (pinned proxy) for Container mode and verified-target descriptor for DAST mode. |
| **2. File Discovery & Inventory** | Single bounded directory walk building a reusable `FileInventory` (ignoring `.git`, `node_modules`, `vendor`, symlinks, binaries, oversized files) and classifying languages/ecosystems/artifact kinds. | Each scanner currently calls `filepath.WalkDir` independently (`dependency.go:73`, `secrets.go:162`). | Central `internal/scanner/inventory` performs **one** `WalkDir` enforcing file count (`10,000`), max file size (`1 MiB` default, bounded manifest caps), and depth (`32`) before any parser runs. |
| **3. Parsing** | Convert raw files into typed ASTs, lockfile dependency graphs, YAML/HCL/JSON/Dockerfile models without executing target code. | `modfile.Parse`, `encoding/json`, `yaml.v3` in `dependency.go`. | Add `internal/scanner/parsers` (bounded YAML node-alias guard `GAP-M04`, Go `go/parser` + `go/types`, HCL parser for Terraform, Dockerfile AST, K8s/Compose typed decoders). |
| **4. Rule Execution** | Execute native Go rules and isolated external tool adapters against parsed representations or workspace paths. | `secrets.Scanner.Scan` (9 RE2 rules), `dependency.Scanner.Scan`. | `RuleEngine` for native rules + isolated `Adapter` wrappers (`Semgrep`, `Trivy`, DAST probe engine) with strict `PerScannerTimeout` and `Setpgid` `SIGKILL` cancellation. |
| **5. Vulnerability Intelligence** | Resolve package/OS/image coordinates against locally persisted, version-pinned advisory datasets. | `advisory.Service` ([service.go](file:///home/valentine/projects/SecureStack/internal/advisory/service.go)), `dependency.AdvisoryLookup` (`PGStore`/`MemStore`). | Enable scheduled online OSV sync (`GAP-M01`), fix multi-interval range + PEP 440 comparators (`GAP-D06`), add ecosystem support (RubyGems/Maven/NuGet/Cargo) & Trivy DB sync. |
| **6. Finding Normalization** | Map native/external detections into unified `RawFinding` records, validate zero-prefix `[REDACTED]`, apply org/project suppressions, assign severity/confidence, and compute deterministic fingerprints. | Ad-hoc inside `secrets.go` and `dependency.go`. | Central `internal/scanner/normalize` enforcing required schema fields (`Category`, `Confidence`, `CWE`, `Remediation`), redaction safety assertions, and suppression matching. |
| **7. Persistence** | Transactionally reconcile findings into PostgreSQL under `WithTenantTx` + `FORCE ROW LEVEL SECURITY`, update dispositions, and store SBOM/artifact metadata. | `PGStore.ReconcileScanResults` ([pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1130)) & `MemStore.ReconcileScanResults`. | **Category-scoped reconciliation:** Only auto-resolve active findings belonging to categories actually executed and succeeded in the current scan (preventing DAST-only or partial scans from wiping SAST/SCA findings). |
| **8. Reporting & Export** | Serve filtered findings, posture metrics, scan diffs, SBOMs, and SARIF/CSV/JSON exports over `/api/v1`. | `handlers_finding.go`, `handlers_scan.go`, `OverviewPage.tsx`, `FindingsPage.tsx`. | Add filters (`category`, `cwe_id`, `cve_id`, `confidence`, `scan_id`), `/scans/{scanId}/sbom`, `/scans/{scanId}/diff`, and report export endpoints. |

---

## 3. Proposed Go Package Layout

Preserve existing packages (`internal/scanner`, `internal/scanner/dependency`, `internal/scanner/secrets`, `internal/netguard`, `internal/worker`) and extend cleanly:

```text
internal/
  scanner/
    types.go                # Existing ScanTarget, RawFinding, Severity, Scanner + Category/Confidence/Evidence types
    registry.go             # Scanner & Rule Registry (registers enabled scanners by ScanMode/Capabilities)
    inventory/
      inventory.go          # Single bounded WalkDir, symlink/size/depth enforcement, language & artifact detection
    engine/
      rule.go               # RuleMetadata, Rule interface, deterministic RuleRunner
      normalize.go          # Finding normalization, zero-prefix redaction guard, suppression & deduplication
    adapters/
      exec.go               # Hardened subprocess runner (empty env, Setpgid, SIGKILL, memory/CPU rlimit, JSON cap)
      semgrep/              # Semgrep CE adapter + SARIF/JSON mapper (JS, TS, Python, Ruby, Java, PHP)
      trivy/                # Trivy adapter (Container image + IaC offline DB)
    dependency/             # Existing SCA (extended: PEP 440, multi-range fix, new ecosystems, SBOM inventory)
    secrets/                # Existing Secret scanner (extended: GAP-D07 fix, JWT/cloud/OAuth rules, allowlists)
    sast/                   # Native Go AST/type-checked SAST + Auth/Authz + Crypto + Monitoring code rules
    iac/                    # Native Terraform/K8s/Dockerfile/Compose/CloudFormation rules
    supplychain/            # Lockfile validation, install-script inspection, CycloneDX 1.5 / SPDX 2.3 SBOM generator
    dast/                   # Separately enabled authorized DAST + Web Security Config passive/safe-active probes
```

---

## 4. Core Interfaces & Registry Design

Keep interfaces minimal and idiomatic to Go—avoiding deep inheritance hierarchies or generic plugin dynamically-loaded `.so` binaries.

### 4.1 Extended `Scanner` Contract & Capabilities

Existing `scanner.Scanner` in [internal/scanner/types.go](file:///home/valentine/projects/SecureStack/internal/scanner/types.go#L52-L55) is preserved:

```go
// Existing interface (preserved for backward compatibility)
type Scanner interface {
    Name() string
    Scan(ctx context.Context, target ScanTarget) ([]RawFinding, error)
}

// Optional capability descriptor implemented by scanners for mode routing & reconciliation scoping.
type CapabilityScanner interface {
    Scanner
    Capabilities() ScannerCapabilities
}

type ScannerCapabilities struct {
    Categories      []FindingCategory // e.g., [CategorySAST, CategoryAuth, CategoryCrypto]
    TargetModes     []ScanMode        // "source" | "container_image" | "dast"
    RequiresNetwork bool              // false for all static scanners; true only for DAST/image pull
    MaxRuntime      time.Duration     // overrides default PerScannerTimeout if smaller
}
```

- **Backward Compatibility:** Existing `dependency.Scanner` and `secrets.Scanner` satisfy `Scanner` out of the box and implement `Capabilities()` with a 5-line method returning `TargetModes: ["source"]` and `RequiresNetwork: false`.

### 4.2 `ScanTarget` & `FileInventory`

`ScanTarget` gains non-breaking optional fields populated once per scan by the worker:

- `Inventory *inventory.FileInventory` (for `"source"` scans) — pre-walked index of files grouped by detected language (`go`, `javascript`, `typescript`, `python`, `ruby`, `java`, `php`) and artifact class (`manifest`, `lockfile`, `terraform`, `kubernetes`, `dockerfile`, `compose`, `cloudformation`, `nginx_conf`, `source`).
- `ContainerRef *ContainerTarget` (for `"container_image"` scans).
- `DASTTarget *DASTTarget` (for `"dast"` scans, carrying verified domain proof & scope rules).
- `EnabledCategories []FindingCategory` & `Suppressions []SuppressionRule`.

### 4.3 `ScannerRegistry`

`Registry` maps `Scanner.Name()` → `CapabilityScanner`:
- Validates unique names and non-empty `Categories` at startup (fail-closed during `worker` initialization).
- Selects applicable scanners for a scan based on `ScanMode`, detected `FileInventory` languages/artifacts (skipping Python/Java scanners when a repo is pure Go, saving CPU/time), and organization feature flags (e.g., DAST requires explicit org + project enablement).
- Supports **partial scanner tolerance**: if one optional scanner times out or fails on malformed input, the runner records a scanner execution warning/error in scan metadata without silently losing findings from healthy scanners—and **excludes** the failed scanner's category from auto-resolution.

### 4.4 `RuleRegistry` & `RuleMetadata`

Native Go rules (SAST, IaC, Auth, Crypto, Supply Chain, Web Config static, Monitoring code checks) share a single declarative metadata catalog:

```go
type RuleMetadata struct {
    ID               string
    Category         FindingCategory
    Title            string
    Description      string
    DefaultSeverity  Severity
    DefaultConfidence Confidence
    Classification   Classification // "confirmed" | "potential" | "informational"
    CWE              string         // e.g., "CWE-89"
    OWASP            string         // e.g., "A03:2021"
    Languages        []string
    Remediation      string
    References       []string
    EnabledByDefault bool
}
```

External adapters (`Semgrep`, `Trivy`) map tool rule IDs through a deterministic normalizer into the same `RawFinding` structure, attaching `rule_metadata` (`CWE`, `OWASP`, `Confidence`, `Classification`, `Remediation`).

---

## 5. Language & Ecosystem Detection

Performed once in Stage 2 (`inventory.Build(ctx, rootDir, limits)`):

1. **Extension & Shebang Mapping:** `.go`, `.js`/`.mjs`/`.cjs`, `.jsx`, `.ts`/`.tsx`, `.py`, `.rb`, `.java`, `.php`.
2. **Manifest & Lockfile Detection:** `go.mod`, `go.sum`, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `Gemfile`, `Gemfile.lock`, `pom.xml`, `gradle.lockfile`, `packages.lock.json`, `Cargo.toml`, `Cargo.lock`.
3. **IaC & Container Artifact Detection:**
   - `*.tf`, `*.tfvars`, `*.tf.json` → Terraform.
   - `Dockerfile`, `*.Dockerfile`, `Dockerfile.*` → Dockerfile.
   - `docker-compose*.yml`/`yaml`, `compose*.yml`/`yaml` → Docker Compose.
   - YAML files bounded-peeked (first `64 KiB` only, no full parse during discovery) for `apiVersion:` + `kind:` → Kubernetes; `AWSTemplateFormatVersion:` / `Resources:` → CloudFormation.
   - `nginx.conf`, `*.conf` (Nginx patterns), `.github/workflows/*.yml`, `SECURITY.md`.
4. **Safety Guards During Discovery:** Skip `.git`, `node_modules`, `vendor`, `.venv`, `__pycache__`, `.terraform`, `dist`, `build` (with an explicit allowlist exception when supply-chain checks inspect `.github/workflows`); reject/ignore all symlinks (`d.Type()&os.ModeSymlink != 0`); skip binary files (NUL byte in first `8 KiB`) and files > `MaxFileSizeBytes`.

---

## 6. Normalization, Suppression, Deduplication & Category-Scoped Reconciliation

### 6.1 Normalization & Redaction Gate (Stage 6)
Before any `RawFinding` leaves Stage 6:
1. Enforce non-empty `RuleID`, `Category`, `Severity`, `Confidence`, `Classification`, `Fingerprint`.
2. Run a **mandatory secret-leak guard** on `Title`, `Description`, `FilePath`, `Evidence`, and `RedactedSnippet` for `CategorySecrets` (and any finding carrying snippets from `.env`/config files) to verify zero raw credential patterns leak even if a rule bugs out.
3. Evaluate **SuppressionMatcher**: match org/project allowlists (by `rule_id`, `file_path` glob, or `fingerprint`) and mark suppressed findings rather than deleting auditability, or filter according to policy.
4. Deduplicate within the scan by `Fingerprint` (keeping highest confidence/richest evidence).

### 6.2 Category-Scoped Finding Reconciliation (Stage 7) — Critical Design Fix
Currently, `PGStore.ReconcileScanResults` ([pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1205-L1212)) auto-resolves **all** `open`/`in_progress` findings for `project_id` not seen in `seenIDs`:

```sql
UPDATE findings SET status = 'resolved' ...
WHERE organization_id = $1 AND project_id = $2
  AND status IN ('open', 'in_progress')
  AND NOT (id = ANY($3))
```

**Problem:** Once SecureStack supports multiple scan types (`source`, `container_image`, `dast`) or partial scanner failures, a DAST scan or a timed-out SAST scan would falsely auto-resolve all `dependency` and `secret` findings!

**Required Architectural Rule:**
- Every scan tracks `executed_categories []FindingCategory` (only categories whose scanners ran **and succeeded** without fatal/timeout errors).
- `ReconcileScanResults` must scope auto-resolution strictly to:
  `AND category = ANY($executed_categories)` (and for DAST scans, also scoped to the target origin).
- Findings in categories that did not run (or whose scanner failed) remain untouched.

---

## 7. Resource Limits, Cancellation & Worker Pool Separation

1. **Workspace & Per-Scanner Budgets:**
   - Preserve existing `ScanDeadline = 5 * time.Minute`, `PerScannerTimeout = 2 * time.Minute`, `HeartbeatInterval = 30 * time.Second` in [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L22-L24) for source scans; allow dedicated `DASTDeadline = 15 * time.Minute` and `ContainerDeadline = 10 * time.Minute` on separate worker modes.
   - All external subprocesses (`git`, `semgrep`, `trivy`) must run in their own process group (`SysProcAttr{Setpgid: true}` with `cmd.Cancel = syscall.Kill(-pid, syscall.SIGKILL)`), matching the existing pattern in [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go#L169-L177).
2. **Worker Packaging & Pool Separation:**
   - **Lightweight Native Go Worker Pool:** Runs Go-native SAST, SCA, Secrets, native IaC (Dockerfile/Compose/K8s), Supply Chain, and Monitoring checks with a small container image and low memory footprint (`512 MiB` target). Not every worker packages Semgrep, Python, or Trivy.
   - **Heavy External-Tool Worker Pool:** Separate worker packaging and dedicated queues/resource limits (`1.5–2 GiB` RAM, bounded concurrency) for Semgrep CE (Python/OCaml) and Trivy (`trivy-db`).
   - **Dedicated Scheduled Synchronization Jobs:** OSV and Trivy DB synchronization run as dedicated scheduled sync jobs executing versioned, validated, atomic database updates that preserve the last known good dataset on failure; scanning remains completely independent of live synchronization availability.
   - **DAST Worker Pool (Separately Enabled, Public-Origin Only):** Runs only when DAST is enabled, supports verified public origins only (private-network DAST deferred to future customer-deployed runners), and uses `netguard.PinnedDialer` with strict SSRF/DNS-rebinding/redirect/egress controls.
3. **Concurrency & Backpressure:**
   - Fix `GAP-M07` (`pg_advisory_xact_lock` on `organization_id` in `CreateScan`) so `max_org_active = 3` cannot be bypassed by concurrent API requests.
   - Use separate queues/worker classes and sequential external subprocess execution (`semaphore = 1` per heavy job) so heavy scanners cannot starve lightweight native Go scans or spike RSS above container limits.
