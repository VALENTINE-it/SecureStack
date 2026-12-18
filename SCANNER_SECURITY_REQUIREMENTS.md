# SecureStack — Scanner Infrastructure Security Requirements

**Document Status:** Mandatory Security Controls Specification (Pre-Phase A)  
**Threat Assumption:** Every Git repository, uploaded archive, dependency lockfile, IaC manifest, container image, and DAST target—regardless of whether it is hosted on GitHub, GitLab, or an internal server—is treated as **untrusted and potentially malicious**.

---

## 1. Threat Model

SecureStack's worker infrastructure processes untrusted external inputs inside multi-tenant infrastructure. Compromise of a scanner worker risks:
- Remote code execution (RCE) via malicious Git hooks, submodules, symlinks, or external scanner vulnerabilities.
- Denial of Service (CPU/memory/disk exhaustion via zip bombs, YAML alias bombs, catastrophic regex backtracking, or infinite Git pack streams).
- Server-Side Request Forgery (SSRF) / cloud metadata exfiltration from the worker network namespace.
- Credential leakage (project PATs, database credentials, JWT signing keys, or secret pepper).
- Cross-tenant data exposure in PostgreSQL or shared filesystem storage.

---

## 2. Mandatory Protections Across All 20 Attack Vectors

The table below maps all 20 required attack vectors to existing controls in the repository and mandatory extensions/remediations.

| # | Attack Vector | Existing Control in Repository | Gaps & Required Phase 0 / Phase A+ Controls |
| :-: | :--- | :--- | :--- |
| **1** | **Zip bombs** | `ExtractArchive` ([archive.go:16-19,219-236](file:///home/valentine/projects/SecureStack/internal/scanner/archive.go)) enforces `MaxArchiveCompressedBytes = 50 MiB`, `MaxArchiveUncompressedBytes = 250 MiB`, `MaxArchiveEntries = 10,000`, `copyBoundedFile` (`io.LimitReader` `remaining+1`). | Keep exact bounded streaming; enforce same `250 MiB` / `10,000` entry limits on container layer unpacking (Trivy) and Git checkouts (`gitfetch.go:200-223`). |
| **2** | **Archive path traversal (Zip-Slip)** | `sanitizeArchiveRelPath` ([archive.go:29-58](file:///home/valentine/projects/SecureStack/internal/scanner/archive.go)) rejects NUL bytes, leading `/`/`\`, Windows drive letters (`C:`), `..` segments, and checks `strings.HasPrefix(targetPath, absDest+sep)`. | Preserve and reuse `sanitizeArchiveRelPath` for any future OCI tarball or report extraction. |
| **3** | **Symlink & hardlink attacks** | `ExtractArchive` rejects `os.ModeSymlink`, device/pipe/socket entries in ZIP and `tar.TypeSymlink`/`tar.TypeLink`/`tar.TypeFifo`/`tar.TypeChar`/`tar.TypeBlock` in TAR; `gitfetch.go` sets `core.symlinks=false` and re-checks `ModeSymlink` during walk; `LocalBlobStore` ([blobstore.go:69-77](file:///home/valentine/projects/SecureStack/internal/storage/blobstore.go)) checks every path segment with `os.Lstat`. | Require `inventory.Build` and all external adapters (`Semgrep`, `Trivy`) to skip/reject symlinks (`--no-symlinks` / never follow symlinks). |
| **4** | **YAML alias bombs** | None (`GAP-M04` in [SECURITY_GAPS.md](file:///home/valentine/projects/SecureStack/SECURITY_GAPS.md#L16)). `dependency.go:321` calls raw `yaml.Unmarshal` on `pnpm-lock.yaml`. | **Required (Phase 0):** Decode YAML via `yaml.NewDecoder` into `yaml.Node` first, enforce `MaxYAMLFileSize = 10 MiB`, `MaxYAMLNodes = 250,000`, `MaxYAMLDepth = 64`, and **reject or cap `yaml.AliasNode` expansion** before decoding K8s, Compose, CloudFormation, or `pnpm-lock.yaml`. |
| **5** | **Oversized files** | `secrets.go:24` enforces `MaxFileSizeBytes = 1 MiB` before `os.ReadFile`. | **Required (Phase 0/A):** Enforce `MaxManifestBytes = 10 MiB` in `dependency.go` (`GAP-M04`), `MaxSourceFileBytes = 1 MiB` in SAST/IaC `inventory.Build`, and `MaxOutputJSONBytes = 32 MiB` when reading `Semgrep`/`Trivy` stdout. |
| **6** | **Deeply nested structures** | `archive.go:54` enforces `MaxArchiveDepth = 32` directory levels. | **Required:** Enforce `MaxASTDepth = 128` / `MaxJSONDepth = 64` / `MaxYAMLDepth = 64` in all native parsers (`HCL`, `YAML`, `JSON`, `Go AST` guard). |
| **7** | **Parser crashes (panics/segfaults)** | `dependency.go:97` skips malformed manifests; `go` `panic` in one parser is not recovered at worker scan loop level. | **Required:** Wrap every scanner invocation in `recover()` inside `Runner` / `Registry` so a malformed AST cannot crash the worker process; run third-party parsers (`Semgrep`, `Trivy`) in separate OS subprocesses so C/OCaml/Python crashes stay isolated. |
| **8** | **Excessive CPU consumption** | Linear-time Go RE2 (`secrets.go`); `ScanDeadline = 5m`, `PerScannerTimeout = 2m` ([worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go)); `RateLimiter` on API auth/scan routes. | **Required:** Apply `RLIMIT_CPU` / cgroup CPU quota on subprocesses, cap `GOMAXPROCS` / Semgrep `-j 2` jobs, reject ReDoS-prone regexes in custom rules (Go RE2 only), and fix `GAP-D11` (cap password bytes before Argon2id + HTTP server timeouts). |
| **9** | **Memory exhaustion (OOM)** | Bounded archive copy; `1 MiB` secret read limit. | **Required:** Stream large lockfiles/inventories rather than loading whole archives into memory, enforce `RLIMIT_AS` / container memory limits on `Semgrep`/`Trivy` subprocesses, and evict expired `rateLimiter` buckets (`GAP-M02`). |
| **10** | **Malicious Git repositories** | `gitfetch.go`: `protocol.allow=never` (HTTPS only), `protocol.file.allow=never`, `protocol.ext.allow=never`, `transfer.fsckObjects=true`, `fetch.fsckObjects=true`, `submodule.recurse=false`, `http.followRedirects=false`, `core.fsmonitor=false`, `filter.lfs.*=`, `--depth=1`, immediate `.git` deletion. | **Required:** If opt-in Git history scanning is added later, enforce `git log`/`cat-file` inside `GIT_CONFIG_GLOBAL=/dev/null` with strict commit (`<= 500`) and blob (`<= 1 MiB`) caps before `.git/` removal, and never checkout historical trees. |
| **11** | **Malicious Git hooks** | `gitfetch.go:139` forces `-c core.hooksPath=/dev/null` and deletes `.git/` immediately after `rev-parse HEAD`. | Preserve invariant; verify `core.hooksPath=/dev/null` even on any future Git history read. |
| **12** | **Git credential leakage** | `gitfetch.go` (`GAP-D01` closed): shell-free base64 `GIT_CONFIG_GLOBAL` (`0600`), overwritten with zeros (`wipeAndRemoveFile`), `defer clear(pat)`, `scrubSecretFromBytes` on stderr; PATs encrypted per-project via AES-256-GCM with org+project AAD ([credential.go](file:///home/valentine/projects/SecureStack/internal/auth/credential.go)). | **Required (`GAP-D12`):** Never store raw `git stderr` in `scans.error_message` (map to sanitized error categories while logging scrubbed details only internally); add multi-key rotation to `CredentialCipher` (`GAP-M06`). |
| **13** | **Command injection** | Zero shell invocation (`/bin/sh` never used); `exec.CommandContext` with explicit argument arrays (`--` separator before `repoURL` in `gitfetch.go:162`) + `ValidateBranchRef` (`netguard.go:112`). | Maintain strict rule: **zero `sh -c`** across all new adapters (`Semgrep`, `Trivy`), explicit `--` flag terminators before file paths, and reject filenames starting with `-` when passing target lists. |
| **14** | **SSRF (Server-Side Request Forgery)** | `netguard.ValidateRepositoryURL`, `IsBlockedIP` (RFC 1918, loopback, link-local, CGNAT, ULA, IPv4-mapped IPv6), `ConnectProxy` (`100 MiB` cap), `SafeHTTPClient` (no redirects to non-HTTPS or disallowed hosts). | **Required (`GAP-M05`, `GAP-D12`):** Add ephemeral `Proxy-Authorization` secret to `ConnectProxy`; enforce `allowedHosts` on hop 0 in `SafeHTTPClient`; route all DAST and OCI image pulls through `PinnedDialer` + ownership/allowlist checks. |
| **15** | **DNS rebinding** | `netguard.PinnedDialer` resolves DNS once, validates every IP with `IsBlockedIP`, and dials the validated IP literal directly (eliminating DNS TOCTOU). | Reuse `PinnedDialer` for every outbound connection (OSV sync, OCI registry metadata, DAST probes). |
| **16** | **Network access outside authorized targets** | `SafeHTTPClient` host allowlist (`osv-vulnerabilities.storage.googleapis.com`, `api.osv.dev`); `git` restricted to HTTPS port 443 via `ConnectProxy`. | **Required:** Phase 2 static scanners (`Semgrep`, `Trivy`, `SAST`, `IaC`, `Secrets`) must run **100% offline** (`--metrics=off`, `--offline-scan`, no network egress); DAST targets require verified ownership + `scheme+host+port` scope pinning; segment Docker networks (`GAP-M09`). |
| **17** | **Temporary file leakage** | Isolated `0700` temp dirs (`ss-scan-*`, `ss-git-aux-*`) with `defer os.RemoveAll(...)`; `/tmp/scans` tmpfs mount in `docker-compose.yml`. | **Required (`GAP-D04`):** Configure `TMPDIR=/tmp/scans` cleanly in `worker` so `os.MkdirTemp` writes to the `noexec,nosuid,nodev` tmpfs rather than failing on `read_only: true` rootfs; add startup orphan sweep in `/tmp/scans`. |
| **18** | **Cross-tenant data access** | `WithTenantTx` (`set_config('app.current_org_id', ..., true)`), `FORCE ROW LEVEL SECURITY` on 6 tables, `404` on non-member org access, HMAC-peppered per-org/project secret fingerprints. | **Required (`GAP-D03`, `GAP-D14`, `GAP-M08`):** Enable RLS on `organization_memberships` and `organization_invitations`; add `audit_logs` immutability trigger + `SECURITY DEFINER` retention functions; make `securestack_owner` `NOSUPERUSER`; keep `SBOM`/report artifacts org-scoped in `LocalBlobStore`. |
| **19** | **Malicious filenames** | `sanitizeArchiveRelPath` rejects NUL, `..`, drive prefixes, absolute paths. | **Required:** Reject filenames with control characters (`0x00–0x1f`, `0x7f`), leading `-` when passed to CLI tools (use `./` prefix or `--`), and CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) during CSV report export. |
| **20** | **Unicode path confusion** | UTF-8 rune-safe truncation in `secrets.go:368`. | **Required:** Normalize/check paths for bidirectional override characters (`U+202E`, `U+2066–U+2069`, `U+200E/F`) and zero-width characters in `inventory.Build` and finding display sanitization; avoid homoglyph collisions in suppression globs. |

---

## 3. Concrete Resource Limits & Isolation Budgets

| Resource / Parameter | Limit | Scope | Enforcement Mechanism |
| :--- | :--- | :--- | :--- |
| **Archive compressed size** | `50 MiB` (`52,428,800` B) | Upload API + `archive.go` | `http.MaxBytesReader` + `LocalBlobStore.Put` + `gzip.NewReader` `LimitReader` |
| **Archive / checkout uncompressed size** | `250 MiB` | `archive.go` & `gitfetch.go` | `copyBoundedFile` & `WalkDir` total byte counter |
| **Git pack network transfer** | `100 MiB` | `gitfetch.go` | `ConnectProxy` atomic `bytesUsed` cap |
| **Max files / entries per workspace** | `10,000` | `archive.go`, `gitfetch.go`, `inventory` | Entry/file counter aborting with `ErrArchiveTooLarge` |
| **Max directory nesting depth** | `32` | `archive.go` & `inventory` | Path segment count check |
| **Max source file size (SAST/Secrets/IaC)** | `1 MiB` | `secrets.go` & `inventory` | `os.Stat` / `DirEntry.Info().Size()` before read |
| **Max manifest / lockfile size (SCA)** | `10 MiB` | `dependency.go` | `io.LimitReader` before parsing (`GAP-M04`) |
| **Max YAML nodes / depth** | `250,000` nodes / depth `64` | YAML parser helper | Pre-decode `yaml.Node` tree walk (`GAP-M04`) |
| **Max external adapter stdout JSON** | `32 MiB` | `adapters/exec.go` | `io.LimitReader` on subprocess stdout/stderr |
| **Source scan total deadline** | `5 minutes` | `worker.go` | `context.WithTimeout` + heartbeat lease |
| **Per-scanner timeout (static)** | `2 minutes` (`Semgrep`/`Trivy` configurable) | `worker.go` + `Registry` | `context.WithTimeout` + `SIGKILL` to `-pgid` |
| **Container / DAST scan deadline** | `10m` (Container) / `15m` (DAST) | Dedicated worker mode | `context.WithTimeout` |
| **DAST request / crawl limits** | `10 req/s`, `4` concurrent, `500` URLs, `30s/req` | `internal/scanner/dast` | Token bucket + bounded URL queue |
| **Subprocess CPU / Memory / PIDs** | `2` cores, `1.5 GiB` RAM (Container/Semgrep), `noexec` `/tmp/scans` | Docker / `ulimit` / `rlimit` | Container cgroups + `RLIMIT_AS` / `RLIMIT_CPU` |
| **Concurrent active scans per org** | `3` (default `max_org_active`) | `PGStore.CreateScan` | `pg_advisory_xact_lock(orgID)` (`GAP-M07`) |

---

## 4. Temporary Directory, Network & Container Worker Isolation

1. **Filesystem Isolation:**
   - Every scan job gets a unique `0700` workspace inside `TMPDIR` (`/tmp/scans`, mounted `rw,noexec,nosuid,nodev,size=512m` in `docker-compose.yml`), cleaned via `defer os.RemoveAll(workDir)`.
   - Static workers run with `read_only: true`, `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`, `ulimits: core: 0`, and non-root UID `65532` (`securestack`).
2. **Network Isolation:**
   - Docker Compose networks must be segmented (`GAP-M09`): `edge` (`web` ↔ `api`), `internal` (`api` ↔ `postgres` + `worker` ↔ `postgres`, `internal: true`), and `egress` (strictly for `git` / `osv` sync / authorized `dast` via `netguard.PinnedDialer`).
   - Static scanning subprocesses (`Semgrep`, `Trivy`) execute with `HTTP_PROXY=http://127.0.0.1:0` / empty proxy or `--offline-scan` / `--metrics=off` so untrusted repos cannot trigger phone-home telemetry or SSRF from scanner plugins.
   - **DAST Authorization & Safety Controls (Verified Public Origins Only):**
     - Separately enabled feature flag (default `false`). Private-network DAST is deferred to a future customer-deployed private runner phase.
     - Target verification stored per-org with cryptographic verification proof (DNS TXT `_securestack-verify` or `.well-known/securestack-verify.txt`), re-verified periodically.
     - `netguard.PinnedDialer` strictly blocks loopback, RFC 1918, link-local, and cloud metadata IPs (`169.254.169.254`), preserving full SSRF, DNS rebinding, redirect, and egress protections.
     - Strictly `passive` and `safe_active` (non-destructive) probes; zero state-mutating `DELETE`/`PUT`/SQL-write payloads.
