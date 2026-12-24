# Release Readiness - Master Hardening Program
Verdict: CONDITIONAL — NOT READY until CI cross-platform green (see PRODUCTION_READINESS_REPORT.md). Previous: READY f6939fb (version stays v9.1.0). Live retest after roadmap changes (example.com): sector 17 default HEAD-only and BH_SENSITIVE=1 explicit both clean (all 404), sector 25 raw-socket throttle with CDN-intercept guard (21/21 accepted, marked unreliable), basic full scan COMPLETE_WITH_BLOCKED_BY_SAFETY, 11 gated sectors UNKNOWN, score 73/C, no missing sector, proof 3 pages.
## Acceptance criteria (executed: 186 tests OK (Termux))
| Criterion | Status | Evidence |
|---|---|---|
| No unclassified sector runs | PASS | test_registry (all 54 registered, fail-closed) |
| No unauthorized active test | PASS | BH_ACTIVE opt-in, test_hardening/test_registry |
| No complete secret-file retrieval by default | PASS | 1-4KB Range cap, no content in reports, LFI probe removed |
| No raw secrets in reports/logs/checkpoints | PASS | test_reporting_privacy, test_secrets, terminal+checkpoint redaction, 0600 |
| All network controlled | PASS | SafeClient scope/SSRF/DNS pinning, test_http_client |
| Redirects revalidated | PASS | private/downgrade/loop tests |
| Budgets enforced | PASS | request budget + gzip cap tests |
| Incomplete scans marked | PASS | completeness states, grade cap, test_orchestrator |
| 47 regression areas, synthetic only | PASS | SECURITY_TEST_MATRIX.md, 178 tests |
| Docs synced | PASS | README/SECURITY.md/ROADMAP |
## Blockers before release
1. Owner approval for version bump / push (program rule: no version/commit/push without owner approval; commits so far are local only).
## Notes
- Phase 0 audit was completed and owner-approved before Phase 1 (checkbox synced).
- Windows/macOS still unverified (README honest status).

## Status vocabulary
| Area | Status |
|---|---|
| Gate/budget/throttle/capture/checkpoint code | Implemented + Tested (unit) |
| Sensitive HEAD-only default | Implemented + Tested (unit + live example.com) |
| Raw-socket central throttle | Implemented + Tested (live sector 25) |
| Windows/macOS | Not tested |
| Termux/Linux | Implemented + live retested |
| Commit/push (version stays v9.1.0) | Done: f6939fb on main |
