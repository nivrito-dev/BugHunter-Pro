# Security Policy
## Authorized use only
BugHunter-Pro is read-only (GET/HEAD/OPTIONS) and scope-guarded, but only scan targets you own or are authorized to test (e.g. a bug-bounty program in scope).
## Safety model
- Scope lock + lookalike blocking; SSRF guard: private IPs blocked, DNS pinning to validated IPs, redirects re-validated
- Active checks opt-in; external providers (crt.sh etc.) OFF by default, explicit consent / BH_EXTERNAL=1
- Secrets redacted in MD/HTML/JSON/terminal/CSV/checkpoints; CSV formula-injection guard; checkpoint files 0600
- No shell/eval/exec, no zip extractall; report filenames sanitized against traversal
## Reporting a vulnerability in this tool
Open a GitHub issue with a synthetic reproduction (never real secrets or client data), or contact the author via https://github.com/nivrito-dev . Please do not include live credentials, tokens, or unauthorized target data.
## Tests
`python3 -m unittest discover -s tests` (178 tests). See SECURITY_TEST_MATRIX.md.

- Sensitive files: default HEAD/metadata-only (status/type/length, body not read); body check only with BH_SENSITIVE=1, Range capped 4KB hard even if server ignores Range, evidence = mask + HMAC fingerprint (key in ~/.bughunter_pro, never in reports/exports/proof)
- Central throttle: HTTP + raw sockets (port/TLS) share budget (hard ceiling 3000, BUGHUNTER_BUDGET can only lower, invalid value rejected) and min interval, no bypass
- Capture/proof redacted before storage, bounded buffers; reports/checkpoints atomic write 0600; corrupt checkpoint is preserved and reported, never silently overwritten
- Gate fail-closed: unregistered sector never runs; combined/resume need BH_ACTIVE/BH_SENSITIVE/BH_INFRA opt-ins; MANUAL sectors never auto-run
