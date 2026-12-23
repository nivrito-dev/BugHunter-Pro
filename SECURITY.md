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
`python3 -m unittest discover -s tests` (158 tests). See SECURITY_TEST_MATRIX.md.
