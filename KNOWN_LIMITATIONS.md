# Known Limitations
- Not a guarantee a target is secure; no complete coverage claim.
- Authenticated workflows, IDOR, business logic need manual/two-account validation (UNKNOWN in reports).
- Dynamic JS behavior not executed.
- GET checks can still cause server-side effects; active/sensitive/infra need explicit env authorization.
- Linux/Windows/macOS NOT VERIFIED until CI passes.
- Zero-impact scanning cannot be guaranteed.
