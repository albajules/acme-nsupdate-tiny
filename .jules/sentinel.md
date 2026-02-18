## 2026-02-18 - [Command Line Secrets Exposure]
**Vulnerability:** TSIG key passed via command line arguments (`--tsig-key`) is visible in process listings (`ps aux`).
**Learning:** `acme_nsupdate_tiny.py` has a strict constraint of staying under 100 lines. This limits complexity of security fixes and refactoring.
**Prevention:** Allow reading secrets from files instead of arguments. When refactoring for testability (e.g., adding `main(argv)`), ensure line count constraints are respected by compacting code or inlining constants where appropriate.
