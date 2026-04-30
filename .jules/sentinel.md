## 2026-04-30 - Prevent Command Injection in nsupdate via TSIG key
**Vulnerability:** Command injection vulnerability in `acme_nsupdate_tiny.py` where the `nskey` (TSIG key) parameter is directly concatenated into the command string sent to `nsupdate` without validation. Attackers could embed newlines `\n` to execute arbitrary nsupdate commands.
**Learning:** External inputs that are used in command strings (even as stdin to a subprocess) must be strictly sanitized. Specifically, newline characters in inputs formatted for nsupdate can break out of the intended directive context.
**Prevention:** Always validate parameters passed to CLI wrappers (like `nskey`) to strictly reject control characters like newlines (`\n`) and carriage returns (`\r`) before passing them to subprocess execution.
