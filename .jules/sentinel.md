## 2026-04-11 - Prevent Command Injection via TSIG Key
**Vulnerability:** The TSIG key provided via `--tsig-key` was passed directly to the `nsupdate` utility via stdin without sanitization. An attacker could embed newline characters to inject arbitrary `nsupdate` commands, potentially modifying DNS records without authorization.
**Learning:** Even when avoiding `shell=True`, passing unsanitized input via `stdin` to an interactive command-line tool can lead to command injection-like vulnerabilities.
**Prevention:** Always sanitize input passed to standard input of external utilities, explicitly rejecting control characters like newlines and carriage returns.
