## 2024-05-24 - Sentinel Journal Created\n**Vulnerability:** None\n**Learning:** Initialized journal\n**Prevention:** N/A
## 2026-05-08 - Command Injection via stdin
**Vulnerability:** Command injection vulnerability discovered in how the `nskey` parameter was written to stdin via `subprocess.Popen` running `nsupdate` due to missing input validation. An attacker could add newlines to send arbitrary nsupdate commands.
**Learning:** Unsanitized variables concatenated with static string templates before writing to stdin present identical risks to directly concatenating shell commands.
**Prevention:** Apply strict validation to inputs that participate in command sequences sent over standard input, especially validating the absence of control characters like `\n` and `\r`.
