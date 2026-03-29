## 2024-03-29 - [Command Injection]
**Vulnerability:** `nsupdate` command injection vulnerability via `nskey` TSIG key input. The key was formatted into a string passed to `_nsupdate` via shell without proper sanitization/validation of newlines and carriage returns, allowing an attacker to inject arbitrary `nsupdate` commands.
**Learning:** Even if a tool doesn't use standard shell invocation (like `os.system` or `shell=True`), passing unsanitized input via stdin to tools like `nsupdate` that expect line-separated commands can still lead to command injection.
**Prevention:** Strictly validate external inputs (e.g., TSIG key strings) by rejecting command separators such as newlines (`\n`) and carriage returns (`\r`).
