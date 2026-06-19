## 2024-06-19 - Subprocess Stdin Command Injection
**Vulnerability:** Unsanitized user input (`nskey`) containing newline characters (`\n`, `\r`) was passed to `nsupdate` via `stdin` using `subprocess.Popen.communicate()`.
**Learning:** Even when `shell=True` is avoided, passing unsanitized input to interactive command-line tools via `stdin` can lead to command injection, as the tool may interpret newlines as separators for additional commands.
**Prevention:** Always validate and sanitize user input before passing it to tools via `stdin`, strictly rejecting control characters like newlines and carriage returns.
