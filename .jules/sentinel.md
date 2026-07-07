## 2024-07-07 - Command Injection in nsupdate wrapper
**Vulnerability:** The TSIG key provided via `--tsig-key` was passed unsanitized to `nsupdate` via stdin. A malicious user could provide a key containing newline characters to inject arbitrary nsupdate commands.
**Learning:** Passing unsanitized user input via `stdin` to interactive tools or subprocesses can lead to command injection even when `shell=True` is not used.
**Prevention:** Always validate and sanitize user input passed to subprocesses, especially rejecting newline and carriage return characters.
