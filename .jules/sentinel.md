## 2026-05-20 - Prevent Command Injection in nsupdate via nskey
**Vulnerability:** The `_nsupdate` function uses the `key` parameter to form a shell command passed via stdin to `nsupdate` without sanitizing newlines. An attacker could inject arbitrary `nsupdate` commands by supplying a malicious `nskey` containing `\n` (e.g. `\nsend\nupdate delete example.com\nsend`).
**Learning:** External process arguments or stdin streams derived from user input must be sanitized. In particular, newline characters are dangerous when commands are passed sequentially via standard input.
**Prevention:** Strictly reject newline (`\n`) and carriage return (`\r`) characters in the TSIG key (or any unvalidated string used to build shell streams) before executing the subprocess to prevent command injection.
