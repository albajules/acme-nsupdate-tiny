## 2024-05-01 - nsupdate Command Injection
**Vulnerability:** The script fails to sanitize the `nskey` parameter (passed as `--tsig-key` on the CLI) before passing it to `_nsupdate`. Since `_nsupdate` interpolates `key` along with command lines separated by newlines to standard input of the `nsupdate` subprocess, an attacker can embed newlines in `nskey` to inject arbitrary nsupdate commands.
**Learning:** Even when avoiding shell=True, interpolating untrusted input into structured commands (like a script passed to stdin) without validation can lead to command injection.
**Prevention:** Always validate parameters passed to CLI tools, especially when interacting with utilities that accept domain-specific scripts via standard input. Reject structural characters like `\n` or `\r`.
