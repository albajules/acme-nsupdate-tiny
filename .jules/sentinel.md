## 2025-01-29 - Command Injection via `nsupdate` Stdin

**Vulnerability:** The script accepts a TSIG key as user input and pipes it directly to `nsupdate`'s stdin. If the input contains newlines, an attacker can inject arbitrary `nsupdate` commands (e.g., adding or deleting other DNS records).
**Learning:** Even when `subprocess.Popen(shell=False)` is used, command injection is possible if the target program (like `nsupdate`) accepts structured commands from stdin and the input is not sanitized against its command separators (newlines).
**Prevention:** Strictly validate input formats. For the TSIG key, ensure it contains no newlines before passing it to `nsupdate`. Support reading secrets from files to avoid exposing them in process lists.
