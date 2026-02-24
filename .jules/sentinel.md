## 2024-05-23 - TSIG Key Command Injection
**Vulnerability:** The script concatenated the TSIG key directly into the `nsupdate` command input without validation. Since `nsupdate` reads commands from stdin line-by-line, a key containing a newline could inject arbitrary DNS update commands.
**Learning:** Even when using `subprocess` with argument lists (avoiding shell injection), passing data to a program's stdin requires careful validation if that data is interpreted as commands (like in `nsupdate` or `ftp`).
**Prevention:** Validate all inputs that are passed to stdin of a subprocess. Use libraries or APIs that handle protocol-specific encoding/escaping if available.
