## 2024-04-03 - nsupdate stdin command injection
**Vulnerability:** The script previously allowed command injection into the `nsupdate` utility. The `nskey` argument from `--tsig-key` was directly inserted into the stdin stream sent to `nsupdate` without validation.
**Learning:** Because `nsupdate` uses a command-based input format on stdin, injecting a newline character inside the TSIG key allowed an attacker to issue arbitrary DNS updates.
**Prevention:** Strictly validate inputs that are interpolated into multi-line strings passed to command-line tools' stdin, ensuring they don't contain unescaped newline or carriage return characters.
