## 2023-10-26 - Command Injection via Stdin Interpolation
**Vulnerability:** The script interpolates unsanitized user input (`nskey`) into commands sent to `nsupdate` via `stdin`. By including newline characters (`\n`), an attacker can inject arbitrary `nsupdate` commands, potentially altering DNS records beyond the intended scope.
**Learning:** Command injection can occur even without `shell=True` if unsanitized user input is sent to interactive command-line tools via standard input (`stdin`).
**Prevention:** Always validate and sanitize user input passed to `stdin`, specifically rejecting newline and carriage return characters.
