## 2024-05-15 - Prevent command injection in nsupdate stdin
**Vulnerability:** Command injection via the `nskey` parameter, which is passed directly to the `nsupdate` subprocess via `stdin`. Newline (`\n`) and carriage return (`\r`) characters were not being validated, allowing an attacker to execute arbitrary commands by appending them to the key.
**Learning:** Always validate and sanitize user input that will be passed to a subprocess via `stdin` or other mechanisms, specifically checking for characters that can inject new commands or arguments (like newlines or carriage returns).
**Prevention:** Explicitly validate inputs intended for specific formats (like TSIG keys) to strictly reject newline (`\n`) and carriage return (`\r`) characters before passing them to the subprocess.
