## 2024-05-15 - Command Injection Risk via nsupdate Stdin
**Vulnerability:** Command injection via the nskey (TSIG key) parameter, allowing execution of arbitrary nsupdate commands since nskey wasn't validated before being concatenated into an `nsupdate` string passed to `stdin`.
**Learning:** Shell command injection can happen even when passing data through `stdin` to an interactive interpreter (like nsupdate or sqlcmd) if the input itself contains newline (`\n`) or carriage return (`\r`) characters, acting as command separators.
**Prevention:** Strictly validate string inputs that are passed into interpreters via `stdin`, rejecting command separators (like `\n` or `\r`) if the input isn't intended to span multiple lines.
