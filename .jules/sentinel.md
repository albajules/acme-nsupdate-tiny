## 2024-05-24 - nsupdate command injection
**Vulnerability:** nsupdate command injection via unvalidated TSIG keys containing newline characters.
**Learning:** Always sanitize inputs that are passed to shell commands, particularly those containing newline characters which can execute arbitrary instructions.
**Prevention:** Add input validation to strictly reject newline (`\n`) and carriage return (`\r`) characters in variables passed to shell commands.
