## 2026-04-29 - TSIG Key Injection Prevention
**Vulnerability:** The script previously allowed newline (`\n`) and carriage return (`\r`) characters in the TSIG key (`nskey`), which could lead to command injection in `nsupdate` via STDIN.
**Learning:** Input parameters that are passed directly to subprocess standard input without sanitization can be used to inject additional, unintended commands, even if shell injection is prevented.
**Prevention:** Always validate and sanitize inputs passed to subprocess STDIN, specifically rejecting control characters like newlines when they are not expected.
