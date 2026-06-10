## 2024-06-10 - [nsupdate Command Injection]
**Vulnerability:** The nsupdate TSIG key is appended directly to standard input without sanitization, allowing arbitrary command execution within the nsupdate context via newline injection.
**Learning:** External inputs mapped to subprocess STDIN can still enable command injection even when the argument list itself is secure.
**Prevention:** Implement strict input validation to reject newline and carriage return characters on inputs passed to subprocess STDIN.
