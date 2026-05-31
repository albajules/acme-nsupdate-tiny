## 2024-05-24 - Command Injection in nsupdate wrapper
**Vulnerability:** Command injection vulnerability in the `acme_nsupdate_tiny.py` script. The script passes `nskey` to `nsupdate` via stdin without sanitizing newlines and carriage returns. An attacker could provide a malicious `nskey` containing newlines to inject arbitrary commands into `nsupdate`.
**Learning:** Stdin can be an attack vector for command injection, especially when passing user-controlled data that acts as a delimiter or can alter the parsing of subsequent commands by the invoked program.
**Prevention:** Always sanitize and validate user input, particularly strings that might contain control characters like newlines, before passing them to external programs via stdin or command-line arguments.
