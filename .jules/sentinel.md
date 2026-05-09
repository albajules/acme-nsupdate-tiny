## 2026-05-09 - nsupdate Stdin Command Injection
**Vulnerability:** Command injection via unvalidated input passed to stdin of `nsupdate`. Because `nsupdate` processes multiple commands separated by newlines, injecting a newline in the `nskey` allowed executing arbitrary `nsupdate` commands.
**Learning:** Even when avoiding string concatenation for shell commands (e.g. using `subprocess.Popen` with lists), input passed to a command's standard input (stdin) that has its own command separator (like a newline) can still lead to command injection in that specific utility context.
**Prevention:** Always validate or sanitize input that will be sent to external commands, especially when those commands interpret newlines as command separators. Specifically, reject `\n` and `\r` for TSIG keys.
