## 2024-05-15 - Prevent command injection in nsupdate

**Vulnerability:** Command injection vulnerability due to unsanitized TSIG key (`nskey`). The `nskey` variable is passed directly into a formatted string that is sent to the `nsupdate` command's standard input. A user could inject newlines to execute arbitrary nsupdate commands (like deleting zones).
**Learning:** Even internal parameters that are seemingly formatted safely into a tool's stdin can lead to command/tool injection if control characters (like newlines) aren't properly escaped or rejected.
**Prevention:** Always validate and sanitize inputs that are interpolated into shell commands or tools' standard input streams. Rejecting inputs with control characters (like `\n` or `\r`) is a robust way to prevent injection when only a simple string is expected.
