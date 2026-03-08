## 2024-05-24 - Prevent nsupdate Command Injection
**Vulnerability:** The `nsupdate` TSIG key (`nskey`) is passed directly to the `nsupdate` command's standard input. If it contains newline characters, it allows injection of arbitrary `nsupdate` commands (command injection).
**Learning:** Even when avoiding `shell=True`, passing unsanitized input to the stdin of a command-line interpreter (like `nsupdate`) can lead to command injection within the context of that interpreter.
**Prevention:** Always validate and sanitize inputs passed to interpreters or their standard input, strictly rejecting control characters like newlines when they are not expected.
