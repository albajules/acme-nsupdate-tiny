## 2025-02-24 - Prevent nsupdate command injection
**Vulnerability:** The TSIG key (`nskey`) is passed directly to the `nsupdate` stdin without validation. If an attacker controls the `nskey` parameter and includes newline or carriage return characters, they could inject arbitrary `nsupdate` commands.
**Learning:** Command injection can occur if the invoked program (like `nsupdate`) has its own command interpreter that reads from `stdin`.
**Prevention:** Always validate and sanitize inputs passed to interpreters. Specifically, reject control characters like newlines when the format doesn't expect them.
