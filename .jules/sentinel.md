## 2024-05-24 - [Command Injection via stdin]
**Vulnerability:** Passing unsanitized user input via `stdin` to interactive tools (like `nsupdate`) can lead to command injection even when `shell=True` is not used.
**Learning:** Subprocesses reading from `stdin` (like `nsupdate` using `communicate()`) process the input stream directly; newlines act as command separators allowing arbitrary command execution within the tool context.
**Prevention:** Always validate and sanitize inputs passed to `stdin`, specifically rejecting control characters like `\n` and `\r`.
