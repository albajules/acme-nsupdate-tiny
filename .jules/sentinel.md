## 2024-05-04 - Command Injection via nsupdate TSIG key
**Vulnerability:** The `nskey` parameter in the `sign` function was directly concatenated and passed to the `nsupdate` command without input validation. A malicious user could provide a key with newline characters to inject arbitrary commands into the `nsupdate` standard input.
**Learning:** Command injection vulnerabilities can occur not just in shell command arguments, but also in data passed via standard input if the underlying tool (like `nsupdate`) interprets that input as commands.
**Prevention:** Strictly validate inputs that are passed to external commands, even via stdin. For `nskey`, explicit rejection of newline (`\n`) and carriage return (`\r`) characters prevents injecting multiple commands into `nsupdate`.
