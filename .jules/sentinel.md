## 2024-05-18 - Command Injection in nsupdate payload
**Vulnerability:** The `nsupdate` TSIG key parameter (`nskey`) was directly interpolated into the command payload without sanitization. By supplying newline characters (`\n` or `\r`), an attacker could inject arbitrary commands into the `nsupdate` execution stream.
**Learning:** Shell command wrappers that accept complex strings and generate payload instructions via stdin must stringently validate input to ensure special control characters (like newlines) do not change the payload structure or inject unexpected commands.
**Prevention:** Strictly validate external input passed to shell utilities (e.g., rejecting strings containing `\n` or `\r`) before interpolating them into command payloads.
