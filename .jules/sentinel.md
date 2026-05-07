## 2024-05-24 - Command Injection in nsupdate via stdin
**Vulnerability:** Newline characters in `nskey` allow command injection into `nsupdate` stdin because the key is directly concatenated into the command string.
**Learning:** Data passed via `stdin` to a command line utility is still subject to injection if the input uses newlines to separate commands.
**Prevention:** Validate input to strictly reject `\n` and `\r` when the input is embedded in multiline stdin payloads.
