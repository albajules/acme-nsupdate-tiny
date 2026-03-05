## 2024-05-20 - Command Injection via nsupdate input
**Vulnerability:** Command injection vulnerability in `nsupdate` key parameter parsing. The TSIG key (`nskey`) is passed to `nsupdate` via stdin without proper validation, allowing malicious commands to be injected if the key contains newline characters.
**Learning:** External tools expecting configuration via stdin can still be vulnerable to command injection if input is not sanitized or strictly validated against expected characters (e.g. no newlines).
**Prevention:** Strictly validate input strings that will be passed via standard input to external tools. Ensure they do not contain control characters or structural separators like newlines (`\n`) before executing the subprocess.
