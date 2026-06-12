## 2024-05-24 - Prevent nsupdate command injection
**Vulnerability:** The script takes the TSIG key as input and directly interpolates it into the standard input passed to `nsupdate`. If the key contains newline characters, it can inject arbitrary DNS commands.
**Learning:** Even when using standard subprocesses, generating standard input dynamically from untrusted strings can lead to injection vulnerabilities if special characters (like newlines) are not sanitized or rejected.
**Prevention:** Always validate and restrict the character set of inputs that will be injected into command streams, especially rejecting newlines where single lines are expected.
