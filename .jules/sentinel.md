## 2024-05-23 - Command Injection via TSIG Key
**Vulnerability:** The script allowed passing TSIG keys directly as command-line arguments, which exposes them in process listings. Additionally, it did not sanitize the key input, allowing command injection via newlines in `nsupdate` input.
**Learning:** Even "tiny" scripts must prioritize secure input handling. String concatenation for command input is dangerous without strict validation.
**Prevention:** Always use file-based secret passing. Always validate inputs that are used in subprocess commands, especially those constructed via string concatenation.
