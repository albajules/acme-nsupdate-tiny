## 2024-05-24 - Command Injection in nsupdate via tsig-key
**Vulnerability:** The `nsupdate` command allows command injection because the `--tsig-key` parameter (passed as `nskey` to `sign()` and then to `_nsupdate()`) is concatenated directly into the shell string without sanitization. An attacker can inject arbitrary nsupdate commands using `\n` or `\r`.
**Learning:** Shell commands generated through string concatenation, especially for stdin input involving user-supplied strings, are susceptible to injection attacks if newlines or other command delimiters are not filtered.
**Prevention:** Always validate user input to ensure it does not contain newlines or carriage returns when passing it as a single element in a multiline command payload via stdin.
