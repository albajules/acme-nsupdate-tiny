## 2024-06-11 - Command Injection in nsupdate via TSIG key
**Vulnerability:** The `nskey` (TSIG key) is concatenated directly into the stdin of the `nsupdate` subprocess without sanitizing newline characters.
**Learning:** A newline in `nskey` allows an attacker to inject arbitrary `nsupdate` commands, potentially altering unauthorized DNS records.
**Prevention:** Always validate and sanitize inputs that are passed into command payloads, even when avoiding `shell=True`. Reject any input containing `\n` or `\r`.
