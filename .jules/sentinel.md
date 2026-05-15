## 2024-05-15 - [TSIG Key Command Injection]
**Vulnerability:** The `nskey` parameter in `acme_nsupdate_tiny.py` was directly interpolated into the `nsupdate` command input without validation, allowing attackers to inject arbitrary `nsupdate` commands via newlines.
**Learning:** Always validate inputs that are passed to command-line utilities, even if they are passed via `stdin`. Newlines can act as command delimiters in tools like `nsupdate`.
**Prevention:** Reject newlines (`\n`) and carriage returns (`\r`) in inputs intended to be single-line configuration values (like TSIG keys).
