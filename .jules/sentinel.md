# Sentinel's Journal

## 2025-02-17 - Command Injection via nsupdate TSIG Key
**Vulnerability:** The script constructs `nsupdate` commands by concatenating the TSIG key string directly into the stdin stream. If the key contains newlines, an attacker (or misconfiguration) can inject arbitrary `nsupdate` commands.
**Learning:** Even when not using `shell=True`, passing data via stdin to a command interpreter (like `nsupdate`) requires sanitation if that data controls the command structure (line breaks).
**Prevention:** Validate input to ensure no newlines are present in the key. Also, use file-based secret passing to avoid process listing exposure.

## 2025-02-17 - Secret Exposure in Process List
**Vulnerability:** The TSIG key was passed as a command-line argument, making it visible to other users on the system via `ps` or `/proc`.
**Learning:** Secrets should never be passed as command-line arguments.
**Prevention:** Support reading secrets from files and encourage users to use that method.
