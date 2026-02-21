# Sentinel Journal
## 2025-05-15 - Command Injection via TSIG Key
**Vulnerability:** Command injection in nsupdate stdin stream via newline characters in --tsig-key argument.
**Learning:** Even internal helper functions like _nsupdate that construct commands via string concatenation are vulnerable if input validation is missing at the entry point.
**Prevention:** Always validate inputs for control characters (like newlines) before using them in command construction, and prefer file-based secrets to avoid process listing exposure.
