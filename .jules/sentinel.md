## 2026-05-21 - [Command Injection]
**Vulnerability:** Command injection vulnerability via `nskey` due to unsanitized input concatenated in a shell execution (`nsupdate`).
**Learning:** Even though `nsupdate` handles DNS, providing an interactive command feed opens paths for injection if newline characters are allowed in the key.
**Prevention:** Strictly reject newline (`\n`) and carriage return (`\r`) characters from `nskey` prior to string format execution.