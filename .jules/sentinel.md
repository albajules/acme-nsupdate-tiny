## 2024-05-23 - Prevent nsupdate command injection via TSIG key
**Vulnerability:** The script takes the TSIG key (`nskey`) directly from user input and concatenates it with commands sent to `nsupdate`. This allowed command injection if a newline character (`\n`) or carriage return (`\r`) was present in the TSIG key.
**Learning:** Always validate and sanitize inputs that are used in subprocess commands, even if they seem like simple configuration values.
**Prevention:** Add input validation to explicitly reject `\n` and `\r` characters in the `nskey` before passing it to the `nsupdate` function.
