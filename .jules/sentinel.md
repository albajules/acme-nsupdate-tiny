## 2024-03-25 - Command Injection in nsupdate Wrapper
**Vulnerability:** The script wrapped the `nsupdate` command and passed the `nskey` TSIG key via standard input without sanitization. An attacker supplying a key containing newline characters could inject arbitrary `nsupdate` commands.
**Learning:** Even when not using shell execution directly, piping unsanitized user input containing command separators (like newlines for `nsupdate`'s interactive mode) to subprocesses can lead to command injection.
**Prevention:** Always sanitize input going into subprocesses, even via `stdin`. In this case, strictly validating that the `nskey` does not contain `\n` or `\r` prevents the injection.
