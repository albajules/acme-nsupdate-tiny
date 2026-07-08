## 2024-05-24 - Command Injection via stdin in nsupdate
**Vulnerability:** The script passes the TSIG key (`nskey`) directly to `nsupdate`'s stdin without sanitization. An attacker could inject newlines and carriage returns to execute arbitrary `nsupdate` commands.
**Learning:** Even without `shell=True`, passing unsanitized user input to interactive tools via `stdin` can lead to command injection.
**Prevention:** Validate and sanitize such input, strictly rejecting newline and carriage return characters before passing it to subprocesses.
