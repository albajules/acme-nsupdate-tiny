## 2024-05-25 - TSIG Key Command Injection in nsupdate

**Vulnerability:** The script allowed arbitrary command injection into the `nsupdate` subprocess if a user-supplied TSIG key (`nskey`) contained newline (`\n`) or carriage return (`\r`) characters. Because `nsupdate` reads commands line by line from stdin, appending malicious commands to the key parameter via newlines executes them directly in the `nsupdate` context.
**Learning:** Even parameters that don't execute full shell binaries (like TSIG keys) can lead to command injection when piped or passed into specific contexts (like `nsupdate` stdin) that parse inputs iteratively.
**Prevention:** Strictly validate inputs passed into CLI tools via stdin. In this case, ensure newline (`\n`) and carriage return (`\r`) characters are explicitly rejected from variables destined for `nsupdate` inputs that are not meant to contain commands.
