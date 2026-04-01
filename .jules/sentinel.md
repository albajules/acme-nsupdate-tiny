## 2024-05-28 - Command Injection in nsupdate TSIG key
**Vulnerability:** The script takes the TSIG key (`nskey`) via CLI and concatenates it directly with the string representation of an `nsupdate` command, separated by newlines, and sends it to the `nsupdate` process via `stdin`. If the TSIG key contains newline or carriage return characters, it can inject arbitrary `nsupdate` commands (e.g., deleting zones or updating arbitrary records).
**Learning:** Always validate inputs that are concatenated and sent to shell tools, even if the tools are fed through standard input or the inputs are seemingly "safe" configurations like TSIG keys.
**Prevention:** Strictly reject newline (`\n`) and carriage return (`\r`) characters in the TSIG key validation to prevent command injection.
