## 2024-05-18 - [Command Injection via nsupdate stdin]
**Vulnerability:** The script previously accepted unescaped newline and carriage return characters in the `nskey` argument. This key is used to build commands for `nsupdate` which reads from standard input. An attacker could inject arbitrary `nsupdate` commands by embedding newlines in the `nskey` argument.
**Learning:** Command injection can occur not just through command arguments but also when directly constructing stdin for child processes like `nsupdate`. Input validating data used to build standard input payloads is equally important to validating shell arguments.
**Prevention:** Strictly reject newlines (`\n`) and carriage returns (`\r`) in arguments that are used to build input streams or protocol messages.
