## 2024-05-18 - TSIG Key Newline Injection in nsupdate

**Vulnerability:** The script previously allowed newline characters in the `nskey` variable, which was passed directly to the `nsupdate` binary's standard input. This allowed attackers to inject arbitrary `nsupdate` commands via the TSIG key parameter.
**Learning:** Even when inputs are not passed as command-line arguments but instead as standard input to a subprocess, they can still be a vector for command injection if the subprocess interprets specific characters (like newlines) as command delimiters.
**Prevention:** Strictly validate all inputs passed to subprocesses, even via standard input. Reject known control characters like newlines (`\n`) and carriage returns (`\r`) in parameters that shouldn't contain them.
