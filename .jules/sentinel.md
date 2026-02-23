## 2024-05-23 - Command Injection in nsupdate
**Vulnerability:** TSIG keys passed via command line could contain newlines, allowing command injection into `nsupdate`'s stdin stream.
**Learning:** Even when inputs seem like configuration parameters (keys), they can be malicious vectors if passed to shell commands via stdin without validation.
**Prevention:** Strictly validate all inputs that are passed to subprocesses, especially those influencing control flow (like newlines in line-oriented protocols). Additionally, prefer file-based secrets over command-line arguments to avoid process list exposure.
