## 2024-05-24 - [nsupdate Command Injection via TSIG Key]
**Vulnerability:** The TSIG key (`nskey`) passed to `_nsupdate` was not validated for newlines, allowing an attacker to inject arbitrary DNS update commands into the `nsupdate` payload.
**Learning:** Even though the input is passed via standard input (stdin) rather than shell arguments, injecting newlines can still lead to command injection within the context of the interactive application (nsupdate).
**Prevention:** Strictly validate input strings used in command payloads to ensure they do not contain control characters like newlines (`\n` or `\r`).
