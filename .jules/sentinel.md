## 2024-05-24 - Command Injection in Interactive Subprocess Stdin
**Vulnerability:** Unsanitized user input (`nskey`) passed via `stdin` to an interactive subprocess (`nsupdate`) allowed arbitrary command injection using newline characters.
**Learning:** Even when `shell=False` is used, passing unsanitized input to the `stdin` of interactive tools can lead to command injection if the tool interprets newlines as command delimiters.
**Prevention:** Always validate and sanitize user input passed to `stdin` of interactive subprocesses, explicitly rejecting command delimiter characters such as newlines (`\n`) and carriage returns (`\r`).
