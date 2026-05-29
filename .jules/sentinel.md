## 2024-05-29 - Command injection in nsupdate
**Vulnerability:** Unsanitized user input (`nskey`) passed to a shell command (`nsupdate`) via `_cmd` allowing command injection.
**Learning:** Shell commands constructed by concatenating user inputs without sanitization are susceptible to command injection via newline or other control characters.
**Prevention:** Strictly validate user inputs by checking for and rejecting invalid control characters (such as `\n` and `\r`) before passing them to subprocesses.
