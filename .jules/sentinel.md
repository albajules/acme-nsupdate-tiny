## 2024-05-15 - Command Injection via TSIG Key
**Vulnerability:** The script blindly concatenated the `tsig-key` argument into the `nsupdate` command input. This allowed command injection if the key contained newlines.
**Learning:** Even "tiny" scripts must validate input, especially when constructing commands for `subprocess`. The constraint of <100 lines can lead to unsafe shortcuts.
**Prevention:** Validate input for dangerous characters (like newlines) before passing to `subprocess`. Use established libraries or strict validation.
