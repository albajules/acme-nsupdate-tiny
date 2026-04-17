## 2024-05-15 - nsupdate command injection
**Vulnerability:** Unsanitized TSIG key passed to nsupdate via stdin. If an attacker controls the `nskey` variable, they could inject arbitrary commands like `\nupdate delete ...`.
**Learning:** Command line utilities that accept multiline input on stdin (like `nsupdate`) can be vulnerable to command injection if input contains unexpected newlines (`\n`) or carriage returns (`\r`).
**Prevention:** Always validate and sanitize all user input before passing it to subprocesses, even if it's via stdin. Reject input with `\n` or `\r` unless specifically expected and handled securely.
