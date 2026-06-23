## 2024-05-20 - Subprocess Stdin Command Injection
**Vulnerability:** Passing unsanitized user input via `stdin` to interactive tools or subprocesses (e.g., `nsupdate` via `subprocess.Popen.communicate(data)`) can lead to command injection even when `shell=False`.
**Learning:** Command injection is not limited to shell metacharacters; interactive programs reading from `stdin` can be exploited if input contains unescaped newlines or carriage returns, allowing the execution of arbitrary application-specific commands.
**Prevention:** Always validate and sanitize user input before passing it to subprocess `stdin`, especially explicitly rejecting newline (`\n`) and carriage return (`\r`) characters.
