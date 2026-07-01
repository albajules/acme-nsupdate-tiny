## 2024-05-18 - nsupdate Command Injection via TSIG Key
**Vulnerability:** Command injection via stdin to nsupdate tool.
**Learning:** Passing unsanitized user input via `stdin` to interactive tools or subprocesses (e.g., using `subprocess.Popen.communicate(data)`) can lead to command injection even when `shell=True` is not used.
**Prevention:** Always validate and sanitize such input, especially rejecting newline and carriage return characters.
