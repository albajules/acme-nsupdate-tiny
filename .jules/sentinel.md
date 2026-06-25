## 2024-06-25 - Command Injection via stdin without shell=True
**Vulnerability:** Unsanitized user input passed via `stdin` to interactive subprocesses (like `nsupdate`) allows arbitrary command injection, even when `shell=True` is not used.
**Learning:** Passing unsanitized user input via `stdin` to interactive tools or subprocesses (e.g., using `subprocess.Popen.communicate(data)`) can lead to command injection even when `shell=True` is not used. Always validate and sanitize such input, especially rejecting newline and carriage return characters.
**Prevention:** Strictly validate inputs that will be written to interactive shell inputs. Reject control characters like `\n` and `\r` using explicit checks in Python.
