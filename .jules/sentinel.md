## 2024-06-24 - Command Injection via Interactive Subprocess Stdin
**Vulnerability:** Command injection in `nsupdate` via unsanitized standard input (TSIG key).
**Learning:** Passing unsanitized user input via `stdin` to interactive tools or subprocesses (e.g., using `subprocess.Popen.communicate(data)`) can lead to command injection even when `shell=True` is not used, because the subprocess itself evaluates the input as commands.
**Prevention:** Always validate and sanitize input passed to interactive subprocesses via `stdin`, especially rejecting newline (`\n`) and carriage return (`\r`) characters.
