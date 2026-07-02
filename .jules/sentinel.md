## 2024-07-02 - Command Injection via Stdin to Interactive Tools
**Vulnerability:** Passing unsanitized user input via `stdin` to interactive tools or subprocesses (e.g., using `subprocess.Popen.communicate(data)`) can lead to command injection even when `shell=True` is not used.
**Learning:** Interactive tools that accept line-based commands via standard input are vulnerable if the input contains unescaped newline (`\n`) or carriage return (`\r`) characters.
**Prevention:** Always validate and sanitize user input before feeding it to the standard input of interactive tools, strictly rejecting newline and carriage return characters.
