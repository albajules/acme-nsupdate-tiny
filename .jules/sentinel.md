## 2024-05-20 - Command Injection via Stdin in Subprocesses
**Vulnerability:** Passing unsanitized user input (like TSIG keys) to interactive tools (nsupdate) via stdin using `subprocess.Popen.communicate()` can lead to command injection even when `shell=True` is not used.
**Learning:** Subprocesses that parse complex input from stdin might execute injected newline-delimited commands.
**Prevention:** Always validate and sanitize user input intended for stdin, explicitly rejecting newline (`\n`) and carriage return (`\r`) characters.
