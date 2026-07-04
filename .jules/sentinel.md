## 2024-05-15 - Command Injection via stdin
**Vulnerability:** The script passes the unsanitized `nskey` parameter to `nsupdate` via stdin, which can allow an attacker to inject arbitrary commands to `nsupdate` using newline characters.
**Learning:** Passing unsanitized user input via `stdin` to interactive tools or subprocesses can lead to command injection even when `shell=True` is not used.
**Prevention:** Always validate and sanitize such input, especially rejecting newline (`\n`) and carriage return (`\r`) characters before passing them to subprocesses via stdin.
