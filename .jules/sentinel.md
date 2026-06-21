## 2024-06-21 - Command Injection via Stdin
**Vulnerability:** Command injection when passing unsanitized user input via `stdin` to interactive tools (like `nsupdate`).
**Learning:** Even when `shell=False` is used, feeding unsanitized input to subprocesses via `communicate()` can allow command execution if the tool itself evaluates the input as commands.
**Prevention:** Always validate and sanitize input, especially rejecting newline (`\n`) and carriage return (`\r`) characters, before passing it to interactive tools.
