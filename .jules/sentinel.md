## 2024-06-28 - Command Injection via Interactive Subprocess stdin
**Vulnerability:** Unsanitized user input (the TSIG key) was passed to the `stdin` of a subprocess (`nsupdate`), where newline characters were interpreted as command separators.
**Learning:** Command injection can occur even without `shell=True` when passing untrusted input via `stdin` to interactive command-line tools (like `nsupdate`, `ftp`, `sqlplus`, etc.) that use newlines as statement delimiters.
**Prevention:** Always validate and sanitize user input before passing it to subprocess `stdin`, especially rejecting newline (`\n`) and carriage return (`\r`) characters.
