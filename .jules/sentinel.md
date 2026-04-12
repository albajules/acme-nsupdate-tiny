## 2024-05-18 - [Command Injection via TSIG Key]
**Vulnerability:** Command injection vulnerability in the `_nsupdate` function where the `nskey` (TSIG key) is appended to a string executed via subprocess without sanitizing newline (`\n`) characters.
**Learning:** `subprocess.Popen` with unsanitized arguments passed as formatted strings into commands that interpret inputs line by line (like `nsupdate` taking commands from `stdin`) can lead to arbitrary code execution or arbitrary command execution if an attacker can insert a newline.
**Prevention:** Strictly reject newline (`\n`) and carriage return (`\r`) characters in parameters passed to shell commands or tools executing scripts line-by-line, such as the TSIG key validation implemented in the `sign` function.
