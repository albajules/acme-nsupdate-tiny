## 2024-05-20 - Stdin Command Injection via Newlines
**Vulnerability:** The script takes the `nskey` input and passes it via stdin to the `nsupdate` process without validating newline characters, allowing command injection into `nsupdate`.
**Learning:** Even when `shell=False` is used, command injection can still occur through `stdin` if the subprocess reads line-based commands and user input is not sanitized against newlines.
**Prevention:** Always validate and reject newline (`\n`) and carriage return (`\r`) characters in inputs that are fed into `stdin` line-by-line parsers.
