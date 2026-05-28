## 2024-05-28 - [CRITICAL] Prevent Command Injection via TSIG Key
**Vulnerability:** Unsanitized TSIG key passed directly to `nsupdate` command allows command injection if it contains newline characters.
**Learning:** In bash/shell wrapping logic using `subprocess` with input data that acts as a script (like `nsupdate` commands), all injected variables must be strictly validated against newlines and control characters.
**Prevention:** Strictly validate external input for line breaks (`\n`, `\r`) before appending it to command strings, or use proper configuration file handling instead of string concatenation.
