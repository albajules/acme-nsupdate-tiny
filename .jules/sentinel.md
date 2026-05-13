## 2024-05-13 - [Command Injection via TSIG Key]
**Vulnerability:** The `nskey` parameter in `acme_nsupdate_tiny.py` was directly interpolated into the `nsupdate` command sequence without validating for newline (`\n`) or carriage return (`\r`) characters, enabling command injection within the `nsupdate` utility process.
**Learning:** Utilities that accept commands via `stdin` interpolation (like `nsupdate`) must strictly validate dynamically provided input for control characters.
**Prevention:** Implement strict input validation or sanitization rejecting newlines (`\n`, `\r`) for all external input parameters prior to concatenating them into `stdin` command streams.
