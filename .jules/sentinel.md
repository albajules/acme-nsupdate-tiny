## 2024-05-15 - Command Injection via nsupdate

**Vulnerability:** The `nskey` parameter in `acme_nsupdate_tiny.py` was being directly appended to the `nsupdate` command string without any sanitization or validation, allowing for arbitrary DNS command injection via newline characters.
**Learning:** Even parameters that seem benign or are expected to be used directly in shell commands can be vectors for injection if they contain special characters like newlines that alter the structure of the command being constructed.
**Prevention:** Always validate and sanitize inputs that are used to construct shell commands or scripts, specifically rejecting control characters like newlines (`\n`, `\r`) unless explicitly required and safely handled.
