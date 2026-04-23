## 2024-05-18 - nsupdate Command Injection
**Vulnerability:** The script passes user-controlled strings (nskey) directly to the shell invocation of nsupdate without filtering newlines.
**Learning:** Command line utilities that accept multiline input or interactive sessions (like nsupdate with send/update commands) can be susceptible to command injection if newlines aren't sanitized in parameters injected into the session script.
**Prevention:** Always validate parameters that are passed into shell command inputs, explicitly rejecting control characters like `\n` or `\r`.
