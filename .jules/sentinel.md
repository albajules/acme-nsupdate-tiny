## 2024-05-23 - [Prevent Command Injection in nsupdate]
**Vulnerability:** User-supplied TSIG keys could contain newlines, allowing injection of arbitrary commands into `nsupdate`'s standard input stream.
**Learning:** Even when passing arguments via stdin, structure-breaking characters (like newlines in line-based protocols) must be sanitized.
**Prevention:** Strictly validate that secrets/keys do not contain newlines before passing them to subprocesses.
