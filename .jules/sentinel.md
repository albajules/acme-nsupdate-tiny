## 2024-05-24 - Command Injection via nsupdate TSIG key
**Vulnerability:** The nskey parameter passed to the nsupdate command was not validated, allowing arbitrary command injection via newlines.
**Learning:** Always sanitize inputs that are passed directly to subprocess stdin, especially when the subprocess expects newline-delimited commands.
**Prevention:** Validate that input strings do not contain newline (\n) or carriage return (\r) characters before passing them to subprocesses expecting structured line-by-line input.