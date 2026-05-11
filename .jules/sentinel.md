## 2024-06-25 - Fix nsupdate stdin command injection
**Vulnerability:** The script allowed arbitrary command injection through the `nsupdate` key parameter. It interpolated `nskey` directly into a shell command sent via `subprocess.Popen`'s `stdin` when calling `nsupdate` without checking for newline characters.
**Learning:** Even when `subprocess.Popen` is used with a list of arguments (which avoids shell injection), data sent to `stdin` can still cause command injection if the target program (like `nsupdate`) accepts newlines as command separators.
**Prevention:** Validate and strictly reject any unexpected characters, especially newlines `\n` and carriage returns `\r`, in variables that are fed to subprocess's `stdin` or used to construct commands for external binaries.
