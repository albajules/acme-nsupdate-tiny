## 2024-03-07 - [Command Injection via TSIG key]
**Vulnerability:** The `nskey` parameter (TSIG key) was passed to the `nsupdate` command's standard input without validation. An attacker could provide an `nskey` containing newline characters to inject arbitrary commands into the `nsupdate` prompt.
**Learning:** Passing unsanitized input to another command's stdin can lead to command injection even if `subprocess.Popen` is called securely (i.e. with a list of arguments and `shell=False`).
**Prevention:** Validate input strings strictly against newlines before passing them to the stdin of a tool that uses line-based commands (like `nsupdate`).
