## 2026-03-11 - Prevent nsupdate command injection
**Vulnerability:** The TSIG key (`nskey`) passed to `nsupdate` via stdin was not validated. An attacker controlling the TSIG key could inject newline (`\n`) or carriage return (`\r`) characters to execute arbitrary `nsupdate` commands.
**Learning:** Even when using `subprocess.Popen` with `shell=False`, injecting control characters (like newlines) into the stdin of an interactive command-line tool (like `nsupdate`) can lead to command injection within that tool's context.
**Prevention:** Always sanitize and validate inputs passed to interactive prompts or stdin of external commands, especially checking for command separators like newlines.
