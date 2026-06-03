## 2026-06-03 - Command Injection in nsupdate via tsig-key
**Vulnerability:** The `nsupdate` function accepts commands and appends `nskey` directly, which allows command injection if `nskey` contains newline or carriage return characters.
**Learning:** External user input mapped to a shell command (via `subprocess.Popen`) without strict sanitization creates severe command injection vectors. `nskey` can contain line breaks allowing attackers to write arbitrary DNS records or update existing ones beyond the target validation scope.
**Prevention:** Always sanitize input passed to command-line interfaces. In this case, strictly reject any `\n` or `\r` characters in the TSIG key using a Regex pattern check.
