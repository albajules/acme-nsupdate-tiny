## 2024-05-24 - [nsupdate Command Injection]
**Vulnerability:** The script blindly appends the `nskey` to a multi-line payload passed to `nsupdate` without validation. Newline (`\n`) and carriage return (`\r`) characters injected into the `nskey` will cause `nsupdate` to parse and execute arbitrary DNS updates or commands.
**Learning:** System binaries that read structured text input over stdin (like `nsupdate`) are highly susceptible to injection if attacker-controlled parameters are interpolated without sanitization. Passing user input into text protocols running over STDIN commands is an injection sink.
**Prevention:** Strictly validate or reject `\n` and `\r` characters in all parameters eventually concatenated into payloads fed to `nsupdate` or similar REPL-like tools.
