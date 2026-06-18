## 2024-05-15 - [CRITICAL] Command Injection in nsupdate TSIG key
**Vulnerability:** The script takes the TSIG key (`nskey`) directly from the user and inserts it into a string passed to `nsupdate` via stdin. By passing newlines in the `nskey`, an attacker can inject arbitrary commands into the `nsupdate` interactive session.
**Learning:** Command injection can occur not just in the argument list, but also in the stdin data passed to interactive tools (like `nsupdate`).
**Prevention:** Always validate and sanitize user input before interpolating it into data that will be interpreted as commands by external tools, especially rejecting newline characters.
