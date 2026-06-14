## 2024-06-14 - Prevent nsupdate command injection via stdin
**Vulnerability:** The nsupdate TSIG key was being passed directly into the stdin of the nsupdate subprocess without sanitization, allowing command injection via newline characters.
**Learning:** Passing user input into the stdin of interactive CLI tools like nsupdate requires strict sanitization of control characters like newlines, as they can act as command delimiters.
**Prevention:** Strictly validate and reject newlines or carriage returns in any user input that will be sent via stdin to command-line utilities.
