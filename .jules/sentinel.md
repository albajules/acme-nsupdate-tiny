## 2026-05-26 - Command Injection via nsupdate TSIG key
**Vulnerability:** Command injection vulnerability due to unsanitized newline and carriage return characters in the TSIG key passed to nsupdate.
**Learning:** Subprocess interactions using `stdin=subprocess.PIPE` that expect single-line inputs can be exploited if newline characters are introduced, allowing an attacker to inject subsequent commands into the subprocess.
**Prevention:** Strictly reject newline (`\n`) and carriage return (`\r`) characters in inputs that are passed to subprocesses in contexts where commands are separated by newlines, such as nsupdate.
