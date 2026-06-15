## 2024-05-23 - [Prevent Command Injection in nsupdate via TSIG key]
**Vulnerability:** The TSIG key (`nskey`) parameter was concatenated into the `nsupdate` stdin payload without validating for newline characters, allowing command injection into `nsupdate`.
**Learning:** Even when using `subprocess.Popen` securely with `stdin=subprocess.PIPE` instead of `shell=True`, unsanitized input injected into the piped input can lead to command injection if the receiving application processes it as commands separated by newlines.
**Prevention:** Strictly validate inputs that are concatenated into protocol streams or piped tool inputs to ensure they do not contain command-separating characters like newlines (`\n`) or carriage returns (`\r`).
