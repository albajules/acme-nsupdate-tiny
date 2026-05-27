## 2024-05-24 - nsupdate Command Injection via TSIG Key
**Vulnerability:** The script allowed arbitrary newline characters `\n` in the `nsupdate` TSIG key. This allows an attacker to inject arbitrary nsupdate commands.
**Learning:** `nsupdate` accepts commands line-by-line via stdin. Concatenating user input (like a TSIG key) directly into a string that is then fed to `nsupdate` allows command injection if the input can contain newlines.
**Prevention:** Strictly validate input meant to be interpolated into line-based text formats. Reject input containing `\n` or `\r` early.
