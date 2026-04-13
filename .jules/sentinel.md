## 2024-04-13 - TSIG Key Command Injection via nsupdate
**Vulnerability:** Command injection vulnerability in `acme_nsupdate_tiny.py` where the TSIG key (`nskey` parameter) is passed to the `nsupdate` subprocess without sanitizing newline characters.
**Learning:** Because `nsupdate` processes instructions sequentially separated by newlines, passing an unescaped newline within a key string can inadvertently allow arbitrary subsequent commands to be injected and executed by `nsupdate`.
**Prevention:** Strictly validate inputs passed to interactive subprocess commands to reject newline (`\n`) and carriage return (`\r`) characters.
