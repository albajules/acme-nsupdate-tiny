## 2024-05-24 - [Command Injection via TSIG Key]
**Vulnerability:** The `acme_nsupdate_tiny.py` script accepted raw strings for the TSIG key without validating them. Since this key is passed directly to `nsupdate`'s stdin where newlines separate commands, an attacker controlling the key could inject arbitrary DNS update commands.
**Learning:** Even simple scripts interacting with subprocesses via stdin must treat all inputs as potentially malicious command streams.
**Prevention:** Validate all inputs passed to subprocesses. For line-based protocols like `nsupdate`, explicitly reject newlines in arguments that shouldn't contain them. Additionally, favor passing secrets via files rather than command-line arguments to avoid exposure in process lists.
