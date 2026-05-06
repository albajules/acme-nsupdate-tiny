## 2024-05-06 - nsupdate Command Injection via TSIG Key
**Vulnerability:** The TSIG key (nskey) passed to `nsupdate` was not validated for newline characters, allowing injection of arbitrary `nsupdate` commands via standard input.
**Learning:** Command injection can occur not just via shell arguments, but also via standard input to sub-processes if user input contains control characters like newlines that act as command delimiters.
**Prevention:** Validate and sanitize all external input passed to sub-processes, strictly rejecting newlines (`\n`, `\r`) when input is embedded in protocol/command streams.
