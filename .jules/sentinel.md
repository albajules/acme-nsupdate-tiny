## 2024-05-24 - nsupdate Command Injection
**Vulnerability:** The `_nsupdate` wrapper in `acme_nsupdate_tiny.py` executes shell commands by writing to the `nsupdate` stdin. A TSIG key parameter (`nskey`) passed into the `sign` function was concatenated directly with commands and newlines, allowing command injection if the key contained a newline (`\n`) or carriage return (`\r`) character.
**Learning:** Shell command wrappers that use newlines as delimiters must strictly validate user input to reject those delimiters.
**Prevention:** Always validate external configuration inputs (such as keys from CLI arguments) against expected formats. Explicitly reject newlines/carriage returns before string concatenation in command wrappers.
