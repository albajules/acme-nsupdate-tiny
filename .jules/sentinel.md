## 2024-05-24 - [Command Line Secret Exposure in Tiny Scripts]
**Vulnerability:** The script accepted the TSIG key as a command-line argument (`--tsig-key`), exposing it to other users on the system via process listing (`ps`).
**Learning:** Single-file scripts ("tiny" utilities) often prioritize simplicity and line count over security best practices like secret management. The constraint of keeping the file under 100 lines makes it challenging to add robust argument parsing and validation.
**Prevention:** Allow secrets to be passed via file paths or environment variables. When refactoring for testability or security, carefully manage imports and code structure to respect size constraints while ensuring safety (e.g., using `main(argv)` pattern).
