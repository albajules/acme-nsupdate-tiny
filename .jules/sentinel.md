## 2024-05-24 - [Command Injection & Secrets Leak in acme-nsupdate-tiny]
**Vulnerability:** The script previously accepted the TSIG key via command-line arguments without verifying or stripping newline characters before passing them to `nsupdate`'s standard input. Also, secrets passed via CLI arguments are visible to all users via process listings (e.g., `ps`).
**Learning:** Hardcoded commands passing variables to subshells or interactive shells via stdin can be exploited via command injection using newline characters. Exposing secrets via CLI arguments exposes them in system process lists.
**Prevention:**
1. Avoid taking secrets via CLI arguments. Instead, load them from a file or environment variables.
2. Specifically validate strings going into `nsupdate` stdin or subprocess inputs by strictly verifying and removing newline characters to prevent breaking out of intended commands.