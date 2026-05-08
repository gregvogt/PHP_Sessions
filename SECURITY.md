# Security Policy

## Supported Versions

Only the latest commit on `master` receives security fixes. There are no versioned release branches at this time.

| Branch  | Supported |
|---------|-----------|
| master  | Yes       |
| any backup / `.bk` file | No |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report security issues by emailing **me@gregvogt.net** with:

- A description of the vulnerability and its potential impact
- Steps to reproduce or a minimal proof-of-concept
- Any suggested mitigations you have in mind

You should receive an acknowledgement within **48 hours** and a more detailed response within **7 days**. If you have not heard back after 7 days, follow up via the same address.

## Disclosure Policy

- Security issues will be fixed as quickly as possible.
- A fix will be committed to `master` before any public disclosure.
- Credit will be given to the reporter in the commit message unless anonymity is requested.
- There is no formal CVE process at this time for this project.

## Scope

Issues in scope include but are not limited to:

- Session fixation or hijacking
- Authentication/CSRF bypass
- Cryptographic weaknesses in the encryption or key derivation path
- SQL injection via crafted option values
- Arbitrary filesystem read/write via path traversal

Out of scope:

- Vulnerabilities in the host application that misuses the API (e.g., storing raw user input directly in `$_SESSION` without sanitization)
- Issues that require `APP_SECRET` to already be compromised
- Denial-of-service through deliberate high-volume legitimate requests

## AI-Generated Code

AI tools contributed to this codebase. All output was reviewed and verified by a human before commit, with particular attention to cryptographic operations, key derivation, and session validation paths.

If you are reporting a vulnerability: report it through the normal channel regardless of whether you believe the origin was AI-generated code. Origin is not relevant to how it will be handled.

If you are contributing security-related changes and used AI assistance: the verification burden is yours, not the reviewer's. AI tools produce code that appears cryptographically sound and is not. Review the actual operations, not just the surrounding structure. A confident answer from a model is not inherently a correct one.
