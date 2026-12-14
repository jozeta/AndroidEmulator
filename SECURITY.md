# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

If this project is hosted on GitHub, report it privately through the repository's **Security** tab
→ **Report a vulnerability**. Include what you found, how to reproduce it, and the impact you expect.

This is a personal project maintained in spare time. You can expect an acknowledgement within a
week, and fixes as soon as practical.

## Supported versions

Only the latest version on the `main` branch receives security fixes.

## Threat model

### Assets

Whatever this project stores or produces.

### Untrusted input

Everything it reads from outside: files, arguments, network.

### Trust boundaries

Outside input → the project's own code.

### Top risks

Untrusted input handled as trusted: validate it where it comes in.
