# Security Policy

**No version of QGenesis Crypto is approved for production use.** Use
only public test vectors and synthetic data. Keep private keys, secret
seeds, credentials, real transactions, and production traffic out of the
library and its examples.

## Reporting a vulnerability

**Keep vulnerability details private.** If GitHub shows **Report a
vulnerability** on the [Security tab](https://github.com/chongliujia/qgenesis-crypto/security),
use that form.

If the button is unavailable, [request a private contact](https://github.com/chongliujia/qgenesis-crypto/issues/new?title=Private%20security%20contact%20request&body=How%20can%20I%20contact%20the%20maintainer%20privately%20about%20a%20security%20concern%3F).
This opens a **public issue**. Post only the contact request. Wait for a
private channel before sharing technical details or attachments.

### What to include in a private report

- The full commit ID from `git rev-parse HEAD` and any relevant local changes.
- The operating system, architecture, and Rust version.
- The expected behavior, observed behavior, and potential impact.
- Minimal steps to reproduce the issue with synthetic inputs or public
  test vectors.

Remove secrets, personal data, and sensitive logs even from private reports.
Please coordinate disclosure with the maintainer before publishing details.

## Supported versions

Please report findings against the `main` branch. There are no supported
releases or security backport branches.

## Security boundaries

The project has no stable public API, independent security approval,
certification, or constant-time guarantee. Passing functional tests does
not authorize a release. Secret-handling designs require independent review
before implementation.

See the [engineering threat model and release requirements](docs/threat-model.md)
for the assumptions, controls, and evidence behind these limits.
