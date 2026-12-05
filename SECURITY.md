# Security policy

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting on this repository,
under the Security tab, which opens an advisory only the maintainers can read:

<https://github.com/TimSchoenle/tessera/security/advisories/new>

Include which crates and which storage backend were involved, and the `Policy` values if they are
not the defaults. A report against `tessera-pg` and one against `tessera-memory` are different
reports: the locking that keeps a revocation ordered against a mint is different code in each.

## Supported versions

The crates are pre-1.0 and distributed as a git dependency, so there is no maintenance branch to
backport to. A fix lands on `main` and goes out in the next tag, and the remedy is to move the
`tag = "…"` in your manifest. Only the newest tag is supported.

## What a report is about

The crates issue and check session credentials, so the failures that matter are the ones that let
a credential do more than it should:

- An access token accepted after its session was ended, beyond the configured revocation lag.
- A refresh token that can be replayed without ending its session.
- A `DPoP`-bound token accepted without a valid proof from its key, or a proof accepted twice.
- A token, refresh secret or private key reaching a log, a `Debug` output or an error message.
