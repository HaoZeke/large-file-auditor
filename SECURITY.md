# Security Policy

## Reporting a vulnerability

Email the maintainer at [rgoswami@ieee.org](mailto:rgoswami@ieee.org) with a
description, a reproducer, the affected tag, and the expected impact. Do not
open a public issue for security matters.

There is no bug bounty.

## Supported versions

Security fixes land on `main` and ship in the next `vX.Y.Z` tag. Older tags
receive best-effort attention; upgrade to the latest one.

## Scope

In scope: the code in `src/` and its bundle in `dist/`, which run in the
workflows of other repositories, and the digests in `src/filter-repo.ts` that
decide which download is installed.

Out of scope: defects of git-filter-repo itself.
