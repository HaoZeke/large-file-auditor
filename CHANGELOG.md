# Changelog


## v0.3.0 (2026-12-25)

### Features

- A repository can name the large files that have to stay in its history. The
  file `.github/large-blobs.txt` lists them by the SHA of their blob, one on a
  line, and the action skips these and no others. The input `known-blobs` names
  another file.


## v0.2.0 (2026-12-22)

### Features

- The action runs exactly the release named in `git-filter-repo-version`.
  Before, the input was ignored, and the action ran the git-filter-repo on
  `PATH` or the newest one on PyPI. It now installs the release from PyPI into
  a temporary directory and refuses a download with another SHA-256 digest.
- A version that the action does not know stops it with the list of those it
  does, which are the releases from 2.24.0 to 2.47.0. Such an input used to
  pass unnoticed, so a workflow that sets `latest` has to name a release now.
- The new output `git-filter-repo-version` holds the release that ran.

### Fixes

- The installation works where the system Python is externally managed, as on
  Ubuntu 24.04 and newer.
- The action declares Node 24. GitHub removed Node 20 from its runners on
  23 September 2026.

### Documentation

- The README and the description of the action no longer promise the offending
  commit. The report names the blob, its paths and its size.


## v0.1.0 (2025-05-27)

- First tagged release.


## v0.0.1


### 🩹 Fixes

- Remove duplicate runs ([7dbc298](https://github.com/HaoZeke/large-file-auditor/commit/7dbc298))
- Handle cleanup only once ([350d17d](https://github.com/HaoZeke/large-file-auditor/commit/350d17d))

### 🏡 Chore

- Initialize post template ([27326ce](https://github.com/HaoZeke/large-file-auditor/commit/27326ce))
- Update lints ([7a849b5](https://github.com/HaoZeke/large-file-auditor/commit/7a849b5))
- Rework ([a92da95](https://github.com/HaoZeke/large-file-auditor/commit/a92da95))
- Remove additional empty comments ([c893cfc](https://github.com/HaoZeke/large-file-auditor/commit/c893cfc))
- Just be more useful ([083313d](https://github.com/HaoZeke/large-file-auditor/commit/083313d))
- Release and rebuild ([0d84a77](https://github.com/HaoZeke/large-file-auditor/commit/0d84a77))

### ✅ Tests

- Setup some basic examples ([5498762](https://github.com/HaoZeke/large-file-auditor/commit/5498762))

### 🤖 CI

- Fixup for first pass ([19169c3](https://github.com/HaoZeke/large-file-auditor/commit/19169c3))

### ❤️ Contributors

- Rohit Goswami ([@HaoZeke](https://github.com/HaoZeke))

