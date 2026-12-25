# Large File Auditor

Fails a workflow when a file above a size limit is anywhere in the history of a
repository, also when a later commit deleted it. The report names the blob, the
paths it had, and its size. It does not search for the commits;
`git log --all --find-object=<blob>` lists those that added or removed a blob.

## Action

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0 # audit the whole history
- uses: HaoZeke/large-file-auditor@v0.2.0
  with:
    file-size-threshold: 1M
    git-filter-repo-version: 2.47.0
```

A large file that has to stay in the history goes into
`.github/large-blobs.txt`, one on a line: the SHA of its blob from the report,
and after it any text, such as the path. The action skips these blobs and no
others, so a new version of the same file still fails. The input `known-blobs`
names another file.

The action runs [git-filter-repo](https://github.com/newren/git-filter-repo) at
exactly the release in `git-filter-repo-version`. It uses the copy on `PATH`
when that copy is the requested release. Otherwise it installs the release from
PyPI into a temporary directory, which needs Python 3 with pip, and refuses a
download whose SHA-256 digest is not the one recorded in
[`src/filter-repo.ts`](src/filter-repo.ts). A version that is not recorded there
makes the action fail with the list of those that are. The output
`git-filter-repo-version` holds the release that ran.

## References

- [hywax/github-action-template](https://github.com/hywax/github-action-template/generate).

## Usage

```shell
git clone https://github.com/HaoZeke/large-file-auditor.git
cd large-file-auditor
pnpm install
```

The template contains the following scripts:

- `build` - Build for production
- `release` - Test, build, write the changelog, tag and push
- `lint` - Checks your code for any linting errors
- `test` - Run all tests; they install git-filter-repo from PyPI, so they need Python 3 with pip and network access
- `test:watch` - Run all tests with watch mode
- `test:coverage` - Run all tests with code coverage report
- `typecheck` - Run TypeScript type checking
- `prepare` - Script for setting up husky hooks

## License

[MIT](LICENSE.md).
