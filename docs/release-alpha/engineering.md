# Release procedure

> **Status: NORMATIVE** · Scope: cutting an alpha release of go-frost · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Two commands cut an alpha release. Run them in this order:

1. `make changelog-assemble` writes the release section of `CHANGELOG.md` and commits it. It pushes nothing.
2. `make release-alpha` commits `VERSION`, creates the tag and pushes both. The pushed tag starts the release workflow.

The examples release `v0.4.0-alpha`.

## Inputs

Pass each input on the `make` command line, for example `make release-alpha VERSION=v0.4.0-alpha`.

| Variable | Default | Meaning |
|---|---|---|
| `VERSION` | None: you must state it | The version to release, as `vX.Y.Z-alpha`. No number has a leading zero. The commands never choose or increment it. |
| `AGENT_GIT` | The first `agent-git.sh` found on `PATH` | The path of the signing wrapper. |
| `REPO_NAME` | `go-frost` | The repository name. It is the first argument of every call to the signing wrapper. |
| `RELEASE_REMOTE` | `origin` | The git remote that receives the release. Only `make release-alpha` uses it. |

The `v` is part of the `VERSION` input and of the tag. It is not part of the `VERSION` file or of the `CHANGELOG.md` heading: both hold `0.4.0-alpha`.

### The signing wrapper

The signing wrapper is an executable that you supply. It is not part of this repository.

- The commands call it as `<wrapper> <REPO_NAME> <git arguments>`. It must run git with those arguments.
- Every commit, tag and push of a release goes through it.
- It must sign the commits and the tag. The commands pass no signing option to git and do not check the signatures.

## Changelog fragments

A pull request records its change in a new file, `changelog.d/<issue>-<slug>.md`. The file holds one or more `### ` headings with entries below them:

```markdown
### Fixed
- **`make example`** (#123) no longer fails on an empty input
```

`make changelog-assemble` builds the release section from the `[Unreleased]` section and the fragments:

- `[Unreleased]` comes first. The fragments follow in the byte order of their file names, so `10-a.md` comes before `9-a.md`.
- Entries under identical `### ` headings are merged under one heading.
- The headings are sorted: Added, Changed, Deprecated, Removed, Fixed, Security. Other headings come last.
- Text before the first `### ` heading of a file goes to the top of the release section, without a heading.
- A heading inside a fenced code block is content. It starts no section.

Follow these rules for a fragment:

- Put the file directly in `changelog.d/`. Files in subdirectories are ignored.
- Use no spaces in the file name.
- Close every fenced code block.

`changelog.d/.gitkeep` is not a fragment. It keeps the directory in git.

## Steps

1. Check out `main` and bring it up to date with the remote. The working tree must be clean, with no untracked files.

   ```sh
   git switch main
   git pull --ff-only
   git status --short
   ```

2. Choose the version.

3. Assemble the changelog:

   ```sh
   make changelog-assemble VERSION=v0.4.0-alpha
   ```

   This makes one local commit, `chore(release): assemble CHANGELOG for v0.4.0-alpha`. The commit:
   - adds the section `## [0.4.0-alpha] - <date>`, with today's date in UTC;
   - leaves an empty `## [Unreleased]` section above it;
   - deletes the fragments.

4. Read the commit, then list the commits that are not on the remote yet:

   ```sh
   git show
   git log --oneline origin/main..HEAD
   ```

   The next step publishes every commit in that list. It should hold only commits you mean to publish.

5. **Warning: this step pushes to `main` and publishes the release. The command asks for no confirmation. Do not move or reuse a tag once it is published.**

   ```sh
   make release-alpha VERSION=v0.4.0-alpha
   ```

   The command runs all its checks first. Then it:
   1. writes `0.4.0-alpha` to `VERSION`;
   2. commits that file as `chore(release): v0.4.0-alpha`;
   3. creates the annotated tag `v0.4.0-alpha` on that commit;
   4. pushes `main` and that one tag together. The remote accepts both or neither. No other tag is pushed.

6. Watch the release workflow. See [After the push](#after-the-push).

## When the commands refuse

A refusal prints a line that starts with `ERROR:`. It changes no file and makes no commit, tag or push. Fix the cause and run the command again.

### Both commands

| Message contains | Cause |
|---|---|
| `state the version explicitly` | `VERSION` is not set. |
| `VERSION is not of the form vX.Y.Z-alpha` | The `v` or `-alpha` is missing, or a number has a leading zero. |
| `REPO_NAME is empty` | `REPO_NAME` was set to an empty value. |
| `AGENT_GIT does not point at an executable` | The signing wrapper was not found or is not executable. |
| `working tree not clean` | There are uncommitted changes or untracked files. |

### `make changelog-assemble` only

| Message contains | Cause |
|---|---|
| `VERSION holds characters` | `VERSION` contains a space, a newline or another character that a version cannot hold. |
| `no CHANGELOG.md` | The file is missing. |
| `already has a "## [0.4.0-alpha]" section` | This version is already assembled. |
| `has no "## [Unreleased]" heading` | The heading is missing, or it is only inside a fenced code block. |
| `file name contains whitespace` | A fragment needs a new name. |
| `is never closed` | `[Unreleased]` or a fragment has an open fenced code block. |
| `nothing to release` | `[Unreleased]` is empty and there are no fragments. |

`make changelog-assemble` does not check the branch. Run it on `main`, because `make release-alpha` runs only there.

### `make release-alpha` only

| Message contains | Cause |
|---|---|
| `changelog.d/ still holds fragments` | Run `make changelog-assemble` first. |
| `releases are cut from main` | Another branch is checked out. |
| `RELEASE_REMOTE is empty` | `RELEASE_REMOTE` was set to an empty value. |
| `no git remote named` | `RELEASE_REMOTE` names a remote that this clone does not have. |
| `already exists locally` | This clone already has the tag. |
| `already exists on` | The remote already has the tag. |
| `could not reach` | The remote did not answer, so the command cannot tell whether the tag exists. |
| `CHANGELOG.md has no "## [0.4.0-alpha]" section heading` | The heading is missing, does not start its line, or is only inside a fenced code block. |

### When a git step fails

A git step can fail after the checks pass. The command stops at once and does not undo the steps before it.

| Failed step | What is left in your clone |
|---|---|
| Commit in `make changelog-assemble` | The new `CHANGELOG.md` and the deleted fragments, staged but not committed |
| Commit in `make release-alpha` | The new `VERSION`, staged but not committed |
| Tag in `make release-alpha` | The release commit, without a tag |
| Push in `make release-alpha` | The release commit and the tag, both local only |

The push fails, for example, when the remote `main` has commits that your clone lacks.

Undo what is left before you run the command again. Uncommitted changes or a local tag make it refuse. First check that the tag is not on the remote:

```sh
git ls-remote --tags origin v0.4.0-alpha
```

If this prints the tag, the release is published: do not undo it.

## After the push

A pushed tag that starts with `v` starts `.github/workflows/release.yml`. The workflow has three jobs.

### Validate release metadata

This job runs first. The other two jobs start only if it passes. It checks out the tag and checks that:

- the `VERSION` file holds the tag name without the `v`;
- `CHANGELOG.md` contains `## [0.4.0-alpha]`.

### Build and publish

This job runs `make test`, builds the files below and attaches them to a release for the tag.

| Files | Platforms |
|---|---|
| `frost-0.4.0-alpha-<os>-<arch>` | `linux`, `darwin` and `windows`, each on `amd64` and `arm64`. The Windows names end in `.exe`. |
| `frost-fips-0.4.0-alpha-linux-<arch>` | `amd64` and `arm64` |
| `libfrost-0.4.0-alpha-linux-amd64.so`, `libfrost-0.4.0-alpha-linux-amd64.a`, `libfrost-0.4.0-alpha.h` | `linux/amd64` |
| `libfrost-fips-0.4.0-alpha-linux-amd64.so`, `libfrost-fips-0.4.0-alpha-linux-amd64.a`, `libfrost-fips-0.4.0-alpha.h` | `linux/amd64` |
| `checksums.txt` | The SHA-256 checksum of every other file |

The release notes depend on where the workflow runs:

- On github.com, the notes are generated by the forge.
- On any other forge, the notes are the version's section of `CHANGELOG.md`, and the release is marked as a prerelease. This path needs the repository secret `AGENT_TOKEN`.

### Container image

This job builds the image and scans it with Trivy. It fails if the scan finds a CRITICAL or HIGH vulnerability that has a fix.

It then pushes `<registry>/<owner>/frost:0.4.0-alpha` for `linux/amd64` and `linux/arm64`. An alpha release does not move the `latest` tag. The registry is `ghcr.io` on github.com, and the forge's own host elsewhere.

- The other jobs do not wait for this one. A failure here does not stop the release files.
- A failed registry login or push does not fail the job. Read the job's last step, `Report image publication`: it says whether the image was published.

### Publishing an existing tag again

If the workflow failed for a published tag, do not create the tag again. Start the workflow by hand and give the tag as `release_tag`. It runs the same three jobs for that tag.

## Tests

```sh
make test-release-alpha
```

This runs `make/release-alpha_test.sh`. CI runs the same target.

The tests run both commands in temporary repositories, with a local remote and a stub signing wrapper. They publish nothing. They check that:

- a refused command makes no commit and pushes nothing;
- the assembled `CHANGELOG.md` has the expected text, including fenced examples;
- a release pushes one commit and one annotated tag, even when git is set to push other tags;
- every git write goes through the signing wrapper;
- a `$(shell ...)` value in an input is never executed.
