#!/usr/bin/env bash
# Regression tests for `make release-alpha` and `make changelog-assemble` against a local bare remote and a stub agent-git.sh; refusals must leave no tag, commit or push.
# Run: bash make/release-alpha_test.sh (or make test-release-alpha)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/.." && pwd)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() {
  echo "ok: $*"
}

# Isolate git from the host's configuration: no global or system settings
# (a host push.followTags=true or signing config must not decide a result).
export HOME="$work/home"
mkdir -p "$HOME"
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL="$work/home/gitconfig"
: >"$GIT_CONFIG_GLOBAL"
unset GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
unset VERSION RELEASE_REMOTE REPO_NAME AGENT_GIT MAKEFLAGS MFLAGS

# Stub signing wrapper. Records its argv, fails on demand for one git
# subcommand (STUB_FAIL_ON), runs STUB_AT_COMMIT in the case's work tree as another
# process would before a commit, sends its caller TERM before running one
# (STUB_TERM_ON), and otherwise runs git as a fixed agent identity so a commit
# or tag made outside the wrapper is distinguishable.
stubdir="$work/stubbin"
mkdir -p "$stubdir"
cat >"$stubdir/agent-git.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
repo="$1"
shift
if [ "$1" = commit ]; then
  (
    cd "$STUB_WT"
    eval "${STUB_AT_COMMIT:-}"
  )
fi
if [ -n "${STUB_FAIL_ON:-}" ] && [ "$1" = "$STUB_FAIL_ON" ]; then
  echo "stub agent-git.sh: refusing $1 for $repo" >&2
  exit 1
fi
if [ -n "${STUB_TERM_ON:-}" ] && [ "$1" = "$STUB_TERM_ON" ]; then
  kill -TERM "$PPID"
fi
exec git -c user.name="agent-$repo" -c user.email="agent-$repo@example.invalid" \
  -c commit.gpgsign=false -c tag.gpgsign=false "$@"
EOF
chmod +x "$stubdir/agent-git.sh"

fixture_git() {
  git -c user.name=fixture -c user.email=fixture@example.invalid \
    -c commit.gpgsign=false -c tag.gpgsign=false "$@"
}

CHANGELOG_OK='# Changelog

## [Unreleased]

## [0.4.0-alpha] - 2026-09-23

### Changed
- something
'

# new_case <name> [changelog-text]: builds $case_dir/{remote.git,work} and
# sets the globals the assertions use. The work tree is on main, clean, and
# in sync with the remote.
new_case() {
  case_name="$1"
  case_dir="$work/$case_name"
  local changelog="${2:-$CHANGELOG_OK}"
  mkdir -p "$case_dir"
  remote="$case_dir/remote.git"
  wt="$case_dir/work"
  export STUB_LOG="$case_dir/agent-git.log" STUB_WT="$wt"
  : >"$STUB_LOG"
  unset STUB_FAIL_ON STUB_TERM_ON STUB_AT_COMMIT
  git init -q --bare "$remote"
  git init -q -b main "$wt"
  cp "$repo_root/Makefile" "$wt/Makefile"
  mkdir -p "$wt/make"
  cp "$repo_root/make/release-alpha.mk" "$repo_root/make/changelog-assemble.sh" "$wt/make/"
  mkdir -p "$wt/changelog.d"
  : >"$wt/changelog.d/.gitkeep"
  printf '0.3.0-alpha\n' >"$wt/VERSION"
  printf '%s' "$changelog" >"$wt/CHANGELOG.md"
  fixture_git -C "$wt" add -A
  fixture_git -C "$wt" commit -q -m fixture
  git -C "$wt" remote add origin "$remote"
  git -C "$wt" push -q origin main
  remote_before="$(git --git-dir="$remote" for-each-ref --format='%(objectname) %(refname)')"
  head_before="$(git -C "$wt" rev-parse HEAD)"
}

# release [make args...]: runs the recipe in the case's work tree with the
# stub wrapper on PATH; sets $rc and $out.
release() {
  rc=0
  out="$(cd "$wt" && PATH="$stubdir:$PATH" make --no-print-directory release-alpha "$@" 2>&1)" || rc=$?
}

# assemble [make args...]: as release, for make changelog-assemble.
assemble() {
  rc=0
  out="$(cd "$wt" && PATH="$stubdir:$PATH" make --no-print-directory changelog-assemble "$@" 2>&1)" || rc=$?
}

# expect_refused <needle>: the release failed with a message containing
# <needle>, and nothing was published or committed or tagged.
expect_refused() {
  local needle="$1"
  if [ "$rc" -eq 0 ]; then
    fail "$case_name: release succeeded; expected refusal"
    printf '%s\n' "$out" >&2
    return
  fi
  case "$out" in
  *"$needle"*) ;;
  *)
    fail "$case_name: refusal message lacks: $needle"
    printf '%s\n' "$out" >&2
    ;;
  esac
  expect_nothing_published
  if [ "$(git -C "$wt" rev-parse HEAD)" != "$head_before" ]; then
    fail "$case_name: a commit was made on a refused release"
  fi
  if git -C "$wt" rev-parse -q --verify refs/tags/v0.4.0-alpha >/dev/null; then
    fail "$case_name: tag v0.4.0-alpha was created on a refused release"
  fi
  if [ "$(cat "$wt/VERSION")" != "0.3.0-alpha" ] && [ "$case_name" != commit-fails ]; then
    fail "$case_name: VERSION was rewritten on a refused release"
  fi
  pass "$case_name"
}

expect_nothing_published() {
  local after
  after="$(git --git-dir="$remote" for-each-ref --format='%(objectname) %(refname)')"
  if [ "$after" != "$remote_before" ]; then
    fail "$case_name: remote refs changed on a refused release"
    diff <(printf '%s\n' "$remote_before") <(printf '%s\n' "$after") >&2 || true
  fi
}

# --- refusals ---------------------------------------------------------------

new_case no-version
release
expect_refused "state the version explicitly"

new_case malformed-version
release VERSION=0.4.0-alpha
expect_refused "is not of the form vX.Y.Z-alpha"

# grep matches per line; a value with a newline must not pass as its first line.
new_case multiline-version
release "VERSION=v0.4.0-alpha
junk"
expect_refused "0.4.0-alpha"

new_case leading-zero
release VERSION=v0.04.0-alpha
expect_refused "is not of the form vX.Y.Z-alpha"

new_case not-on-main
git -C "$wt" checkout -q -b feature
release VERSION=v0.4.0-alpha
expect_refused "releases are cut from main"

new_case unknown-remote
release VERSION=v0.4.0-alpha RELEASE_REMOTE=dev
expect_refused "no git remote named dev"

new_case unreachable-remote
git -C "$wt" remote add gone "$case_dir/does-not-exist.git"
release VERSION=v0.4.0-alpha RELEASE_REMOTE=gone
expect_refused "could not reach gone"

new_case tag-on-remote
fixture_git -C "$wt" tag -a v0.4.0-alpha -m elsewhere
git -C "$wt" push -q origin refs/tags/v0.4.0-alpha
git -C "$wt" tag -d v0.4.0-alpha >/dev/null
remote_before="$(git --git-dir="$remote" for-each-ref --format='%(objectname) %(refname)')"
release VERSION=v0.4.0-alpha
expect_refused "already exists on origin"

new_case tag-local
fixture_git -C "$wt" tag -a v0.4.0-alpha -m local
release VERSION=v0.4.0-alpha
if [ "$rc" -eq 0 ]; then fail "tag-local: release succeeded"; fi
case "$out" in *"already exists locally"*) ;; *) fail "tag-local: wrong message: $out" ;; esac
expect_nothing_published
pass tag-local

new_case dirty-tree
printf 'scratch\n' >"$wt/scratch.txt"
release VERSION=v0.4.0-alpha
expect_refused "working tree not clean"

new_case no-changelog-section '# Changelog

## [Unreleased]

- mentions 0.4.0-alpha in prose only
### [0.4.0-alpha]
'
release VERSION=v0.4.0-alpha
expect_refused 'no "## [0.4.0-alpha]" section heading'

new_case fenced-only-changelog '# Changelog

## [Unreleased]

Example of a release heading:

````markdown
```
## [0.4.0-alpha] - 2026-09-23
```
## [0.4.0-alpha] - 2026-09-23
````
'
release VERSION=v0.4.0-alpha
expect_refused 'no "## [0.4.0-alpha]" section heading'

new_case unclosed-fence '# Changelog

~~~
## [0.4.0-alpha] - 2026-09-23
'
release VERSION=v0.4.0-alpha
expect_refused 'no "## [0.4.0-alpha]" section heading'

# Named explicitly so a real agent-git.sh on PATH is never reached.
new_case no-agent-git
release VERSION=v0.4.0-alpha "AGENT_GIT=$case_dir/missing/agent-git.sh"
expect_refused "AGENT_GIT does not point at an executable"

# A failed VERSION commit must stop the release before any tag.
new_case commit-fails
export STUB_FAIL_ON=commit
release VERSION=v0.4.0-alpha
unset STUB_FAIL_ON
expect_refused "refusing commit"
if grep -q '^go-frost tag ' "$STUB_LOG" || grep -q '^go-frost push ' "$STUB_LOG"; then
  fail "commit-fails: tag or push attempted after the commit failed"
fi

# --- injection --------------------------------------------------------------

# A $(shell ...) payload in any settable input, CL_* included, must arrive as text and never execute.
for var in VERSION RELEASE_REMOTE REPO_NAME AGENT_GIT \
  REL_VERSION REL_REMOTE REL_REPO REL_AGENT_GIT \
  CL_VERSION CL_REPO CL_AGENT_GIT; do
  new_case "inject-$var"
  canary="$case_dir/CANARY"
  fixture_git -C "$wt" tag -a v0.4.0-alpha -m blocker
  git -C "$wt" push -q origin refs/tags/v0.4.0-alpha
  git -C "$wt" tag -d v0.4.0-alpha >/dev/null
  remote_before="$(git --git-dir="$remote" for-each-ref --format='%(objectname) %(refname)')"
  if [ "$var" = VERSION ]; then
    release "VERSION=v0.4.0-alpha\$(shell touch $canary)"
  else
    release VERSION=v0.4.0-alpha "$var=\$(shell touch $canary)x"
  fi
  if [ -e "$canary" ]; then
    fail "inject-$var: \$(shell ...) payload executed"
  fi
  if [ "$rc" -eq 0 ]; then
    fail "inject-$var: release succeeded"
  fi
  expect_nothing_published
  pass "inject-$var"
done

# --- changelog fragments ----------------------------------------------------

# A release with fragments still in changelog.d/ would publish a tag whose
# CHANGELOG lacks those entries; it must be refused before anything runs.
new_case fragments-pending
printf '### Fixed\n- pending entry\n' >"$wt/changelog.d/30-pending.md"
fixture_git -C "$wt" add -A
fixture_git -C "$wt" commit -q -m "add fragment"
head_before="$(git -C "$wt" rev-parse HEAD)"
release VERSION=v0.4.0-alpha
expect_refused "changelog.d/ still holds fragments"
[ -z "$(cat "$STUB_LOG")" ] || fail "fragments-pending: agent-git.sh was called"

CHANGELOG_UNRELEASED='# Changelog

Preamble text.

## [Unreleased]

### Removed
- unreleased removal

### Changed
- unreleased change

## [0.3.0-alpha] - 2026-08-22

### Added
- older entry
'

# expect_assemble_refused <needle>: changelog-assemble failed with <needle>,
# made no commit, and left CHANGELOG.md and changelog.d/ as they were.
expect_assemble_refused() {
  local needle="$1"
  if [ "$rc" -eq 0 ]; then
    fail "$case_name: changelog-assemble succeeded; expected refusal"
    printf '%s\n' "$out" >&2
    return
  fi
  case "$out" in
  *"$needle"*) ;;
  *)
    fail "$case_name: refusal message lacks: $needle"
    printf '%s\n' "$out" >&2
    ;;
  esac
  [ "$(git -C "$wt" rev-parse HEAD)" = "$head_before" ] ||
    fail "$case_name: a commit was made on a refused assembly"
  git -C "$wt" diff --quiet HEAD -- CHANGELOG.md changelog.d ||
    fail "$case_name: CHANGELOG.md or changelog.d/ changed on a refused assembly"
  expect_nothing_published
  pass "$case_name"
}

# with_fragment <name> <text>: commits a fragment in the case's work tree.
with_fragment() {
  printf '%s' "$2" >"$wt/changelog.d/$1"
  fixture_git -C "$wt" add -A
  fixture_git -C "$wt" commit -q -m "fragment $1"
  head_before="$(git -C "$wt" rev-parse HEAD)"
}

new_case assemble-no-version "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble
expect_assemble_refused "state the version explicitly"

new_case assemble-bad-version "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble VERSION=0.4.0
expect_assemble_refused "is not of the form vX.Y.Z-alpha"

new_case assemble-multiline-version "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble "VERSION=v0.4.0-alpha
junk"
expect_assemble_refused "VERSION holds characters"

new_case assemble-dirty "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
printf 'scratch\n' >"$wt/scratch.txt"
assemble VERSION=v0.4.0-alpha
expect_assemble_refused "working tree not clean"

new_case assemble-heading-exists
with_fragment 17-a.md $'### Added\n- a\n'
assemble VERSION=v0.4.0-alpha
expect_assemble_refused 'already has a "## [0.4.0-alpha]" section'

new_case assemble-nothing '# Changelog

## [Unreleased]

## [0.3.0-alpha] - 2026-08-22
'
assemble VERSION=v0.4.0-alpha
expect_assemble_refused "nothing to release"

new_case assemble-no-unreleased '# Changelog

## [0.3.0-alpha] - 2026-08-22
'
with_fragment 17-a.md $'### Added\n- a\n'
assemble VERSION=v0.4.0-alpha
expect_assemble_refused 'no "## [Unreleased]" heading'

new_case assemble-no-agent-git "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble VERSION=v0.4.0-alpha "AGENT_GIT=$case_dir/missing/agent-git.sh"
expect_assemble_refused "AGENT_GIT does not point at an executable"

# expect_untouched_then_rerun: a failed assembly made no commit, left the index
# and the tree at HEAD, and a second run with a working wrapper succeeds.
expect_untouched_then_rerun() {
  local status
  if [ "$rc" -eq 0 ]; then fail "$case_name: succeeded"; fi
  [ "$(git -C "$wt" rev-parse HEAD)" = "$head_before" ] ||
    fail "$case_name: a commit was made"
  status="$(git -C "$wt" status --porcelain)"
  [ -z "$status" ] || fail "$case_name: tree or index changed: $status"
  [ -f "$wt/changelog.d/17-a.md" ] || fail "$case_name: fragment removed"
  expect_nothing_published
  assemble VERSION=v0.4.0-alpha
  if [ "$rc" -ne 0 ]; then
    fail "$case_name: second run failed"
    printf '%s\n' "$out" >&2
  elif [ "$(git -C "$wt" rev-parse HEAD~1)" != "$head_before" ]; then
    fail "$case_name: second run did not make exactly one commit"
  fi
}

# expect_output <needle>: the last run printed <needle>.
expect_output() {
  case "$out" in
  *"$1"*) ;;
  *) fail "$case_name: output lacks \"$1\": $out" ;;
  esac
}

# expect_edits_kept: both files still end in the line "edit" that was added.
expect_edits_kept() {
  local f
  for f in CHANGELOG.md changelog.d/17-a.md; do
    [ "$(tail -n 1 "$wt/$f")" = edit ] || fail "$case_name: the edit of $f was lost"
  done
}

# stub_before <tool> <arguments> <shell text>: puts a tool on the PATH of this case
# that runs the text before each call that has those arguments in its command line.
stub_before() {
  mkdir -p "$case_dir/bin"
  printf '#!/bin/sh\ncase " $* " in *" %s "*) %s ;; esac\nexec "%s" "$@"\n' \
    "$2" "$3" "$(command -v "$1")" >"$case_dir/bin/$1"
  chmod +x "$case_dir/bin/$1"
}

# assemble_with_git <arguments> <shell text>: assembles with such a git.
assemble_with_git() {
  stub_before git "$1" "$2"
  PATH="$case_dir/bin:$PATH" assemble VERSION=v0.4.0-alpha
}

# assemble_in_group: assembles in a process group of its own, so that a command it
# runs can signal the whole group with kill 0, as a terminal interrupt does.
assemble_in_group() {
  rc=0
  out="$(
    set -m
    (cd "$wt" && PATH="$case_dir/bin:$stubdir:$PATH" exec make --no-print-directory changelog-assemble VERSION=v0.4.0-alpha) </dev/null 2>&1 &
    wait "$!"
  )" || rc=$?
}

# assemble_during_commit <shell text>: assembles, and the text runs in the work
# tree while the commit is being made.
assemble_during_commit() {
  export STUB_AT_COMMIT="$1"
  assemble VERSION=v0.4.0-alpha
  unset STUB_AT_COMMIT
}

# assemble_failing_after <shell text>: as assemble_during_commit, and the commit
# then fails.
assemble_failing_after() {
  export STUB_FAIL_ON=commit
  assemble_during_commit "$1"
  unset STUB_FAIL_ON
  if [ "$rc" -eq 0 ]; then fail "$case_name: succeeded"; fi
}

# The tree and the index are still as in HEAD when the commit is made.
new_case assemble-commit-fails "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble_failing_after 'git status --porcelain >../at-commit'
[ -f "$case_dir/at-commit" ] && [ -z "$(cat "$case_dir/at-commit")" ] ||
  fail "assemble-commit-fails: tree or index written before the commit"
expect_untouched_then_rerun
pass assemble-commit-fails

# A signal before the commit leaves nothing to undo.
new_case assemble-interrupted "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble_with_git read-tree 'kill -TERM "$PPID"'
expect_untouched_then_rerun
pass assemble-interrupted

# A signal while the commit is being made publishes nothing, also when the wrapper
# outlives it and makes the commit.
new_case assemble-interrupted-in-commit "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
export STUB_TERM_ON=commit
assemble VERSION=v0.4.0-alpha
unset STUB_TERM_ON
expect_untouched_then_rerun
pass assemble-interrupted-in-commit

# A run started in the background may inherit an ignored INT, which cannot be undone.
signals=TERM
if sh -c 'kill -INT "$$"'; then echo "skip: INT is ignored here, only TERM is tested"; else signals="TERM INT"; fi

for sig in $signals; do
  new_case "assemble-group-$sig-in-commit" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  export STUB_AT_COMMIT="kill -$sig 0; sleep 1"
  assemble_in_group
  unset STUB_AT_COMMIT
  expect_untouched_then_rerun
  pass "$case_name"
done

# A signal to the group at each step of the publication: what was written is undone,
# and the command can be run again at once. Names are data at every step.
odd_names=('17-$(touch${IFS}CANARY).md' '17-;touch${IFS}CANARY;.md' '17-*.md' '17-"q"\t\\b.md' "17-'s'.md" '17-é.md')
with_odd_fragments() {
  local f
  for f in "${odd_names[@]}"; do with_fragment "$f" "### Added
- entry of $f
"; done
}
while read -r step tool args; do
  for sig in $signals; do
    new_case "assemble-group-$sig-at-$step" "$CHANGELOG_UNRELEASED"
    with_fragment 17-a.md $'### Added\n- a\n'
    with_odd_fragments
    # Matched by 17-*.md if a name were expanded.
    stub_before "$tool" "${args//START/$head_before}" "echo edit >>17-edited.md; kill -$sig 0; sleep 0.3"
    printf '17-edited.md\n' >"$wt/.git/info/exclude"
    assemble_in_group
    [ -s "$wt/17-edited.md" ] || fail "$case_name: the signal was not sent"
    expect_output "nothing was published"
    [ -z "$(git -C "$wt" for-each-ref 'refs/heads/CANARY')$(find "$case_dir" -name 'CANARY*')" ] ||
      fail "$case_name: a file name was run as a command"
    expect_untouched_then_rerun
    [ -z "$(find "$wt/.git" -name 'changelog-assemble.*' -o -name '*.lock')" ] ||
      fail "$case_name: temporary files or locks were left in .git"
    pass "$case_name"
  done
done <<'EOF'
index git read-tree -m -i START
changelog mv CHANGELOG.md
fragment mv changelog.d/17-a.md
EOF

# An edit made while the publication is interrupted is kept; the rest is undone.
for sig in $signals; do
  new_case "assemble-group-$sig-with-edit" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  with_fragment 18-b.md $'### Added\n- b\n'
  stub_before mv changelog.d/18-b.md "echo edit >>CHANGELOG.md; echo edit >changelog.d/17-a.md; kill -$sig 0; sleep 0.3"
  assemble_in_group
  if [ "$rc" -eq 0 ]; then fail "$case_name: succeeded"; fi
  [ "$(git -C "$wt" rev-parse HEAD)" = "$head_before" ] || fail "$case_name: a commit was published"
  expect_edits_kept
  [ "$(git -C "$wt" status --porcelain)" = " M CHANGELOG.md
 M changelog.d/17-a.md" ] || fail "$case_name: unexpected status: $(git -C "$wt" status --porcelain)"
  expect_output " M changelog.d/17-a.md"
  pass "$case_name"
done

# A file that cannot be replaced undoes the publication as well.
new_case assemble-write-fails "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
with_fragment 18-b.md $'### Added\n- b\n'
stub_before mv '-f changelog.d/18-b.md' 'exit 1'
PATH="$case_dir/bin:$PATH" assemble VERSION=v0.4.0-alpha
expect_output "nothing was published"
expect_untouched_then_rerun
pass assemble-write-fails

# A signal to the script alone while it publishes does not stop it halfway.
new_case assemble-signal-while-publishing "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
stub_before mv changelog.d/17-a.md 'kill -TERM "$PPID"'
PATH="$case_dir/bin:$PATH" assemble VERSION=v0.4.0-alpha
[ "$rc" -eq 0 ] || fail "$case_name: failed: $out"
[ "$(git -C "$wt" rev-parse HEAD~1)" = "$head_before" ] && [ -z "$(git -C "$wt" status --porcelain)" ] ||
  fail "$case_name: not published, or the checkout differs from the commit"
pass "$case_name"

# Fragments are read by their literal names, whatever git would quote.
new_case assemble-odd-names "$CHANGELOG_UNRELEASED"
with_odd_fragments
assemble VERSION=v0.4.0-alpha
[ "$rc" -eq 0 ] || fail "$case_name: failed: $out"
for f in "${odd_names[@]}"; do
  git -C "$wt" show HEAD:CHANGELOG.md | grep -qxF -- "- entry of $f" || fail "$case_name: no entry of $f"
done
[ "$(git -C "$wt" ls-tree --name-only HEAD changelog.d/)" = changelog.d/.gitkeep ] ||
  fail "$case_name: a fragment was not removed"
[ -z "$(git -C "$wt" status --porcelain)" ] || fail "$case_name: the checkout differs from the commit"
[ -z "$(find "$case_dir" -name 'CANARY*')" ] || fail "$case_name: a file name was run as a command"
pass "$case_name"

for blank in ' ' $'\t' $'\n'; do
  new_case "assemble-blank-in-name-$(printf %d "'$blank")" "$CHANGELOG_UNRELEASED"
  with_fragment "17-a${blank}b.md" $'### Added\n- a\n'
  assemble VERSION=v0.4.0-alpha
  expect_assemble_refused "contains whitespace"
done

# A git-ignored fragment is in no commit, so it could not be recovered.
new_case assemble-ignored-fragment "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
printf 'changelog.d/30-*\n' >>"$wt/.git/info/exclude"
printf '### Fixed\n- ignored\n' >"$wt/changelog.d/30-ignored.md"
assemble VERSION=v0.4.0-alpha
expect_output "changelog.d/30-ignored.md is not a tracked file"
[ -z "$(cat "$STUB_LOG")" ] || fail "assemble-ignored-fragment: agent-git.sh was called"
[ -f "$wt/changelog.d/30-ignored.md" ] ||
  fail "assemble-ignored-fragment: the ignored file was removed"
rm -f "${wt:?}/changelog.d/30-ignored.md"
expect_untouched_then_rerun
pass assemble-ignored-fragment

# status.showUntrackedFiles=no hides an untracked CHANGELOG.md from git status.
new_case assemble-untracked-changelog "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
fixture_git -C "$wt" rm -q --cached CHANGELOG.md
fixture_git -C "$wt" commit -q -m "untrack CHANGELOG.md"
head_before="$(git -C "$wt" rev-parse HEAD)"
git -C "$wt" config status.showUntrackedFiles no
assemble VERSION=v0.4.0-alpha
expect_assemble_refused "CHANGELOG.md is not a tracked file"
printf '%s' "$CHANGELOG_UNRELEASED" | cmp -s - "$wt/CHANGELOG.md" ||
  fail "assemble-untracked-changelog: the file was changed"
git -C "$wt" diff --cached --quiet ||
  fail "assemble-untracked-changelog: something was staged"

# A symbolic link is not replaced by a file.
new_case assemble-linked-changelog "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
mv "$wt/CHANGELOG.md" "$wt/LOG.md"
ln -s LOG.md "$wt/CHANGELOG.md"
fixture_git -C "$wt" add -A
fixture_git -C "$wt" commit -q -m link
head_before="$(git -C "$wt" rev-parse HEAD)"
assemble VERSION=v0.4.0-alpha
expect_assemble_refused "CHANGELOG.md is not a tracked file"

# git status that fails without output is not a clean tree.
new_case assemble-status-fails "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
printf 'local edit\n' >>"$wt/CHANGELOG.md"
cp "$wt/CHANGELOG.md" "$case_dir/edited"
assemble_with_git status 'exit 1'
if [ "$rc" -eq 0 ]; then fail "assemble-status-fails: succeeded"; fi
cmp -s "$wt/CHANGELOG.md" "$case_dir/edited" ||
  fail "assemble-status-fails: the local edit was lost"
[ -z "$(cat "$STUB_LOG")" ] || fail "assemble-status-fails: agent-git.sh was called"
pass assemble-status-fails

edit_both='echo edit >>CHANGELOG.md; echo edit >>changelog.d/17-a.md'

new_case assemble-edits-commit-fails "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble_failing_after "$edit_both"
expect_edits_kept
git -C "$wt" diff --cached --quiet "$head_before" ||
  fail "assemble-edits-commit-fails: something was staged"
pass assemble-edits-commit-fails

# snapshot: refs, HEAD, index and files of the work tree it runs in.
snapshot='{ git for-each-ref; git symbolic-ref -q HEAD; git rev-parse HEAD; git write-tree; git status --porcelain; tail -n +1 CHANGELOG.md changelog.d/*; }'

# assemble_refused_after <shell text>: the text runs while the commit is being made;
# the assembly is refused and leaves everything as the text left it.
assemble_refused_after() {
  assemble_during_commit "$1; $snapshot >../during 2>&1"
  if [ "$rc" -eq 0 ]; then fail "$case_name: succeeded"; fi
  expect_output "nothing was published"
  (cd "$wt" && eval "$snapshot") >"$case_dir/after" 2>&1 || true
  diff "$case_dir/during" "$case_dir/after" >&2 ||
    fail "$case_name: refs, index or files changed on a refused assembly"
  expect_nothing_published
}

# An edit of an assembled file, staged or not, is in the way: nothing is published.
while read -r name edit; do
  new_case "assemble-edit-$name" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  with_fragment 18-b.md $'### Added\n- b\n'
  assemble_refused_after "$edit"
  [ "$(git -C "$wt" rev-parse HEAD)" = "$head_before" ] || fail "$case_name: HEAD moved"
  pass "$case_name"
done <<EOF
both $edit_both
both-staged $edit_both; git add -A
changelog echo edit >>CHANGELOG.md
changelog-staged echo edit >>CHANGELOG.md; git add -A
fragment echo edit >>changelog.d/17-a.md
fragment-staged echo edit >>changelog.d/17-a.md; git add -A
EOF

# Another branch, or none, is checked out meanwhile: no branch gets the release.
while read -r name move; do
  new_case "assemble-$name" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  git -C "$wt" branch older HEAD~1
  assemble_refused_after "$move"
  expect_output "HEAD moved"
  pass "$case_name"
done <<'EOF'
switch-same-commit git switch -q -c other
switch-older-commit git switch -q older
switch-detached git switch -q --detach
reset-older-commit git reset -q --hard HEAD~1
EOF

# The branch and its commit are checked under the lock that moves it: a switch before
# the lock stops the release, a switch after it fails.
new_case assemble-switch-before-lock "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble_with_git update-ref 'git switch -q -c other'
if [ "$rc" -eq 0 ]; then fail "$case_name: succeeded"; fi
expect_output "HEAD moved"
[ "$(git -C "$wt" symbolic-ref HEAD)" = refs/heads/other ] || fail "$case_name: the switch did not happen"
[ "$(git -C "$wt" rev-parse main other)" = "$head_before
$head_before" ] || fail "$case_name: a branch got the release"
[ -z "$(git -C "$wt" status --porcelain)" ] || fail "$case_name: tree or index changed"
pass "$case_name"

new_case assemble-switch-after-lock "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble_with_git "read-tree -m -i $head_before" 'git switch -q -c other && : >../switched'
[ "$rc" -eq 0 ] || fail "$case_name: failed: $out"
[ ! -e "$case_dir/switched" ] || fail "$case_name: HEAD was not locked"
[ "$(git -C "$wt" symbolic-ref HEAD) $(git -C "$wt" rev-parse main~1)" = "refs/heads/main $head_before" ] ||
  fail "$case_name: main did not get the release"
[ -z "$(git -C "$wt" status --porcelain)" ] || fail "$case_name: the checkout differs from the commit"
pass "$case_name"

new_case assemble-detached "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
git -C "$wt" switch -q --detach
assemble VERSION=v0.4.0-alpha
[ "$rc" -eq 0 ] || fail "$case_name: failed: $out"
[ "$(git -C "$wt" rev-parse HEAD~1 main)" = "$head_before
$head_before" ] || fail "$case_name: HEAD did not get the release, or main did"
pass "$case_name"

# The user's merge configuration does not decide what is published.
for opts in --squash --no-commit --no-ff; do
  new_case "assemble-merge-options$opts" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  git -C "$wt" config branch.main.mergeOptions "$opts"
  assemble VERSION=v0.4.0-alpha
  [ "$rc" -eq 0 ] || fail "$case_name: failed: $out"
  [ "$(git -C "$wt" rev-parse main~1)" = "$head_before" ] || fail "$case_name: main does not hold the release"
  [ -z "$(git -C "$wt" status --porcelain)" ] || fail "$case_name: the checkout differs from the commit"
  pass "$case_name"
done

# A branch that another process refuses to move is no success.
new_case assemble-ref-refused "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
printf '#!/bin/sh\n[ "$1" != prepared ] || ! grep -q " refs/heads/main$"\n' >"$wt/.git/hooks/reference-transaction"
chmod +x "$wt/.git/hooks/reference-transaction"
assemble VERSION=v0.4.0-alpha
expect_output "nothing was published"
rm -f "${wt:?}/.git/hooks/reference-transaction"
expect_untouched_then_rerun
pass "$case_name"

# When the branch moves, the index already holds the release, so a commit made in
# another terminal cannot reverse it.
new_case assemble-index-at-publish "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
cat >"$wt/.git/hooks/reference-transaction" <<'EOF'
#!/bin/sh
[ "$1" = committed ] && grep -q ' refs/heads/main$' || exit 0
git diff-index --cached --name-only refs/heads/main >../at-publish
EOF
chmod +x "$wt/.git/hooks/reference-transaction"
assemble VERSION=v0.4.0-alpha
if [ "$rc" -ne 0 ]; then fail "assemble-index-at-publish: failed: $out"; fi
[ -f "$case_dir/at-publish" ] && [ -z "$(cat "$case_dir/at-publish")" ] ||
  fail "assemble-index-at-publish: the index did not hold the release: $(cat "$case_dir/at-publish")"
[ -z "$(git -C "$wt" status --porcelain)" ] ||
  fail "assemble-index-at-publish: index or tree differs from the commit"
pass assemble-index-at-publish

# A hook that stages something else changes the commit: it is not published.
while read -r name hook; do
  new_case "assemble-hook-$name" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  printf 'generated\n' >"$wt/.git/info/exclude"
  printf '#!/bin/sh\n%s\n' "$hook" >"$wt/.git/hooks/pre-commit"
  chmod +x "$wt/.git/hooks/pre-commit"
  assemble VERSION=v0.4.0-alpha
  expect_output "did not make exactly the prepared commit"
  rm -f "${wt:?}/.git/hooks/pre-commit"
  expect_untouched_then_rerun
  pass "$case_name"
done <<'EOF'
edits-changelog echo formatted >>CHANGELOG.md; git add -A
adds-generated echo x >generated; git add -f generated
EOF

# Commit hooks run in a worktree that holds the prepared files, and write nothing in
# the checkout, also when the commit fails or they drop git's environment.
new_case assemble-hook-worktree "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
printf 'generated\n' >"$wt/.git/info/exclude"
cat >"$wt/.git/hooks/pre-commit" <<EOF
#!/bin/sh
unset GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE
cd "\$(git rev-parse --show-toplevel)" || exit 1
{ cat CHANGELOG.md; ls changelog.d; git status --porcelain; cat VERSION; } >"$case_dir/hook-saw"
echo x >generated
echo formatted >>CHANGELOG.md
exit 1
EOF
chmod +x "$wt/.git/hooks/pre-commit"
assemble VERSION=v0.4.0-alpha
expect_output "not committed"
[ ! -e "$wt/generated" ] || fail "$case_name: a hook wrote in the checkout"
grep -qx -- '- a' "$case_dir/hook-saw" || fail "$case_name: the hook saw the old CHANGELOG.md"
[ "$(tail -n 3 "$case_dir/hook-saw")" = "M  CHANGELOG.md
D  changelog.d/17-a.md
0.3.0-alpha" ] || fail "$case_name: the hook saw other files: $(cat "$case_dir/hook-saw")"
rm -f "${wt:?}/.git/hooks/pre-commit"
expect_untouched_then_rerun
pass "$case_name"

# A hook may add a trailer, and may not change the subject.
new_case assemble-hook-subject "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
printf '#!/bin/sh\necho "chore: other" >"$1"\n' >"$wt/.git/hooks/commit-msg"
chmod +x "$wt/.git/hooks/commit-msg"
assemble VERSION=v0.4.0-alpha
expect_output "changed the subject"
rm -f "${wt:?}/.git/hooks/commit-msg"
expect_untouched_then_rerun
pass "$case_name"

new_case assemble-hook-trailer "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
printf '#!/bin/sh\nprintf "\\nReviewed-by: x\\n" >>"$1"\n' >"$wt/.git/hooks/commit-msg"
chmod +x "$wt/.git/hooks/commit-msg"
assemble VERSION=v0.4.0-alpha
[ "$rc" -eq 0 ] || fail "$case_name: failed: $out"
[ "$(git -C "$wt" log -1 --format=%B)" = "chore(release): assemble CHANGELOG for v0.4.0-alpha

Reviewed-by: x" ] || fail "$case_name: unexpected message"
pass "$case_name"

# A fragment deleted at any moment is in the release, or there is no release.
for moment in rev-parse ls-tree commit; do
  new_case "assemble-fragment-deleted-at-$moment" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  with_fragment 18-b.md $'### Added\n- b\n'
  assemble_with_git "$moment" 'rm -f changelog.d/17-a.md'
  if [ "$rc" -ne 0 ]; then
    [ "$(git -C "$wt" rev-parse HEAD)" = "$head_before" ] || fail "$case_name: failed, but published"
  else
    git -C "$wt" show HEAD:CHANGELOG.md | grep -qx -- '- a' ||
      fail "$case_name: the deleted fragment is missing from the release"
    [ -z "$(git -C "$wt" status --porcelain)" ] || fail "$case_name: index or tree differs from the commit"
  fi
  pass "$case_name"
done

# A failing git diff is not taken for an edit.
new_case assemble-diff-fails "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble_with_git diff 'exit 128'
if [ "$rc" -ne 0 ]; then fail "assemble-diff-fails: failed: $out"; fi
[ -z "$(git -C "$wt" status --porcelain)" ] ||
  fail "assemble-diff-fails: index or tree differs from the commit"
pass assemble-diff-fails

other_commit='git -c user.name=other -c user.email=other@example.invalid -c commit.gpgsign=false commit -q -m other --only'

new_case assemble-other-commit "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- a\n'
assemble_failing_after "echo other >VERSION; $other_commit VERSION"
[ "$(git -C "$wt" log -1 --format=%s)" = other ] ||
  fail "assemble-other-commit: the other commit is not HEAD"
git -C "$wt" diff --quiet "$head_before" -- CHANGELOG.md changelog.d ||
  fail "assemble-other-commit: CHANGELOG.md or changelog.d/ changed"
[ -z "$(git -C "$wt" status --porcelain)" ] ||
  fail "assemble-other-commit: tree or index changed"
pass assemble-other-commit

# HEAD moved while the assembly ran: nothing is committed on top of it or over it.
for f in VERSION CHANGELOG.md; do
  new_case "assemble-head-moved-$f" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  assemble_during_commit "echo other >$f; $other_commit $f"
  if [ "$rc" -eq 0 ]; then fail "$case_name: succeeded"; fi
  expect_output "HEAD moved"
  [ "$(git -C "$wt" log -1 --format=%s)" = other ] ||
    fail "$case_name: the other commit is not HEAD"
  [ "$(git -C "$wt" show "HEAD:$f")" = other ] && [ "$(cat "$wt/$f")" = other ] ||
    fail "$case_name: the other commit's content was reverted"
  [ -z "$(git -C "$wt" status --porcelain)" ] ||
    fail "$case_name: tree or index changed"
  pass "$case_name"
done

# Edits of other files, staged or not, are neither undone nor committed.
unrelated='echo staged >VERSION; git add VERSION; echo unstaged >changelog.d/.gitkeep'
for commit in fails succeeds; do
  new_case "assemble-unrelated-edits-$commit" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  if [ "$commit" = fails ]; then
    assemble_failing_after "$unrelated"
  else
    assemble_during_commit "$unrelated"
    [ "$(git -C "$wt" diff --name-only "$head_before" HEAD)" = "CHANGELOG.md
changelog.d/17-a.md" ] || fail "$case_name: the commit does not hold exactly the assembled paths"
  fi
  [ "$(git -C "$wt" status --porcelain)" = "M  VERSION
 M changelog.d/.gitkeep" ] ||
    fail "$case_name: unexpected status: $(git -C "$wt" status --porcelain)"
  [ "$(git -C "$wt" show :VERSION)" = staged ] && [ "$(cat "$wt/VERSION")" = staged ] ||
    fail "$case_name: the staged edit was lost"
  [ "$(cat "$wt/changelog.d/.gitkeep")" = unstaged ] ||
    fail "$case_name: the unstaged edit was lost"
  pass "$case_name"
done

for var in VERSION REPO_NAME AGENT_GIT CL_VERSION CL_REPO CL_AGENT_GIT; do
  new_case "assemble-inject-$var" "$CHANGELOG_UNRELEASED"
  with_fragment 17-a.md $'### Added\n- a\n'
  canary="$case_dir/CANARY"
  if [ "$var" = VERSION ]; then
    assemble "VERSION=v0.4.0-alpha\$(shell touch $canary)"
  else
    assemble VERSION=v0.4.0-alpha "$var=\$(shell touch $canary)x"
  fi
  [ ! -e "$canary" ] || fail "assemble-inject-$var: \$(shell ...) payload executed"
  expect_nothing_published
  pass "assemble-inject-$var"
done

# Headings inside fenced code blocks, backtick or tilde, nested or not, are content, never structure.
FENCED_CHANGELOG='# Changelog

Example headings, quoted:

```
## [Unreleased]
## [0.4.0-alpha] - 2000-01-01
```

## [Unreleased]

### Changed
- config example:
  ```md
  ## [9.9.9] - not a release
  ### Added
  - not a subsection
  ```
  after the example
- raw example:

```
## [7.7.7] - quoted at column 1
```

## [0.3.0-alpha] - 2026-08-22

### Added
- older entry
'
new_case assemble-fenced "$FENCED_CHANGELOG"
printf '%s' '### Fixed
- nested fence example:
````
```
### Removed
```
## [8.8.8]
````
' >"$wt/changelog.d/10-a.md"
printf '%s' '### Added
- tilde example:
~~~
### Security
~~~
' >"$wt/changelog.d/20-b.md"
printf '%s' '### Deprecated
- plain entry
' >"$wt/changelog.d/30-c.md"
fixture_git -C "$wt" add -A
fixture_git -C "$wt" commit -q -m fragments
head_before="$(git -C "$wt" rev-parse HEAD)"
assemble VERSION=v0.4.0-alpha
if [ "$rc" -ne 0 ]; then
  fail "assemble-fenced: changelog-assemble failed"
  printf '%s\n' "$out" >&2
else
  today="$(date -u +%Y-%m-%d)"
  want="# Changelog

Example headings, quoted:

\`\`\`
## [Unreleased]
## [0.4.0-alpha] - 2000-01-01
\`\`\`

## [Unreleased]

## [0.4.0-alpha] - $today

### Added
- tilde example:
~~~
### Security
~~~

### Changed
- config example:
  \`\`\`md
  ## [9.9.9] - not a release
  ### Added
  - not a subsection
  \`\`\`
  after the example
- raw example:

\`\`\`
## [7.7.7] - quoted at column 1
\`\`\`

### Deprecated
- plain entry

### Fixed
- nested fence example:
\`\`\`\`
\`\`\`
### Removed
\`\`\`
## [8.8.8]
\`\`\`\`

## [0.3.0-alpha] - 2026-08-22

### Added
- older entry"
  got="$(git -C "$wt" show HEAD:CHANGELOG.md)"
  [ "$got" = "$want" ] || {
    fail "assemble-fenced: fenced examples were not preserved"
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") >&2 || true
  }
  pass assemble-fenced
fi

new_case assemble-only-fenced-unreleased '# Changelog

```
## [Unreleased]
```

## [0.3.0-alpha] - 2026-08-22
'
with_fragment 17-a.md $'### Added\n- a\n'
assemble VERSION=v0.4.0-alpha
expect_assemble_refused 'no "## [Unreleased]" heading'

# An unclosed fence would swallow every later section once folded in.
new_case assemble-unclosed-fence "$CHANGELOG_UNRELEASED"
with_fragment 17-a.md $'### Added\n- example:\n```\n### Fixed\n'
assemble VERSION=v0.4.0-alpha
expect_assemble_refused "is never closed"

# End to end: [Unreleased] and two fragments merge by subsection into one commit that removes the fragments, and the release publishes that CHANGELOG.
new_case assemble-then-release "$CHANGELOG_UNRELEASED"
printf '### Changed\n- fragment change\n  continued' >"$wt/changelog.d/20-b.md"
printf '### Fixed\n- fragment fix\n\n### Added\n- fragment addition\n' >"$wt/changelog.d/10-a.md"
fixture_git -C "$wt" add -A
fixture_git -C "$wt" commit -q -m fragments
head_before="$(git -C "$wt" rev-parse HEAD)"
assemble VERSION=v0.4.0-alpha
if [ "$rc" -ne 0 ]; then
  fail "assemble-then-release: changelog-assemble failed"
  printf '%s\n' "$out" >&2
else
  today="$(date -u +%Y-%m-%d)"
  want="# Changelog

Preamble text.

## [Unreleased]

## [0.4.0-alpha] - $today

### Added
- fragment addition

### Changed
- unreleased change
- fragment change
  continued

### Removed
- unreleased removal

### Fixed
- fragment fix

## [0.3.0-alpha] - 2026-08-22

### Added
- older entry"
  got="$(git -C "$wt" show HEAD:CHANGELOG.md)"
  [ "$got" = "$want" ] || {
    fail "assemble-then-release: assembled CHANGELOG.md differs"
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") >&2 || true
  }
  [ "$(git -C "$wt" ls-tree --name-only HEAD changelog.d/)" = "changelog.d/.gitkeep" ] ||
    fail "assemble-then-release: fragments not removed, or .gitkeep removed"
  [ "$(git -C "$wt" rev-parse HEAD~1)" = "$head_before" ] ||
    fail "assemble-then-release: assembly was not exactly one commit"
  [ "$(git -C "$wt" log -1 --format='%an|%s')" = "agent-go-frost|chore(release): assemble CHANGELOG for v0.4.0-alpha" ] ||
    fail "assemble-then-release: assembly commit not made through agent-git.sh"
  [ -z "$(git -C "$wt" status --porcelain)" ] ||
    fail "assemble-then-release: assembly left the tree dirty"
  expect_nothing_published
  release VERSION=v0.4.0-alpha
  if [ "$rc" -ne 0 ]; then
    fail "assemble-then-release: release after assembly failed"
    printf '%s\n' "$out" >&2
  else
    [ "$(git --git-dir="$remote" show refs/tags/v0.4.0-alpha:CHANGELOG.md)" = "$want" ] ||
      fail "assemble-then-release: published tag does not carry the assembled CHANGELOG"
    [ "$(git --git-dir="$remote" ls-tree --name-only refs/tags/v0.4.0-alpha changelog.d/)" = "changelog.d/.gitkeep" ] ||
      fail "assemble-then-release: published tag still carries fragments"
    pass assemble-then-release
  fi
fi

# --- success ----------------------------------------------------------------

new_case release
git -C "$wt" config push.followTags true
fixture_git -C "$wt" tag -a v0.0.9-stray -m "unrelated annotated tag"
release VERSION=v0.4.0-alpha
if [ "$rc" -ne 0 ]; then
  fail "release: recipe failed"
  printf '%s\n' "$out" >&2
else
  remote_tags="$(git --git-dir="$remote" tag -l)"
  [ "$remote_tags" = "v0.4.0-alpha" ] ||
    fail "release: remote tags are [$remote_tags], want exactly v0.4.0-alpha"
  [ "$(git --git-dir="$remote" cat-file -t refs/tags/v0.4.0-alpha)" = tag ] ||
    fail "release: tag is not annotated"
  [ "$(git --git-dir="$remote" for-each-ref --format='%(taggername)' refs/tags/v0.4.0-alpha)" = agent-go-frost ] ||
    fail "release: tag not made through agent-git.sh as agent-go-frost"
  [ "$(git --git-dir="$remote" rev-parse main)" = "$(git -C "$wt" rev-parse HEAD)" ] ||
    fail "release: remote main is not the release commit"
  [ "$(git --git-dir="$remote" rev-parse 'refs/tags/v0.4.0-alpha^{commit}')" = "$(git -C "$wt" rev-parse HEAD)" ] ||
    fail "release: tag does not point at the release commit"
  [ "$(git --git-dir="$remote" log -1 --format='%an|%s' main)" = "agent-go-frost|chore(release): v0.4.0-alpha" ] ||
    fail "release: release commit author/subject wrong"
  [ "$(git --git-dir="$remote" show main:VERSION)" = "0.4.0-alpha" ] ||
    fail "release: VERSION is not the unprefixed version"
  [ "$(git --git-dir="$remote" rev-parse main~1)" = "$head_before" ] ||
    fail "release: more than one commit was published"
  expected_log='go-frost add VERSION
go-frost commit -m chore(release): v0.4.0-alpha
go-frost tag -a v0.4.0-alpha -m v0.4.0-alpha
go-frost push --atomic --no-follow-tags origin HEAD refs/tags/v0.4.0-alpha'
  [ "$(cat "$STUB_LOG")" = "$expected_log" ] || {
    fail "release: git writes did not match the expected agent-git.sh calls"
    cat "$STUB_LOG" >&2
  }
  pass release
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures failure(s)" >&2
  exit 1
fi
echo "release-alpha: all cases passed"
