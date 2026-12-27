#!/bin/sh
# Folds [Unreleased] and changelog.d/ fragments into `## [X.Y.Z-alpha] - date` and commits through agent-git.sh; run by `make changelog-assemble VERSION=...`.
# Inputs arrive only as CL_VERSION, CL_REPO, CL_AGENT_GIT; fails closed before any write; headings inside fences are content.
# Known limit: a save in the instant between git's own check of a file and its write can be lost, as with every git checkout.
# shellcheck disable=SC2086 # $fragments is split on purpose: set -f is on, and a name with whitespace is refused
set -euf

die() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

ver="${CL_VERSION:-}"
repo="${CL_REPO:-}"
agent_git="${CL_AGENT_GIT:-}"

test -n "$ver" || die 'state the version explicitly: make changelog-assemble VERSION=vX.Y.Z-alpha'
# Reject any character a version cannot hold first, so the value is one line before the grammar check.
case "$ver" in
*[!v0-9a-z.-]*) die 'VERSION holds characters a vX.Y.Z-alpha version cannot (a newline, space or similar)' ;;
esac
printf '%s' "$ver" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-alpha$' ||
  die "VERSION is not of the form vX.Y.Z-alpha (no leading zeroes): $ver"
test -n "$repo" || die 'REPO_NAME is empty'
test -x "$agent_git" || die 'AGENT_GIT does not point at an executable agent-git.sh'
branch="$(git symbolic-ref -q HEAD || :)" # empty for a detached HEAD
start="$(git rev-parse HEAD)" || die 'cannot read HEAD'
status="$(GIT_OPTIONAL_LOCKS=0 git status --porcelain)" || die 'git status failed; cannot tell whether the working tree is clean'
test -z "$status" || die 'working tree not clean'

listing="$(git -c core.quotePath=false ls-tree "$start" changelog.d/)" || die "cannot list changelog.d/ in $start"
fragments="$(printf '%s\n' "$listing" | awk -F '\t' '/^100/ && $2 != "changelog.d/.gitkeep" { print $2 }')"
case "$fragments" in
*[[:blank:]]*) die 'a changelog.d/ file name contains whitespace; rename it' ;;
esac
untracked="$(git ls-files --others -- changelog.d)" || die 'cannot list the untracked files of changelog.d/'
test -z "$untracked" || die "$untracked is not a tracked file of HEAD; commit or remove it first"
entry="$(git ls-tree "$start" -- CHANGELOG.md)" || die "cannot look up CHANGELOG.md in $start"
test -n "$entry" || die 'CHANGELOG.md is not a tracked file of HEAD; commit or remove it first'

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Everything is read from the starting commit, never from the working tree.
git cat-file blob "$start:CHANGELOG.md" >"$tmp/old"

bare="${ver#v}"
heading="## [$bare]"
unreleased='## [Unreleased]'

# CommonMark fences: code($0) is 1 for a fence delimiter or a line inside a fence; headings count only outside fences.
FENCE_AWK='
  function fence(s,   i, n) {
    i = 1; while (i <= 3 && substr(s, i, 1) == " ") i++
    fch = substr(s, i, 1); if (fch != "~" && fch != "\140") return 0
    n = 0; while (substr(s, i + n, 1) == fch) n++
    info = substr(s, i + n); return n >= 3 ? n : 0
  }
  function code(s,   n) {
    n = fence(s)
    if (open) {
      if (n >= open && fch == opench && info ~ /^[ \t]*$/) open = 0
      return 1
    }
    if (n && !(fch == "\140" && index(info, "\140"))) { open = n; opench = fch; return 1 }
    return 0
  }'

awk -v h="$heading" "$FENCE_AWK"'
  { c = code($0) }
  !c && index($0, h) == 1 { found = 1 }
  END { exit found ? 0 : 1 }' "$tmp/old" &&
  die "CHANGELOG.md already has a \"$heading\" section"
awk -v u="$unreleased" "$FENCE_AWK"'
  { c = code($0) }
  !c && $0 == u { found = 1 }
  END { exit found ? 0 : 1 }' "$tmp/old" ||
  die "CHANGELOG.md has no \"$unreleased\" heading to assemble below"

# 1. The Unreleased body: lines after the heading, up to the next `## `
#    outside a fence.
awk -v u="$unreleased" "$FENCE_AWK"'
  { c = code($0) }
  !inside && !c && $0 == u { inside = 1; next }
  inside && !c && /^## / { exit }
  inside { print }' "$tmp/old" >"$tmp/body"

# 2. Fragments, each preceded by a control-character separator line so subsections and missing newlines cannot merge entries.
sep="$(printf '\001')"
for f in $fragments; do
  {
    printf '%s\n' "$sep"
    git cat-file blob "$start:$f"
    printf '\n'
  } >>"$tmp/body"
done

# 3. Group by `### ` heading. Each source chunk is trimmed of leading and
#    trailing blank lines; text before the first `### ` is kept as a preamble.
awk "$FENCE_AWK"'
  function cat_of(h,   w) {
    w = h; sub(/^### +/, "", w); sub(/[^A-Za-z].*$/, "", w)
    return w
  }
  function flush(   i, s, e, out) {
    s = 1; while (s <= nl && lines[s] ~ /^[ \t]*$/) s++
    e = nl; while (e >= s && lines[e] ~ /^[ \t]*$/) e--
    out = ""
    for (i = s; i <= e; i++) out = out lines[i] "\n"
    if (out != "") {
      if (!(key in text)) { order[++nk] = key }
      text[key] = text[key] out
    }
    nl = 0
  }
  BEGIN { key = ""; nk = 0; nl = 0
    split("Added Changed Deprecated Removed Fixed Security", kac, " ")
    for (i = 1; i <= 6; i++) rank[kac[i]] = i }
  $0 == sep { if (open) unclosed = 1; flush(); key = ""; open = 0; next }
  { c = code($0) }
  !c && /^### / { flush(); key = $0; next }
  { lines[++nl] = $0 }
  END {
    if (open) unclosed = 1
    if (unclosed) exit 3
    flush()
    first = 1
    if ("" in text) { printf "%s", text[""]; first = 0 }
    for (r = 1; r <= 7; r++) {
      for (i = 1; i <= nk; i++) {
        k = order[i]
        if (k == "") continue
        c = cat_of(k)
        kr = (c in rank) ? rank[c] : 7
        if (kr != r) continue
        if (!first) printf "\n"
        printf "%s\n%s", k, text[k]
        first = 0
      }
    }
  }' sep="$sep" "$tmp/body" >"$tmp/section" || {
  rc=$?
  test "$rc" -eq 3 || die "grouping the release section failed (awk exit $rc)"
  die 'a fenced code block in [Unreleased] or a changelog.d/ fragment is never closed; folded into CHANGELOG.md it would swallow every section after it. Close it first'
}

test -s "$tmp/section" || die 'nothing to release: [Unreleased] is empty and changelog.d/ has no fragments'

# 4. Rebuild CHANGELOG.md: everything up to `## [Unreleased]`, an empty
#    Unreleased, the new section, then the previous releases untouched.
date="$(date -u +%Y-%m-%d)"
awk -v u="$unreleased" -v h="$heading - $date" -v sect="$tmp/section" "$FENCE_AWK"'
  { c = code($0) }
  !done && !c && $0 == u {
    print; print ""; print h; print ""
    while ((getline l < sect) > 0) print l
    skipping = 1; done = 1; next
  }
  skipping && !c && /^## / { skipping = 0; print "" }
  skipping { next }
  { print }' "$tmp/old" >"$tmp/CHANGELOG.md"

# 5. One commit on $start, through the signing wrapper, in a private git directory:
#    its own HEAD and index, the repository's objects and configuration.
mkdir "$tmp/git"
git rev-parse --path-format=absolute --git-common-dir >"$tmp/git/commondir"
printf '%s\n' "$start" >"$tmp/git/HEAD"
private() { GIT_DIR="$tmp/git" GIT_INDEX_FILE="$tmp/git/index" "$@"; }
private git read-tree "$start"
blob="$(git hash-object -w --no-filters "$tmp/CHANGELOG.md")"
private git update-index --cacheinfo "${entry%% *},$blob,CHANGELOG.md"
private git update-index --force-remove -- $fragments

tree="$(private git write-tree)"
msg="chore(release): assemble CHANGELOG for $ver"
private "$agent_git" "$repo" commit -m "$msg" </dev/null ||
  die 'not committed; CHANGELOG.md and changelog.d/ were not touched'
new="$(private git rev-parse HEAD)"
test "$(git rev-parse "$new^{tree}" "$new^@")" = "$(printf '%s\n' "$tree" "$start")" ||
  die 'the signing wrapper or a commit hook did not make exactly the prepared commit; nothing was published or touched'

# 6. Publish it and update the checkout in one git command, which refuses when an edit is in the way.
test "$(git symbolic-ref -q HEAD || :) $(git rev-parse HEAD)" = "$branch $start" ||
  die "HEAD moved from ${branch:-a detached HEAD} at $start; nothing was published or touched, run it again"
# A signal can still stop git halfway: outlive it, to report what git left.
sig=""
trap 'sig=129' HUP
trap 'sig=130' INT
trap 'sig=143' TERM
git merge -q --ff-only --no-autostash "$new" </dev/null || test "$(git rev-parse HEAD)" = "$new" || {
  left="$(git --literal-pathspecs status --porcelain -- CHANGELOG.md $fragments)"
  test -z "$left" || cat >&2 <<EOF
These files differ from HEAD:
$left
Your own edits: commit or stash them. An update that git did not finish: complete it with
  git merge --ff-only --no-autostash $new
or undo it, which discards what these files hold now, with
  git restore --staged --worktree -- CHANGELOG.md$(printf ' %s' $fragments)
EOF
  die 'nothing was published; once the checkout is clean, the command can be run again'
}
echo "Assembled CHANGELOG section $heading - $date; now run: make release-alpha VERSION=$ver"
exit "${sig:-0}"
