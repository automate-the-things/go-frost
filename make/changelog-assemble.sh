#!/bin/sh
# Folds [Unreleased] and changelog.d/ fragments into `## [X.Y.Z-alpha] - date` and commits through agent-git.sh; run by `make changelog-assemble VERSION=...`.
# Inputs arrive only as CL_VERSION, CL_REPO, CL_AGENT_GIT; fails closed before any write; headings inside fences are content.
# Known limit: a save in the instant between the check of a file and its replacement can be lost, as with every git checkout.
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
case "$agent_git" in
/*) ;;
*) agent_git="$PWD/$agent_git" ;;
esac
branch="$(git symbolic-ref -q HEAD || :)" # empty for a detached HEAD
start="$(git rev-parse HEAD)" || die 'cannot read HEAD'
status="$(GIT_OPTIONAL_LOCKS=0 git status --porcelain)" || die 'git status failed; cannot tell whether the working tree is clean'
test -z "$status" || die 'working tree not clean'

tmp="$(mktemp -d)"
stage=""
trap 'rm -rf "${tmp:?}"; if [ -n "$stage" ]; then rm -rf "${stage:?}"; fi' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# With -z git prints names as they are. One line per name; a newline in a name becomes a space, which is refused.
git ls-tree -z "$start" changelog.d/ >"$tmp/listing" || die "cannot list changelog.d/ in $start"
fragments="$(tr '\n\000' ' \n' <"$tmp/listing" | LC_ALL=C awk '
  /^100/ { name = substr($0, index($0, "\t") + 1); if (name != "changelog.d/.gitkeep") print name }')"
case "$fragments" in
*[[:blank:]]*) die 'a changelog.d/ file name contains whitespace; rename it' ;;
esac
untracked="$(git ls-files --others -- changelog.d)" || die 'cannot list the untracked files of changelog.d/'
test -z "$untracked" || die "$untracked is not a tracked file of HEAD; commit or remove it first"
entry="$(git ls-tree "$start" -- CHANGELOG.md)" || die "cannot look up CHANGELOG.md in $start"
case "$entry" in
100*) ;;
*) die 'CHANGELOG.md is not a tracked file of HEAD, or is a link; commit it as a file first' ;;
esac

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

# 5. One commit on $start, through the signing wrapper, in a private worktree that holds the prepared files:
#    its own HEAD, index and files, the repository's objects and configuration. Commit hooks run there.
mkdir "$tmp/git" "$tmp/tree"
git rev-parse --path-format=absolute --git-common-dir >"$tmp/git/commondir"
printf '%s\n' "$start" >"$tmp/git/HEAD"
printf 'gitdir: %s\n' "$tmp/git" >"$tmp/tree/.git"
private() (
  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
  cd "$tmp/tree" && "$@"
)
private git read-tree "$start"
blob="$(git hash-object -w --no-filters "$tmp/CHANGELOG.md")"
private git update-index --cacheinfo "${entry%% *},$blob,CHANGELOG.md"
private git update-index --force-remove -- $fragments
private git checkout-index -q -a -u || die 'cannot write the prepared files to a temporary directory; nothing was published or touched'

tree="$(private git write-tree)"
msg="chore(release): assemble CHANGELOG for $ver"
private "$agent_git" "$repo" commit -m "$msg" </dev/null ||
  die 'not committed; CHANGELOG.md and changelog.d/ were not touched'
new="$(private git rev-parse HEAD)"
test "$(git rev-parse "$new^{tree}" "$new^@")" = "$(printf '%s\n' "$tree" "$start")" ||
  die 'the signing wrapper or a commit hook did not make exactly the prepared commit; nothing was published or touched'
test "$(git -c log.showSignature=false log -1 --format=%s "$new")" = "$msg" ||
  die 'the signing wrapper or a commit hook changed the subject of the prepared commit; nothing was published or touched'

# 6. Publish it. One ref transaction locks HEAD and its branch, so neither can move while the index and the files are
#    updated; it is committed last. Whatever fails before that is rolled back.
stage="$(mktemp -d "$(git rev-parse --absolute-git-dir)/changelog-assemble.XXXXXX")" # beside the checkout: mv is a rename
mkdir -p "$stage/old/changelog.d"
for v in "new $new" "old/CHANGELOG.md $start"; do
  git cat-file --filters "${v##* }:CHANGELOG.md" >"$stage/${v%% *}" || die 'cannot prepare CHANGELOG.md; nothing was published or touched'
  case "$entry" in 100755*) chmod +x "$stage/${v%% *}" ;; esac
done
cp -p "$stage/new" "$stage/install"
mkfifo "$tmp/to" "$tmp/from"

# From here a signal can stop a git command, which is then rolled back, but not this script.
trap '' HUP INT TERM PIPE
(
  trap - HUP INT TERM PIPE
  exec git update-ref -m "$msg" --stdin
) <"$tmp/to" >"$tmp/from" &
refs=$!
exec 3>"$tmp/to" 4<"$tmp/from"

# ask <commands> <answer>: sends them to the ref transaction, which must give that answer.
ask() {
  printf '%s\n' "$1" 2>/dev/null >&3 && read -r reply <&4 && test "$reply" = "$2"
}
# refuse <message>: drops the ref transaction, if it is still open, and stops.
refuse() {
  exec 3>&- 4<&-
  wait "$refs" || :
  die "$1"
}
at_start() {
  test "$(git symbolic-ref -q HEAD || :) $(git rev-parse HEAD)" = "$branch $start"
}
publish() {
  git read-tree -m -i "$start" "$new" &&
    mv -f "$stage/install" CHANGELOG.md || return 1
  for f in $fragments; do
    test ! -e "$f" || mv -f "$f" "$stage/old/$f" || return 1
  done
  ask commit 'commit: ok' || : # without an answer, the branch tells whether it was done
  git merge-base --is-ancestor "$new" "${branch:-HEAD}"
}
# roll_back: undoes what publish wrote and nothing else; an edit made meanwhile stays.
roll_back() {
  for try in 1 2 3 4 5; do
    ! git read-tree -m -i "$new" "$start" || break
    test "$try" = 5 || sleep 1
  done
  if ! test -e CHANGELOG.md || cmp -s CHANGELOG.md "$stage/new"; then
    mv -f "$stage/old/CHANGELOG.md" CHANGELOG.md || return 1
  fi
  for f in $fragments; do
    test -e "$f" || ! test -e "$stage/old/$f" || mv "$stage/old/$f" "$f" || return 1
  done
}

locked=no
if ask start 'start: ok' && ask "update HEAD $new $start
prepare" 'prepare: ok'; then locked=yes; fi
at_start || refuse "HEAD moved from ${branch:-a detached HEAD} at $start; nothing was published or touched, run it again"
test "$locked" = yes || refuse "cannot lock ${branch:-HEAD}; nothing was published or touched, run it again"
git update-index -q --refresh >/dev/null || : # a file that was only touched is no edit
git read-tree -n -m -u "$start" "$new" ||
  refuse 'nothing was published or touched; commit or stash the edits that are in the way, then run it again'
publish || {
  roll_back || {
    kept="$stage"
    stage=""
    refuse "nothing was published, but not every file could be put back; the originals are in $kept/old"
  }
  git update-index -q --refresh >/dev/null || :
  left="$(git --literal-pathspecs status --porcelain -- CHANGELOG.md $fragments)"
  test -z "$left" || refuse "nothing was published. These files were changed meanwhile; commit or stash them, then run it again:
$left"
  refuse 'nothing was published, and every file is as it was; run it again'
}
exec 3>&- 4<&-
wait "$refs" || :
git update-index -q --refresh >/dev/null || :
echo "Assembled CHANGELOG section $heading - $date; now run: make release-alpha VERSION=$ver"
