#!/usr/bin/env bash
# Checks that make lint and make security fail when a tool is missing or reports a problem.
# Every tool is a stub: nothing is installed, linted, built or scanned.
# The stubs stay in a new directory under TMPDIR.
# Run: bash make/gates_test.sh (or make test-gates)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/.." && pwd)"
make_bin="$(command -v make)"
work="$(mktemp -d)"

failures=0
cases=0

# A parent make passes its command-line variables down through MAKEFLAGS.
unset GO_BUILD_TAGS MAKEFLAGS MFLAGS

# stub <directory> <tool> <log> <exit status>: the stub logs its arguments, then exits.
stub() {
  printf '#!/bin/sh\necho "%s $*" >>"%s"\nexit %s\n' "$2" "$3" "$4" >"$1/$2"
  chmod +x "$1/$2"
}

# expect <pass|fail> <description> <target> <log line, or -> [missing|broken] [tool]
# The log line is the start of a command that must have run.
expect() {
  local want="$1" what="$2" target="$3" line="$4" state="${5:-}" changed="${6:-}"
  local got=pass out tool status dir log
  cases=$((cases + 1))
  dir="$work/$cases"
  log="$dir/log"
  mkdir -p "$dir/path" "$dir/bin"
  : >"$log"
  # go env GOPATH prints the case directory; any other go command does nothing.
  # shellcheck disable=SC2016 # The stub expands $1.
  printf '#!/bin/sh\nif [ "$1" = env ]; then echo "%s"; fi\n' "$dir" >"$dir/path/go"
  chmod +x "$dir/path/go"
  for tool in golangci-lint actionlint gosec govulncheck docker trivy; do
    status=0
    if [ "$tool" = "$changed" ]; then
      [ "$state" != missing ] || continue
      status=1
    fi
    case "$tool" in
      docker | trivy) stub "$dir/path" "$tool" "$log" "$status" ;;
      *) stub "$dir/bin" "$tool" "$log" "$status" ;;
    esac
  done
  # PATH holds the stubs only, so an installed tool cannot stand in for a missing one.
  out="$(PATH="$dir/path" "$make_bin" --no-print-directory -C "$repo_root" "$target" 2>&1)" || got=fail
  if [ "$got" != "$want" ]; then
    echo "FAIL: $what: want $want, got $got:"$'\n'"$out" >&2
    failures=$((failures + 1))
  elif [ "$line" != - ] && ! grep -q -- "^$line" "$log"; then
    echo "FAIL: $what: '$line' did not run; ran:"$'\n'"$(cat "$log")" >&2
    failures=$((failures + 1))
  else
    echo "ok: $what"
  fi
}

expect pass 'lint runs golangci-lint' lint 'golangci-lint run'
expect pass 'lint runs actionlint' lint 'actionlint'
expect fail 'lint, golangci-lint reports a problem' lint 'golangci-lint run' broken golangci-lint
expect fail 'lint, actionlint reports a problem' lint 'actionlint' broken actionlint
expect fail 'lint without actionlint' lint 'golangci-lint run' missing actionlint
expect pass 'security runs the filesystem scan' security 'trivy fs'
expect pass 'security runs the image scan' security 'trivy image'
expect fail 'security without trivy' security 'govulncheck' missing trivy
expect fail 'security without docker' security 'trivy fs' missing docker
expect fail 'security, trivy reports a finding' security 'trivy fs' broken trivy
expect fail 'trivy without trivy' trivy - missing trivy
expect fail 'trivy-image without trivy' trivy-image - missing trivy
expect fail 'trivy-image without docker' trivy-image - missing docker

# pinned <target> <module path of the command>: the target installs the tool at a version, never @latest.
pinned() {
  local target="$1" module="$2" out
  if ! out="$("$make_bin" -n --no-print-directory -C "$repo_root" "$target" 2>&1)"; then
    echo "FAIL: make -n $target:"$'\n'"$out" >&2
    failures=$((failures + 1))
  elif grep -qF '@latest' <<<"$out" || ! grep -qE "go install $module@v[0-9]" <<<"$out"; then
    echo "FAIL: $target does not install $module at a pinned version:"$'\n'"$out" >&2
    failures=$((failures + 1))
  else
    echo "ok: $target pins $module"
  fi
}

pinned lint github.com/golangci/golangci-lint/v2/cmd/golangci-lint
pinned lint github.com/rhysd/actionlint/cmd/actionlint
pinned gosec github.com/securego/gosec/v2/cmd/gosec
pinned govulncheck golang.org/x/vuln/cmd/govulncheck
pinned staticcheck honnef.co/go/tools/cmd/staticcheck

# Any other target: no install line of the Makefile may name @latest.
if grep -nE 'go (install|get|run) .*@latest' "$repo_root/Makefile" >&2; then
  echo 'FAIL: the Makefile installs a tool @latest' >&2
  failures=$((failures + 1))
else
  echo 'ok: the Makefile installs no tool @latest'
fi

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all gate checks passed"
