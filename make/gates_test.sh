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

# A parent make passes its command-line variables down through MAKEFLAGS. The caller's GOBIN must not reach the stubs.
unset GO_BUILD_TAGS MAKEFLAGS MFLAGS GOBIN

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
  # shellcheck disable=SC2016 # The stub expands $1 and $2.
  printf '#!/bin/sh\nif [ "$1 $2" = "env GOPATH" ]; then echo "%s"; fi\n' "$dir" >"$dir/path/go"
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

# installed_copy_runs <gobin|gopath> <target> <tool>...: the target runs the copies it installed.
# gobin sets GOBIN; gopath leaves it empty and gives GOPATH two entries. Every other bin directory holds an old copy.
installed_copy_runs() {
  local layout="$1" target="$2" dir log bin gobin='' gopath old tool out ok=yes
  shift 2
  cases=$((cases + 1))
  dir="$work/$cases"
  log="$dir/log"
  mkdir -p "$dir/path" "$dir/new" "$dir/gobin" "$dir/first/bin" "$dir/second/bin"
  : >"${log:?}"
  bin="$dir/first/bin"
  gopath="$dir/first:$dir/second"
  if [ "$layout" = gobin ]; then
    gopath="$dir/first"
    gobin="$dir/gobin"
    bin="$gobin"
  fi
  for tool in "$@"; do
    stub "$dir/new" "$tool" "$log" 0
    for old in "$dir/gobin" "$dir/first/bin" "$dir/second/bin"; do
      [ "$old" != "$bin" ] || continue
      printf '#!/bin/sh\necho "old %s" >>"%s"\n' "$tool" "$log" >"${old:?}/${tool:?}"
      chmod +x "$old/$tool"
    done
  done
  # Like go: install writes to GOBIN, or to bin in the first GOPATH entry when GOBIN is empty.
  cat >"${dir:?}/path/go" <<EOF
#!/bin/sh
case "\$1 \$2" in
  'env GOBIN') echo "\$GOBIN" ;;
  'env GOPATH') echo "$gopath" ;;
  'install '*)
    tool="\${2##*/}"
    tool="\${tool%@*}"
    "$(command -v cp)" "$dir/new/\$tool" "\${GOBIN:-$dir/first/bin}/\$tool"
    ;;
esac
EOF
  chmod +x "$dir/path/go"
  out="$(GOBIN="$gobin" PATH="$dir/path" "$make_bin" --no-print-directory -C "$repo_root" "$target" 2>&1)" || ok=no
  for tool in "$@"; do
    grep -q -- "^$tool" "$log" || ok=no
  done
  ! grep -q '^old ' "$log" || ok=no
  if [ "$ok" = yes ]; then
    echo "ok: $target runs the copy it installed ($layout)"
  else
    echo "FAIL: $target does not run the copy it installed ($layout); ran:"$'\n'"$(cat "$log")"$'\n'"$out" >&2
    failures=$((failures + 1))
  fi
}

for layout in gobin gopath; do
  installed_copy_runs "$layout" lint golangci-lint actionlint
  installed_copy_runs "$layout" gosec gosec
  installed_copy_runs "$layout" govulncheck govulncheck
  installed_copy_runs "$layout" staticcheck staticcheck
done

# A target that runs no installed tool must not ask go for the tool directory.
mkdir -p "$work/lazy"
stub "$work/lazy" go "$work/lazy/log" 0
: >"${work:?}/lazy/log"
if ! out="$(PATH="$work/lazy:$PATH" "$make_bin" -n --no-print-directory -C "$repo_root" test 2>&1)"; then
  echo "FAIL: make -n test:"$'\n'"$out" >&2
  failures=$((failures + 1))
elif [ -s "$work/lazy/log" ]; then
  echo "FAIL: make -n test runs: $(cat "$work/lazy/log")" >&2
  failures=$((failures + 1))
else
  echo 'ok: make -n test does not resolve the tool directory'
fi

ci_yml="$repo_root/.github/workflows/ci.yml"
version_re='^v[0-9]+\.[0-9]+\.[0-9]+$'

# ci_version <variable>: prints the value ci.yml gives the variable; more than one definition prints several lines.
ci_version() {
  sed -nE "s/^ +$1: *['\"]?([^'\" ]*)['\"]? *\$/\1/p" "$ci_yml"
}

# pinned <target> <module path of the command> <version>: the target installs the tool at exactly this complete version.
pinned() {
  local target="$1" module="$2" want="$3" out got
  if ! [[ "$want" =~ $version_re ]]; then
    echo "FAIL: $module: no complete version to compare with, got '$want'" >&2
    failures=$((failures + 1))
    return
  fi
  if ! out="$("$make_bin" -n --no-print-directory -C "$repo_root" "$target" 2>&1)"; then
    echo "FAIL: make -n $target:"$'\n'"$out" >&2
    failures=$((failures + 1))
    return
  fi
  got="$(sed -nE "s|.*go install $module@([^ ]*).*|\1|p" <<<"$out")"
  if [ "$got" != "$want" ]; then
    echo "FAIL: $target installs $module at '$got', want $want" >&2
    failures=$((failures + 1))
  else
    echo "ok: $target pins $module at $want"
  fi
}

pinned lint github.com/golangci/golangci-lint/v2/cmd/golangci-lint "$(ci_version GOLANGCI_LINT_VERSION)"
pinned lint github.com/rhysd/actionlint/cmd/actionlint "$(ci_version ACTIONLINT_VERSION)"
pinned gosec github.com/securego/gosec/v2/cmd/gosec "$(ci_version GOSEC_VERSION)"
pinned govulncheck golang.org/x/vuln/cmd/govulncheck "$(ci_version GOVULNCHECK_VERSION)"
# ci.yml installs staticcheck @latest, so it names no version to read.
pinned staticcheck honnef.co/go/tools/cmd/staticcheck v0.8.2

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
