#!/usr/bin/env bash
# Checks that GO_BUILD_TAGS reaches the go, lint and scan commands. Uses make -n only: nothing is built, tested or scanned.
# Run: bash make/build-tags_test.sh (or make test-build-tags)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/.." && pwd)"

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() {
  echo "ok: $*"
}

# A parent make passes its command-line variables down through MAKEFLAGS.
unset GO_BUILD_TAGS MAKEFLAGS MFLAGS

# check <target> <command> <flag> <own tags> <arguments>
# The dry run must print exactly "<command>[ <flag>=<own tags>,<GO_BUILD_TAGS>] <arguments>".
# The empty case is the command line from before GO_BUILD_TAGS existed.
check() {
  local target="$1" command="$2" flag="$3" own="$4" arguments="$5"
  local tags list want out
  for tags in '' 'x' 'x y'; do
    list="${tags// /,}"
    [ -z "$own" ] || list="$own${list:+,$list}"
    want="$command${list:+ $flag=$list} $arguments"
    if ! out="$(make -n --no-print-directory -C "$repo_root" "$target" GO_BUILD_TAGS="$tags" 2>&1)"; then
      fail "make -n $target GO_BUILD_TAGS='$tags': $out"
    elif grep -qxF -- "$want" <<<"$out"; then
      pass "$target GO_BUILD_TAGS='$tags': $command"
    else
      fail "$target GO_BUILD_TAGS='$tags': no line '$want' in:"$'\n'"$out"
    fi
  done
}

# Literal make -n output; the shell must not expand it.
# shellcheck disable=SC2016
{
  check build 'go build' -tags '' '-ldflags="-X main.Version=$VERSION" -o frost ./cmd/frost'
  check test 'go list' -tags '' "-f '{{if .TestGoFiles}}{{.ImportPath}}{{end}}' ./pkg/... | \\"
  check test $'\txargs -r go test' -tags '' '-v -race -timeout 60s'
  check coverage 'go test' -tags '' '-race -coverprofile=./coverage/coverage.out -covermode=atomic ./pkg/...'
  check integration-test 'go test' -tags integration '-race -timeout 300s ./test/transport/'
  check vet 'go vet' -tags '' './pkg/...'
  check lint '$(go env GOPATH)/bin/golangci-lint run' --build-tags '' '--timeout=5m ./...'
  check staticcheck '$(go env GOPATH)/bin/staticcheck' -tags '' './...'
  check security '$(go env GOPATH)/bin/gosec' -tags '' '-quiet -exclude=G101,G104,G115,G304,G306,G404 ./...'
  check security '$(go env GOPATH)/bin/govulncheck' -tags '' './...'
}

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all build-tags checks passed"
