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
  # go env GOPATH prints the case directory; a go command that starts with $changed fails; any other does nothing.
  # shellcheck disable=SC2016 # The stub expands $1 and $2.
  printf '#!/bin/sh\n[ "$1 $2" != "env GOPATH" ] || echo "%s"\ncase "$1 $2" in "%s"*) exit 1 ;; esac\n' \
    "$dir" "${changed:--}" >"${dir:?}/path/go"
  chmod +x "$dir/path/go"
  for tool in golangci-lint actionlint gosec govulncheck staticcheck docker trivy; do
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
for target in lint gosec govulncheck staticcheck; do
  for command in 'env GOBIN' 'env GOPATH' 'env GOHOSTOS' 'install '; do
    expect fail "$target, go $command fails" "$target" - broken "$command"
  done
done
for target in gosec govulncheck staticcheck; do
  expect fail "$target reports a problem" "$target" "$target" broken "$target"
done

# installed_copy_runs <gobin|argument|gopath|windows> <directory name> <target> <tool>...: the target installs into the right
# directory and runs the copies it installed. gobin sets GOBIN in the environment, argument on the make command line;
# gopath leaves it empty and gives GOPATH two entries; windows does the same as a Windows go, with drive letters in the
# entries and ; between them. Every other bin directory holds an old copy.
installed_copy_runs() {
  local layout="$1" name="$2" target="$3" top dir log bin gobin='' gopath old tool out installs='' ok=yes
  local first second host_os=linux separator=:
  local arguments=()
  shift 3
  cases=$((cases + 1))
  top="$work/$cases"
  dir="$top/$name"
  log="$top/log"
  first="$dir/first"
  second="$dir/second"
  if [ "$layout" = windows ]; then
    host_os=windows
    separator=';'
    first="$dir/C:\\Users\\dev\\go"
    second="$dir/D:\\go"
  fi
  mkdir -p "$top/path" "$top/new" "$dir/gobin" "$first/bin" "$second/bin"
  : >"${log:?}"
  bin="$dir/gobin"
  gopath="$first"
  case "$layout" in
    gobin) gobin="$bin" ;;
    argument) arguments=("GOBIN=${bin//\$/\$\$}") ;; # make expands $ in an argument
    gopath | windows)
      bin="$first/bin"
      gopath="$first$separator$second"
      ;;
  esac
  for tool in "$@"; do
    installs+="install $bin"$'\n'
    stub "$top/new" "$tool" "$log" 0
    for old in "$dir/gobin" "$first/bin" "$second/bin"; do
      [ "$old" != "$bin" ] || continue
      printf '#!/bin/sh\necho "old %s" >>"%s"\n' "$tool" "$log" >"${old:?}/${tool:?}"
      chmod +x "$old/$tool"
    done
  done
  # Like go: install writes to GOBIN, or to bin in the first GOPATH entry when GOBIN is empty.
  cat >"${top:?}/path/go" <<'EOF'
#!/bin/sh
case "$1 $2" in
  'env GOBIN') printf '%s\n' "$GOBIN" ;;
  'env GOPATH') printf '%s\n' "$GOPATH" ;;
  'env GOHOSTOS') printf '%s\n' "$STUB_HOST_OS" ;;
  'install '*)
    dest="${GOBIN:-${GOPATH%%"$STUB_SEPARATOR"*}/bin}"
    tool="${2##*/}"
    tool="${tool%@*}"
    printf 'install %s\n' "$dest" >>"${STUB_TOP:?}/log"
    cp "$STUB_TOP/new/$tool" "$dest/$tool"
    ;;
esac
EOF
  chmod +x "$top/path/go"
  ln -s "$(command -v cp)" "$top/path/cp"
  out="$(GOBIN="$gobin" GOPATH="$gopath" STUB_TOP="$top" STUB_HOST_OS="$host_os" STUB_SEPARATOR="$separator" \
    PATH="$top/path" "$make_bin" --no-print-directory -C "$repo_root" "$target" ${arguments[@]+"${arguments[@]}"} 2>&1)" || ok=no
  for tool in "$@"; do
    grep -q -- "^$tool" "$log" || ok=no
  done
  ! grep -q '^old ' "$log" || ok=no
  [ "$(grep '^install ' "$log")" = "${installs%$'\n'}" ] || ok=no
  if [ "$ok" = yes ]; then
    echo "ok: $target runs the copy it installed ($layout, $name)"
  else
    echo "FAIL: $target does not install to and run from $bin ($layout, $name); ran:"$'\n'"$(cat "$log")"$'\n'"$out" >&2
    failures=$((failures + 1))
  fi
}

# shellcheck disable=SC2016 # A literal $USER in a directory name.
for name in plain 'a $USER "b'; do
  for layout in gobin argument gopath windows; do
    installed_copy_runs "$layout" "$name" lint golangci-lint actionlint
    installed_copy_runs "$layout" "$name" gosec gosec
    installed_copy_runs "$layout" "$name" govulncheck govulncheck
    installed_copy_runs "$layout" "$name" staticcheck staticcheck
  done
done

# A dry run must not run go.
mkdir -p "$work/dry"
stub "$work/dry" go "$work/dry/log" 0
: >"${work:?}/dry/log"
for target in test lint gosec govulncheck staticcheck; do
  if ! out="$(PATH="$work/dry:$PATH" "$make_bin" -n --no-print-directory -C "$repo_root" "$target" 2>&1)"; then
    echo "FAIL: make -n $target:"$'\n'"$out" >&2
    failures=$((failures + 1))
  elif [ -s "$work/dry/log" ]; then
    echo "FAIL: make -n $target runs: $(cat "$work/dry/log")" >&2
    failures=$((failures + 1))
    : >"${work:?}/dry/log"
  else
    echo "ok: make -n $target does not run go"
  fi
done

ci_yml="$repo_root/.github/workflows/ci.yml"
version_re='^v[0-9]+\.[0-9]+\.[0-9]+$'

# ci_version <variable>: prints the value ci.yml gives the variable; more than one definition prints several lines.
ci_version() {
  sed -nE "s/^ +$1: *['\"]?([^'\" ]*)['\"]? *\$/\1/p" "$ci_yml"
}

# The <module>@<version> of every pinned call.
pins=()

# pinned <target> <module path of the command> <version>: the target installs the tool at exactly this complete version.
pinned() {
  local target="$1" module="$2" want="$3" out got
  pins+=("$module@$want")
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

# The one install that names no tool: deps-latest raises the requirements in go.mod.
# shellcheck disable=SC2016 # Literal recipe text.
pins+=('$m@$V')

# unlisted_installs <makefile>: prints each <module>@<version> that the makefile, or a makefile it includes, gives to
# go install, get or run and that is not in pins. Make expands their whole text, so variables and called definitions
# are resolved.
unlisted_installs() {
  local probe="$work/probe.mk" text file
  local included=()
  # MAKEFILE_LIST names the makefile, then every makefile it includes at any depth, then the probe.
  # shellcheck disable=SC2016 # Makefile text.
  echo '$(info makefiles:$(MAKEFILE_LIST))' >"${probe:?}"
  text="$("$make_bin" -n --no-print-directory -C "$repo_root" -f "$1" -f "$probe" help)" || return 1
  text="$(sed -n 's/^makefiles: *//p' <<<"$text")"
  text="${text#"$1"}"
  read -ra included <<<"${text%"$probe"}"
  {
    echo 'define MAKEFILE_TEXT'
    for file in "$1" ${included[@]+"${included[@]}"}; do
      [[ "$file" = /* ]] || file="$repo_root/$file"
      sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba' -e '}' "$file" | sed '/^[[:space:]]*#/d' || return 1
      echo
    done
    # shellcheck disable=SC2016 # Makefile text.
    printf 'endef\n$(info $(MAKEFILE_TEXT))\n'
  } >"${probe:?}"
  text="$("$make_bin" -n --no-print-directory -C "$repo_root" -f "$1" -f "$probe" help)" || return 1
  { grep -oE '\bgo +(install|get|run) [^;&|]*' <<<"$text" || true; } | tr -d "\"'" |
    { grep -oE '[^[:space:]]+@[^[:space:]]*' || true; } | { grep -vxF -f <(printf '%s\n' "${pins[@]}") || true; }
}

# expect_unlisted <description> <makefile> <expected output>
expect_unlisted() {
  local got
  got="$(unlisted_installs "$2")" || got='make failed'
  if [ "$got" = "$3" ]; then
    echo "ok: $1"
  else
    echo "FAIL: $1: installs outside the pinned list: '$got', want '$3'" >&2
    failures=$((failures + 1))
  fi
}

expect_unlisted 'every install of the Makefile is pinned' "$repo_root/Makefile" ''
cp "$repo_root/Makefile" "$work/added.mk"
# shellcheck disable=SC2016 # Makefile text.
printf '\nX_VERSION := latest\nadded:\n\t@go install \\\n\t  example.com/x@$(X_VERSION)\n\t$(GOCMD) run example.com/y@$(X_VERSION) .\n' \
  >>"${work:?}/added.mk"
expect_unlisted 'an added tool at latest is named' "$work/added.mk" $'example.com/x@latest\nexample.com/y@latest'

cp "$repo_root/Makefile" "$work/including.mk"
printf '\ninclude %s\n' "$work/included.mk" >>"${work:?}/including.mk"
printf 'included:\n\t@go install example.com/x@latest\ninclude %s\n' "$work/nested.mk" >"${work:?}/included.mk"
# shellcheck disable=SC2016 # Makefile text.
printf 'Y_VERSION := latest\nnested:\n\t@go install example.com/y@$(Y_VERSION)\n' >"${work:?}/nested.mk"
expect_unlisted 'a tool at latest in an included makefile is named' "$work/including.mk" \
  $'example.com/x@latest\nexample.com/y@latest'

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all gate checks passed"
