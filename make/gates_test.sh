#!/usr/bin/env bash
# Checks that make lint and make security fail when a tool is missing or reports a problem.
# Every tool is a stub: nothing is installed, linted, built or scanned.
# The stubs stay in a new directory under TMPDIR, which is removed when the script exits.
# Run: bash make/gates_test.sh (or make test-gates)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/.." && pwd)"
make_bin="$(command -v make)"
work="$(mktemp -d)"
# The trap has its own variable: unlisted_cases has a local work, which an exit inside it would remove instead.
readonly work_root="$work"
trap 'rm -rf -- "${work_root:?}"' EXIT

# exit-with <status>: only fills the work directory and exits, for the check below that nothing stays under TMPDIR.
if [ "${1:-}" = exit-with ]; then
  mkdir -p "$work/1/bin"
  : >"${work:?}/1/log"
  exit "$2"
fi

failures=0
cases=0

# A parent make passes its command-line variables down through MAKEFLAGS. The caller's GOBIN must not reach the stubs.
unset GO_BUILD_TAGS MAKEFLAGS MFLAGS GOBIN

# removes_work_directory <exit status>: a run that exits with the status leaves nothing under TMPDIR.
removes_work_directory() {
  local want="$1" tmp="$work/tmp $1" got=0 left
  mkdir "$tmp"
  TMPDIR="$tmp" bash "$here/gates_test.sh" exit-with "$want" || got=$?
  left="$(ls -A "$tmp")"
  if [ "$got" = "$want" ] && [ -z "$left" ]; then
    echo "ok: a run that exits with $want removes its work directory"
  else
    echo "FAIL: a run that exits with $want: got status $got, left under TMPDIR: '$left'" >&2
    failures=$((failures + 1))
  fi
}

removes_work_directory 0
removes_work_directory 1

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

# refuses_empty_gopath <target> <host os> <gopath>: GOBIN is empty and go env GOPATH succeeds, but its first entry is empty.
# The target must fail and say why before it installs anything, because the entry's bin directory would be /bin.
refuses_empty_gopath() {
  local target="$1" host_os="$2" gopath="$3" dir log out got=pass
  cases=$((cases + 1))
  dir="$work/$cases"
  log="$dir/log"
  mkdir -p "$dir/path"
  : >"${log:?}"
  cat >"${dir:?}/path/go" <<'EOF'
#!/bin/sh
case "$1 $2" in
  'env GOBIN') echo ;;
  'env GOPATH') printf '%s\n' "$GOPATH" ;;
  'env GOHOSTOS') printf '%s\n' "$STUB_HOST_OS" ;;
  'install '*) printf 'install to %s\n' "$GOBIN" >>"${STUB_LOG:?}" ;;
esac
EOF
  chmod +x "$dir/path/go"
  out="$(GOPATH="$gopath" STUB_HOST_OS="$host_os" STUB_LOG="$log" PATH="$dir/path" \
    "$make_bin" --no-print-directory -C "$repo_root" "$target" 2>&1)" || got=fail
  if [ "$got" = fail ] && [ ! -s "$log" ] && [[ "$out" == *'first GOPATH entry'* ]]; then
    echo "ok: $target refuses an empty first GOPATH entry ($host_os, '$gopath')"
  else
    echo "FAIL: $target with an empty first GOPATH entry ($host_os, '$gopath'): got $got, ran: '$(cat "$log")'"$'\n'"$out" >&2
    failures=$((failures + 1))
  fi
}

for target in lint gosec govulncheck staticcheck; do
  refuses_empty_gopath "$target" linux ''
  refuses_empty_gopath "$target" linux ':/second'
  refuses_empty_gopath "$target" windows ''
  refuses_empty_gopath "$target" windows ';D:\go'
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

# drop_requirement_update: copies makefile text from stdin without the operand of go get "$m@$V" in the recipe of
# deps-latest, which raises the requirements in go.mod and installs no tool. The same operand anywhere else, or given to
# another go command, stays.
drop_requirement_update() {
  awk '
    /^[^\t]/ { recipe = /^deps-latest:/ }
    recipe { gsub(/go get "\$m@\$V"/, "go get ") }
    { print }
  '
}

# unlisted_installs <directory> <makefile>: runs make in the directory and prints each <module>@<version> that go install,
# get or run is given and that is not in pins, except the requirement update of deps-latest. It looks in two places:
# - the text of the makefile and of every makefile it includes, expanded by make, which also covers a branch or a
#   definition that no target reaches;
# - the commands make prints for each target on its own, because a target's variables also apply to its prerequisites.
# The makefile and its includes are named relative to the directory: a makefile name cannot hold a space.
unlisted_installs() (
  probe="$work/probe.mk"
  included=()
  cd "$1" || exit 1
  # MAKEFILE_LIST names the makefile, then every makefile it includes at any depth, then the probe.
  # shellcheck disable=SC2016 # Makefile text.
  echo '$(info makefiles:$(MAKEFILE_LIST))' >"${probe:?}"
  text="$("$make_bin" -n --no-print-directory -f "$2" -f "$probe" help)" || exit 1
  text="$(sed -n 's/^makefiles: *//p' <<<"$text")"
  text="${text#"$2"}"
  read -ra included <<<"${text%"$probe"}"
  {
    echo 'define MAKEFILE_TEXT'
    for file in "$2" ${included[@]+"${included[@]}"}; do
      join_lines <"$file" | sed '/^[[:space:]]*#/d' || exit 1
      echo
    done
    # shellcheck disable=SC2016 # Makefile text.
    printf 'endef\n$(info $(MAKEFILE_TEXT))\n'
  } >"${probe:?}"
  text="$("$make_bin" -n --no-print-directory -f "$2" -f "$probe" help)" || exit 1
  names="$(target_names "$2")" || exit 1
  while IFS= read -r name; do
    # -B: a target that is up to date prints its commands too.
    commands="$("$make_bin" -nB --no-print-directory -f "$2" "$name" </dev/null)" || exit 1
    # Written as a rule, so that drop_requirement_update knows the target.
    text+=$'\n'"$name:"$'\n'"$(join_lines <<<"$commands" | sed $'s/^/\t/')"
  done <<<"$names"
  text="$(drop_requirement_update <<<"$text")" || exit 1
  { grep -oE '\bgo +(install|get|run) [^;&|]*' <<<"$text" || true; } | tr -d "\"'" |
    { grep -oE '[^[:space:]]+@[^[:space:]]*' || true; } | { grep -vxF -f <(printf '%s\n' "${pins[@]}") || true; } |
    LC_ALL=C sort -u
)

# join_lines: copies stdin and joins each line that ends in a backslash with the next one.
join_lines() {
  sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba' -e '}'
}

# target_names <makefile>: prints every target make knows in the current directory. A pattern rule gives one target, with
# the stem "any".
target_names() {
  local database
  database="$(LC_ALL=C "$make_bin" -rnp --no-print-directory -f "$1" help)" || return 1
  awk '
    /^# (Implicit Rules|Files)$/ { rules = 1; next }
    /^# (Variables|Directories|Pattern-specific Variable Values|VPATH Search Paths)$/ { rules = 0 }
    rules && /^[^#\t :=][^:=]*:/ && previous != "# Not a target:" {
      sub(/:.*/, "")
      count = split($0, names, " ")
      for (i = 1; i <= count; i++) {
        if (names[i] ~ /^\.[A-Z_]+$/) continue
        gsub(/%/, "any", names[i])
        print names[i]
      }
    }
    { previous = $0 }
  ' <<<"$database" | sort -u
}

# expect_unlisted <description> <directory> <makefile> <expected output>
expect_unlisted() {
  local got
  got="$(unlisted_installs "$2" "$3")" || got='make failed'
  if [ "$got" = "$4" ]; then
    echo "ok: $1"
  else
    echo "FAIL: $1: installs outside the pinned list: '$got', want '$4'" >&2
    failures=$((failures + 1))
  fi
}

expect_unlisted 'every install of the Makefile is pinned' "$repo_root" Makefile ''

# unlisted_cases <directory for temporary files>: each case adds makefile text to a copy of the Makefile, or to a small
# makefile with a pinned lint target, which has fewer targets to run.
# shellcheck disable=SC2016 # Makefile text.
unlisted_cases() {
  local TMPDIR="$1" dir command golangci_lint=github.com/golangci/golangci-lint/v2/cmd/golangci-lint
  export TMPDIR
  mkdir -p "$TMPDIR"
  local work
  work="$(mktemp -d)"
  dir="$work/makefiles"
  mkdir "$dir"
  cp -R "$repo_root/make" "$dir/make"
  printf 'GOCMD=go\nGOLANGCI_LINT_VERSION := %s\nhelp:\n\t@echo help\nlint:\n\t@go install %s@$(GOLANGCI_LINT_VERSION)\n' \
    "$(ci_version GOLANGCI_LINT_VERSION)" "$golangci_lint" >"${dir:?}/small.mk"
  expect_unlisted "a small makefile with a pinned tool passes (${1##*/})" "$dir" small.mk ''

  cp "$dir/small.mk" "$dir/added.mk"
  printf '\nX_VERSION := latest\nadded:\n\t@go install \\\n\t  example.com/x@$(X_VERSION)\n\t$(GOCMD) run example.com/y@$(X_VERSION) .\n' \
    >>"${dir:?}/added.mk"
  expect_unlisted "an added tool at latest is named (${1##*/})" "$dir" added.mk $'example.com/x@latest\nexample.com/y@latest'

  cp "$dir/small.mk" "$dir/shell.mk"
  printf '\ndeps-latest:\n\t@go get "$$m@$$V"\n' >>"${dir:?}/shell.mk"
  expect_unlisted "the requirement update of deps-latest passes (${1##*/})" "$dir" shell.mk ''
  for command in install run get; do
    cp "$dir/shell.mk" "$dir/separate.mk"
    printf '\nseparate:\n\t@m=example.com/x; V=latest; go %s "$$m@$$V"\n' "$command" >>"${dir:?}/separate.mk"
    expect_unlisted "go $command of the deps-latest operand in another target is named (${1##*/})" "$dir" separate.mk '$m@$V'
  done
  for command in install run; do
    cp "$dir/shell.mk" "$dir/same.mk"
    printf '\t@go %s "$$m@$$V"\n' "$command" >>"${dir:?}/same.mk"
    expect_unlisted "go $command of the operand in deps-latest is named (${1##*/})" "$dir" same.mk '$m@$V'
  done
  cp "$dir/small.mk" "$dir/second.mk"
  printf '\ndeps-latest:\n\t@go get "$$m@$$V" example.com/x@latest\n' >>"${dir:?}/second.mk"
  expect_unlisted "a second operand in deps-latest is named (${1##*/})" "$dir" second.mk 'example.com/x@latest'

  cp "$dir/small.mk" "$dir/including.mk"
  printf '\ninclude included.mk\n' >>"${dir:?}/including.mk"
  printf 'included:\n\t@go install example.com/x@latest\ninclude nested.mk\n' >"${dir:?}/included.mk"
  printf 'Y_VERSION := latest\nnested:\n\t@go install example.com/y@$(Y_VERSION)\n' >"${dir:?}/nested.mk"
  expect_unlisted "a tool at latest in an included makefile is named (${1##*/})" "$dir" including.mk \
    $'example.com/x@latest\nexample.com/y@latest'

  cp "$repo_root/Makefile" "$dir/inherited.mk"
  printf '\nextra-lint: GOLANGCI_LINT_VERSION := latest\nextra-lint: lint\n' >>"${dir:?}/inherited.mk"
  expect_unlisted "a version a target gives its prerequisite is named (${1##*/})" "$dir" inherited.mk "$golangci_lint@latest"

  cp "$dir/small.mk" "$dir/pattern.mk"
  printf '\nextra-%%: GOLANGCI_LINT_VERSION := latest\nextra-%%: lint\n\t@echo $*\n' >>"${dir:?}/pattern.mk"
  expect_unlisted "a version a pattern rule gives its prerequisite is named (${1##*/})" "$dir" pattern.mk "$golangci_lint@latest"

  cp "$dir/small.mk" "$dir/existing.mk"
  printf '\nmake: GOLANGCI_LINT_VERSION := latest\nmake:\n\t@go install %s@$(GOLANGCI_LINT_VERSION)\n' "$golangci_lint" \
    >>"${dir:?}/existing.mk"
  expect_unlisted "a version for a target that is up to date is named (${1##*/})" "$dir" existing.mk "$golangci_lint@latest"
}

unlisted_cases "$work/plain"
unlisted_cases "$work/with space"

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all gate checks passed"
