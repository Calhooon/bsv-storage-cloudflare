#!/usr/bin/env bash
# The gate: every command a pull request must pass, each written here and nowhere else.
#   tools/gate.sh                  every step, in the order of --list; stops at the first that fails
#   tools/gate.sh <step> [step]    those steps alone; each hosted job runs the step of its own name
#   tools/gate.sh --list           the steps
#   tools/gate.sh --plan <step>    the versions a hosted job sets up, as name=value lines
#   tools/gate.sh --docs-only      true where a hosted job has nothing to build, else false; a job
#                                  asks the copy its pull request is to merge into, not its own
#   tools/gate.sh --gate-changed   true where a pull request changes the gate itself, then the files
#                                  it changes there, one a line; else false; asked of the same copy
# It needs git, python3, rustup, and for `workerd` Node and npm. The other tools are installed at the
# versions below into GATE_TOOLS (an absolute path; default: gate-tools in the target directory),
# never into ~/.cargo.
set -euo pipefail

# The pinned versions: a change here moves the desk, the hosted jobs and their caches together.
RUST=1.95.0
NODE=22.12.0 # the hosted jobs' Node; at a desk, this or a later one
NEXTEST=0.9.150
WORKER_BUILD=0.8.4 # goes with the worker crate in Cargo.lock

STEPS=(scrub fmt clippy test wasm32 workerd)

# The documents: a pull request to the default branch that changes nothing else builds nothing. An
# allow list, so a file it does not name builds. No test and no build reads one of these; a test or
# a build that opens a document takes it off this list in the same pull request (DEPLOYMENT.md is
# read by src/ready.rs, src/renewal.rs and tests/workerd/run.mjs, so it is not here). A change of
# this list, or of docs_only below, counts once it is on the default branch.
DOCS='^(README|CHANGELOG|PROTOCOL|BLOCKED|FUZZ-PLAN|OVERLAY-MAINNET-INTEGRATION|PARITY-(CLAIMS|PROGRESS|ROADMAP|STATUS)|PLAN-final-three)\.md$|^docs/[^/]+\.md$'

# The gate's own files: a pull request that changes one names it in every job, for a person to read.
# The rule that makes the list: every file whose change can alter what the steps run or how they
# judge, and that is not itself built and tested by them. So the manifests, the locks, build.rs, src/,
# tests/, migrations/ and the wrangler files are not on it: they are always built whole. A folder is
# named whole, also where a link or a submodule stands in its place; a file or a folder that its tool
# looks for in every folder is named in every folder. (A quote opens and closes a name that git had to
# escape.) A change of this list counts once it is merged.
GATE='^"?((tools|\.github)(/|"?$)|\.gitmodules"?$|(.*/)?((\.config|\.cargo)(/|"?$)|(\.gitattributes|\.npmrc|\.?(rustfmt|clippy)\.toml)"?$))'

# The steps. In one of several commands each command but the last ends in `|| return`, so that the
# first failure is the step's own, whatever the shell's options and however the step is called.

# The tree, and the lines added since the base: a pull request's or a push's base (BASE_SHA), the
# previous release on a tag, origin/main at a desk; the whole history where that base is not here.
step_scrub() {
  local base=${BASE_SHA-origin/main}
  if [ "${REF_TYPE:-}" = tag ]; then
    base=--tag
  elif [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    base=--all
  fi
  tools/scrub.sh "$base"
}

# tests/heap and tests/compat are packages of their own, outside the workspace, each with its lock.
step_fmt() {
  cargo fmt -p bsv-storage-cloudflare -p parity -- --check || return
  cargo fmt --manifest-path tests/heap/Cargo.toml -- --check || return
  cargo fmt --manifest-path tests/compat/Cargo.toml -p compat -- --check
}

# The host's build covers every package, wasm32's the Worker's.
step_clippy() {
  cargo clippy --locked --workspace --all-targets --all-features -- -D warnings || return
  cargo clippy --locked --manifest-path tests/heap/Cargo.toml --all-targets --all-features -- -D warnings || return
  cargo clippy --locked --manifest-path tests/compat/Cargo.toml -p compat --all-targets --all-features -- -D warnings || return
  cargo clippy --locked --target wasm32-unknown-unknown --all-targets --all-features -- -D warnings
}

# tests/claims_store.rs reads the middleware's source through `cargo metadata --locked --offline`,
# which resolves every platform's packages; a cold registry cache holds only the host build's, so the
# whole locked graph is fetched first. The workspace holds the only library with doc tests.
step_test() {
  cargo fetch --locked || return
  install_nextest || return
  run_nextest --workspace || return
  run_nextest --manifest-path tests/heap/Cargo.toml --release || return
  run_nextest --manifest-path tests/compat/Cargo.toml --workspace || return
  cargo test --locked --workspace --doc
}

step_wasm32() {
  cargo check --locked --target wasm32-unknown-unknown || return
  build_worker
}

# The Worker on workerd (tests/workerd, Miniflare, nothing deployed): the Worker as wasm32 builds it,
# the two stand-ins, the build of v0.3.0 the suite runs beside (OLD_BUILD) and the race client; then
# the suite's two stages as its README runs them. The stand-ins and v0.3.0 each build in their own
# target directory. Miniflare is the one of tests/workerd/package-lock.json.
step_workerd() {
  local package old=${RUNNER_TEMP:-$CARGO_TARGET_DIR}/old
  build_worker || return
  for package in tests/workerd/kit tests/workerd/wallet; do
    build_apart "$package" || return
  done
  [ -e "$old/.git" ] || git worktree add --force "$old" v0.3.0 || return
  build_apart "$old" || return
  cargo build --locked -p parity --bin race || return
  (cd tests/workerd && npm ci) || return
  (cd tests/workerd && OLD_BUILD=$old/build/worker RACE_BIN=$CARGO_TARGET_DIR/debug/race node run.mjs worker) || return
  (cd tests/workerd && node run.mjs store)
}

# What the steps share.

# Every nextest run. A default filter leaves no test out and a failing test is not retried. nextest
# is given an empty configuration file in place of the repository's .config/nextest.toml; a change
# of that one is still a change of the gate's own files (GATE) and carries the warning.
run_nextest() {
  local config=$CARGO_TARGET_DIR/nextest-empty.toml
  : >"$config" || return
  "$TOOLS/bin/cargo-nextest" nextest run --locked --no-fail-fast --config-file "$config" \
    --ignore-default-filter --retries 0 "$@"
}

# The release build, which must leave tracked files alone. In a hosted job (GitHub sets
# GITHUB_ACTIONS=true in every one) no tracked file may differ from the commit afterwards; at a desk
# each must be as the build found it, so a person may have edits in hand.
build_worker() {
  local before after
  before=$(git diff --ignore-submodules=none HEAD | git hash-object --stdin) || return
  install_worker_build || return
  "$TOOLS/bin/worker-build" --release --locked || return
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    git diff --exit-code --ignore-submodules=none HEAD
    return
  fi
  after=$(git diff --ignore-submodules=none HEAD | git hash-object --stdin) || return
  if [ "$before" != "$after" ]; then
    git diff --ignore-submodules=none HEAD
    echo 'gate: the build changed a tracked file' >&2
    return 1
  fi
}

# build_apart <folder>: the release build of the package there, in that package's own target directory.
build_apart() {
  (cd "$1" && unset CARGO_TARGET_DIR && "$TOOLS/bin/worker-build" --release --locked)
}

# Each tool is installed where its version is missing, then asked its version before it is used.
# cargo install does nothing where its record already names the version asked for.
install_nextest() {
  cargo install --locked --root "$TOOLS" "cargo-nextest@$NEXTEST" || return
  check_version cargo-nextest "$NEXTEST" "$TOOLS/bin/cargo-nextest" nextest --version
}
install_worker_build() {
  cargo install --locked --root "$TOOLS" "worker-build@$WORKER_BUILD" || return
  check_version worker-build "$WORKER_BUILD" "$TOOLS/bin/worker-build" --version
}

# check_version <tool> <pinned version> <command that prints the tool's own>: the answer is that
# version alone, or holds it on a line `release: <version>`, as nextest's does.
check_version() {
  local tool=$1 pin=$2 have
  shift 2
  have=$("$@") || have=
  have=${have##*release: }
  have=${have%%$'\n'*}
  if [ "$have" != "$pin" ]; then
    echo "gate: $tool in $TOOLS says it is '$have', not $pin; remove it there, or its cache entry" >&2
    return 1
  fi
  echo "gate: $tool is $have"
}

# For a hosted job: the versions its setup installs, and the part of its cache's key that names its
# tools and their versions.
plan() {
  local tools=
  case $1 in
    test) tools=-nextest-$NEXTEST ;;
    wasm32 | workerd) tools=-worker-build-$WORKER_BUILD ;;
  esac
  echo "rust=$RUST"
  echo "node=$NODE"
  echo "tools=gate-tools-$(uname -s)-$(uname -m)$tools"
}

# The files a pull request changes, from its merge commit: a rename as both its names, a submodule
# as its folder. It fails on anything else.
changed_files() {
  [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || return 1
  git rev-parse --quiet --verify 'HEAD^2' >/dev/null || return 1
  git diff --name-only --no-renames --ignore-submodules=none 'HEAD^1' HEAD
}

# True only for the merge commit of a pull request to the default branch (DEFAULT_BRANCH, which the
# workflow takes from the event) whose every changed file is a document. Whatever is missing
# or cannot be read counts as a change that builds.
docs_only() {
  local changed other=0
  [ -n "${DEFAULT_BRANCH:-}" ] || return 1
  [ "${GITHUB_BASE_REF:-}" = "$DEFAULT_BRANCH" ] || return 1
  changed=$(changed_files) || return 1
  [ -n "$changed" ] || return 1
  grep -qvE "$DOCS" <<<"$changed" || other=$?
  [ "$other" -eq 1 ] # 1: no line outside the list; 0: there is one; 2: grep failed
}

# Prints false, or true and the changed files of GATE; fails, printing neither, where it cannot tell.
gate_changed() {
  local changed files found=0
  changed=$(changed_files) || return 1
  files=$(grep -E "$GATE" <<<"$changed") || found=$?
  case $found in
    0) printf 'true\n%s\n' "$files" ;;
    1) echo false ;;
    *) return 1 ;;
  esac
}

known() {
  case " ${STEPS[*]} " in
    *" ${1:-none} "*) ;;
    *) echo "gate: no step '${1:-}'; the steps are: ${STEPS[*]}" >&2; exit 64 ;;
  esac
}

# Before the cd: a hosted job runs these two from a copy that is in no folder.
case ${1:-} in
  --docs-only) if docs_only; then echo true; else echo false; fi; exit ;;
  --gate-changed) gate_changed; exit ;;
esac

cd "$(dirname "$0")/.."
case ${1:-} in
  --list) printf '%s\n' "${STEPS[@]}"; exit ;;
  --plan) known "${2:-}"; plan "$2"; exit ;;
esac
[ $# -gt 0 ] || set -- "${STEPS[@]}"
for step in "$@"; do known "$step"; done

export RUSTUP_TOOLCHAIN=$RUST
mkdir -p "${CARGO_TARGET_DIR:=target}"
CARGO_TARGET_DIR=$(cd "$CARGO_TARGET_DIR" && pwd)
export CARGO_TARGET_DIR
TOOLS=${GATE_TOOLS:-$CARGO_TARGET_DIR/gate-tools}

for step in "$@"; do
  echo "gate: $step"
  SECONDS=0
  # The step answers for itself, and its failure is the script's: this does not lean on `set -e`.
  "step_$step" || exit
  echo "gate: $step passed in ${SECONDS}s"
done
