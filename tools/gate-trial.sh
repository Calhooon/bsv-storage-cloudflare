#!/usr/bin/env bash
# A trial of the gate without a build: what a hosted job decides before it builds, and that a command
# which fails in a step fails the script.
#   tools/gate-trial.sh        prints one line a case; exit 1 where an answer is not the one wanted
# IT CANNOT TOUCH THE REPOSITORY IT IS CALLED FROM. It reads the commit checked out here once, to clone
# it, and then works only inside a folder of its own making, which it removes. Before its first use of
# git it clears every GIT_* variable, whatever a hook or a shell has set, and turns off the caller's
# own git settings and hooks.
# Run it after a change of the lists or the rules in tools/gate.sh, or of the deciding steps in ci.yml.
# It tries what is committed. It needs git and python3, no package.
set -euo pipefail
unset "${!GIT_@}"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
cd "$(dirname "$0")/.."
SRC=$PWD
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
git clone -q "$SRC" "$W/clone"
cd "$W/clone"
git config user.name trial
git config user.email trial@example.invalid
git config commit.gpgsign false
KIT=$(git rev-parse HEAD)
FAIL=0

# The text of ci.yml's own two steps. Every job must hold the same text of each, the documents step
# first after the checkout in all but scrub, and every later step of those must wait on its answer.
# The file is read by its layout (jobs at two spaces, their steps at four); another layout stops here.
python3 - "$W" <<'PY'
import re, sys, textwrap
text = open('.github/workflows/ci.yml').read().split('\njobs:\n')[1]
jobs = re.split(r'^  ([\w-]+):\n', text, flags=re.M)[1:]
jobs = dict(zip(jobs[::2], jobs[1::2]))
steps = {name: re.split(r'^    - ', job.split('\n    steps:\n')[1], flags=re.M)[1:] for name, job in jobs.items()}
assert len(jobs) == text.count('\n    steps:\n') == text.count('    runs-on: '), 'the jobs are not all read'
anchors = {}
for step in sum(steps.values(), []):
    if step.startswith('&'):
        name, body = step[1:].split('\n', 1)
        assert name not in anchors, f'{name}: two texts'
        anchors[name] = body
whole = lambda step: anchors[step.split()[0][1:]] if step.startswith('*') else step.split('\n', 1)[1] if step.startswith('&') else step
def run(step):
    lines = step.split('      run: |\n')[1].split('\n')
    end = next((i for i, line in enumerate(lines) if line and not line.startswith(' ' * 8)), len(lines))
    return textwrap.dedent('\n'.join(lines[:end])).rstrip('\n') + '\n'
docs, gate = set(), set()
for name, job in steps.items():
    job = [whole(step) for step in job]
    assert 'uses: actions/checkout@' in job.pop(0), f'{name}: the checkout is not first'
    if name != 'scrub':
        assert '      id: docs\n' in job[0], f'{name}: the documents step is not first'
        docs.add(run(job.pop(0)))
        for step in job[1:]:
            assert "\n      if: steps.docs.outputs.only != 'true'\n" in '\n' + step, f'{name}: a step does not wait'
    assert '--gate-changed' in job[0], f'{name}: no step says whether the gate changed'
    gate.add(run(job[0]))
assert len(docs) == len(gate) == 1, 'the jobs differ'
open(sys.argv[1] + '/docs.sh', 'w').write(docs.pop())
open(sys.argv[1] + '/gate.sh', 'w').write(gate.pop())
PY

# trial <label> <wanted> <the pull request's change> [<a change of its base>] [<base>] [<event>]
# wanted: builds or nothing, then the gate's answer: same, unknown, or how many of its own files are
# changed and which.
trial() {
  local base only gate got out
  git checkout -q -f --detach "$KIT" && git clean -fdq
  if [ -n "${4:-}" ]; then eval "$4"; git add -A; git commit -qm base; fi
  base=$(git rev-parse HEAD)
  eval "$3"
  git add -A
  git commit -qm change --allow-empty
  git checkout -q -f --detach "$(git commit-tree -p "$base" -p HEAD -m merge 'HEAD^{tree}')"
  export GITHUB_OUTPUT=$W/out DEFAULT_BRANCH=main GITHUB_BASE_REF=${5-main} GITHUB_EVENT_NAME=${6-pull_request}
  : >"$W/out"
  bash --noprofile --norc -eo pipefail "$W/docs.sh" >/dev/null 2>&1 || true
  if grep -qx 'only=true' "$W/out"; then only=nothing; else only=builds; fi
  out=$(bash --noprofile --norc -eo pipefail "$W/gate.sh" 2>/dev/null) || out='the step failed'
  case $out in
    '::warning title=This pull request changes the gate::'*)
      gate=${out#*that it changes: }
      gate=${gate/. Read each change line by line:/} ;;
    '::warning title=This pull request may change the gate::'*) gate=unknown ;;
    'The gate is unchanged.') gate=same ;;
    *) gate=$out ;;
  esac
  answer "$1" "$2" "$only $gate"
}

answer() {
  printf '%-44s %s\n' "$1" "$3"
  [ "$3" = "$2" ] || { echo "  wanted: $2"; FAIL=1; }
}

readme='echo line >>README.md'
trial 'the README' 'nothing same' "$readme"
trial 'a page of docs/' 'nothing same' 'mkdir -p docs; echo line >docs/page.md'
trial 'the wire specification' 'nothing same' 'echo line >>PROTOCOL.md'
trial 'DEPLOYMENT.md, which tests read' 'builds same' 'echo line >>DEPLOYMENT.md'
trial 'a page beside the tests' 'builds same' 'echo line >>tests/workerd/README.md'
trial 'the README, to another branch' 'builds same' "$readme" '' other
trial 'the README and a source file' 'builds same' "$readme; echo // >>src/lib.rs"
trial 'a source file moved into docs/' 'builds same' 'mkdir -p docs; git mv src/lib.rs docs/lib.md'
trial 'the manifest, the lock and build.rs' 'builds same' 'for f in Cargo.toml Cargo.lock build.rs; do echo >>$f; done'
trial 'no change at all' 'builds same' ':'
trial 'the script' 'builds 1 tools/gate.sh' 'echo "# line" >>tools/gate.sh'
trial 'the list of documents, and the README' 'builds 1 tools/gate.sh' "sed -i.bak \"s/^DOCS=.*/DOCS='.'/\" tools/gate.sh; rm tools/gate.sh.bak; $readme"
trial 'the scrub, and the README' 'builds 1 tools/scrub.sh' "echo '# line' >>tools/scrub.sh; $readme"
trial 'the workflow' 'builds 1 .github/workflows/ci.yml' 'echo "# line" >>.github/workflows/ci.yml'
trial 'the workflow moved away' 'builds 1 .github/workflows/ci.yml' 'mkdir -p docs; git mv .github/workflows/ci.yml docs/ci.md'
trial 'a name git escapes, under .github/' 'builds 1 ".github/\303\251.md"' 'echo line >.github/é.md'
trial 'a percent sign in a name' 'builds 1 .github/a%250Ab' 'echo line >.github/a%0Ab'
trial 'a nextest configuration' 'builds 1 .config/nextest.toml' 'mkdir -p .config; echo "[profile.default]" >.config/nextest.toml'
trial 'a Cargo configuration' 'builds 1 .cargo/config.toml' 'mkdir -p .cargo; echo "[term]" >.cargo/config.toml'
trial 'a Cargo configuration, in a folder' 'builds 1 tests/workerd/kit/.cargo/config.toml' 'mkdir -p tests/workerd/kit/.cargo; echo "[term]" >tests/workerd/kit/.cargo/config.toml'
trial 'the settings of npm, in a folder' 'builds 1 tests/workerd/.npmrc' ': >tests/workerd/.npmrc'
trial 'the locks of the packages beside' 'builds same' 'for f in tests/heap/Cargo.lock tests/workerd/package-lock.json; do echo >>$f; done'
trial 'a link in the place of a folder' 'builds 1 .config' 'ln -s docs .config'
trial 'a .gitmodules' 'builds 1 .gitmodules' ': >.gitmodules'
trial 'two .gitattributes' 'builds 2 .gitattributes, src/.gitattributes' ': >.gitattributes; : >src/.gitattributes'
trial 'the settings of rustfmt, in two folders' 'builds 2 rustfmt.toml, src/.rustfmt.toml' 'echo >>rustfmt.toml; : >src/.rustfmt.toml'
trial 'the settings of Clippy, in two folders' 'builds 2 .clippy.toml, src/clippy.toml' ': >.clippy.toml; : >src/clippy.toml'
trial 'a page named like a setting' 'nothing same' 'mkdir -p docs; echo line >docs/rustfmt.toml.md'
trial 'the README, a base without the script' 'builds unknown' "$readme" 'git rm -q tools/gate.sh'
trial 'the README, a base whose script fails' 'builds unknown' "$readme" 'echo "exit 3" >tools/gate.sh'
trial 'the README, on a push' 'builds unknown' "$readme" '' '' push

# The steps, with stand-ins for every tool: each command of each step fails in turn, and its failure
# must be the script's exit, under the script's own shell options and without `-e`. git is real.
git checkout -q -f --detach "$KIT" && git clean -fdq
git rev-parse --quiet --verify 'v0.3.0^{commit}' >/dev/null || git tag v0.3.0
mkdir -p "$W/bin" "$W/tools/bin"
cat >"$W/stand-in" <<'SH'
#!/usr/bin/env bash
# BROKEN is a pattern: the folder's name and the command that fails, with exit 9.
[[ "${PWD##*/}: ${0##*/} $*" != $BROKEN ]] || { echo broken >>"$W/broken"; exit 9; }
case "${0##*/} $*" in
  'cargo-nextest nextest --version') [ "$BROKEN" = old-nextest ] || echo "release: $NEXTEST" ;;
  'worker-build --version') [ "$BROKEN" = old-worker-build ] || echo "$WORKER_BUILD" ;;
  'worker-build --release --locked') [ "$BROKEN" != tracked-file ] || echo >>Cargo.lock ;;
  'cargo fmt '* | 'cargo clippy --locked '* | 'cargo check --locked '* | 'cargo fetch --locked') ;;
  'cargo test --locked '*' --doc' | 'cargo build --locked '* | 'cargo install --locked '*) ;;
  'cargo-nextest nextest run --locked '* | 'npm ci') ;;
  'node run.mjs worker') [ -d "${OLD_BUILD%/build/worker}" ] && [ -n "$RACE_BIN" ] ;;
  'node run.mjs store') ;;
  *) echo "no stand-in for: ${0##*/} $*" >&2; exit 70 ;;
esac
SH
chmod +x "$W/stand-in"
for tool in cargo node npm; do cp "$W/stand-in" "$W/bin/$tool"; done
for tool in cargo-nextest worker-build; do cp "$W/stand-in" "$W/tools/bin/$tool"; done
eval "$(grep -E '^(NEXTEST|WORKER_BUILD)=' tools/gate.sh)"
export W NEXTEST WORKER_BUILD

# breaks <what fails: a pattern, or a word the stand-ins know> <wanted exit> <step> [<step>]
breaks() {
  local options code wanted
  for options in -euo -uo; do
    git checkout -q -f "$KIT" -- .
    if [ "$options" = -uo ]; then
      sed 's/^set -euo pipefail$/set -uo pipefail/' tools/gate.sh >"$W/edited"
      cat "$W/edited" >tools/gate.sh
      git commit -qam options
    fi
    rm -rf "$W/runner" "$W/broken"
    mkdir "$W/runner"
    if [ "$1" = worktree ]; then mkdir "$W/runner/old"; : >"$W/runner/old/file"; fi
    code=0
    BROKEN=$1 PATH=$W/bin:$PATH GITHUB_ACTIONS=true RUNNER_TEMP=$W/runner GATE_TOOLS=$W/tools \
      CARGO_TARGET_DIR=$W/target tools/gate.sh "${@:3}" >"$W/log" 2>&1 || code=$?
    # A pattern that met no command, or a second command run after the first had failed, is a fault.
    wanted=
    if [ "$2" = 9 ]; then wanted=' once'; fi
    answer "set $options, fails: $1" "exit $2$wanted" "exit $code$([ ! -f "$W/broken" ] || sed 's/^broken$/ once/;2,$s/.*/ more/' "$W/broken" | tr -d '\n')"
    git checkout -q -f --detach "$KIT"
  done
}

breaks '*: cargo fmt -p bsv-storage-cloudflare *' 9 fmt
breaks '*: cargo fmt *tests/heap/*' 9 fmt
breaks '*: cargo fmt *tests/compat/*' 9 fmt
breaks '*: cargo clippy * --workspace *' 9 clippy
breaks '*: cargo clippy *tests/heap/*' 9 clippy
breaks '*: cargo clippy *tests/compat/*' 9 clippy
breaks '*: cargo clippy * wasm32-unknown-unknown *' 9 clippy
breaks '*: cargo fetch *' 9 test
breaks '*: cargo install *cargo-nextest@*' 9 test
breaks '*: cargo-nextest nextest run * --retries 0 --workspace' 9 test
breaks '*: cargo-nextest nextest run *tests/heap/*' 9 test
breaks '*: cargo-nextest nextest run *tests/compat/*' 9 test
breaks '*: cargo test * --doc' 9 test
breaks old-nextest 1 test
breaks '*: cargo check *' 9 wasm32
breaks '*: cargo install *worker-build@*' 9 wasm32
breaks 'clone: worker-build --release *' 9 wasm32
breaks old-worker-build 1 wasm32
breaks tracked-file 1 wasm32
breaks 'clone: worker-build --release *' 9 workerd
breaks 'kit: worker-build *' 9 workerd
breaks 'wallet: worker-build *' 9 workerd
breaks worktree 128 workerd
breaks 'old: worker-build *' 9 workerd
breaks '*: cargo build * race' 9 workerd
breaks '*: npm ci' 9 workerd
breaks '*: node run.mjs worker' 9 workerd
breaks '*: node run.mjs store' 9 workerd
breaks nothing 0 fmt clippy test wasm32 workerd
exit "$FAIL"
