#!/bin/bash
# macOS Bash 3.2, no network, no real cargo or login shell startup files.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fscc-install.XXXXXXXX")
trap '/bin/rm -r "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd -P)
home="$tmp/example home"
project="$home/projects/fscc project"
tools="$tmp/tools"
rc="$home/.zshrc"
start='# >>> fscc (interactive launcher) >>>'
end='# <<< fscc (interactive launcher) <<<'
mkdir -p "$project" "$home" "$tools"
cp "$root"/{install.sh,fscc.zsh,Cargo.toml,Cargo.lock} "$project/"
cp -R "$root/src" "$project/"
cd "$tmp"

# A disposable project lets this test run even during a real release build.
cat > "$tools/cargo" <<'STUB'
#!/bin/bash
set -eu
if [[ ${1-} == --version ]]; then echo 'cargo 1.93.0'; exit; fi
[[ $1 == build ]]
shift
release=0 locked=0 target=
while (( $# )); do
    case "$1" in
        --locked) locked=1 ;;
        --release) release=1 ;;
        --target-dir) shift; target=$1 ;;
    esac
    shift
done
[[ $release == 1 && $locked == 1 && $target == "$TEST_PROJECT/target" ]]
mkdir -p "$target/release"
printf '%s\n' '#!/bin/sh' 'echo "fscc 0.1.0"' > "$target/release/fscc"
chmod +x "$target/release/fscc"
STUB
chmod +x "$tools/cargo"

isolated() {
    /usr/bin/env -i HOME="$home" ZDOTDIR="$home" PATH="$tools:/usr/bin:/bin:/usr/sbin:/sbin" \
        TMPDIR="$tmp/" TEST_PROJECT="$project" CARGO_NET_OFFLINE=true "$@"
}
install_fscc() {
    isolated /bin/bash "$project/install.sh" "$@" >install.log 2>&1 || {
        cat install.log >&2
        return 1
    }
}
verify() {
    [[ $(grep -Fxc "$start" "$rc") == 1 && $(grep -Fxc "$end" "$rc") == 1 ]]
    [[ $(isolated "$home/.local/bin/fscc" --version) == 'fscc 0.1.0' ]]
    isolated /bin/zsh -fic '
        source "$HOME/.zshrc" || exit 1
        [[ $(fscc --version) == "fscc 0.1.0" && $(whence cc) == /usr/bin/cc ]]
    '
}

# Fresh home, then replace a stale checkout's launcher in an existing file.
install_fscc
verify
mkdir -p "$home/.config/claude-cc" "$home/.claude"
settings="$home/.claude/settings.json"
profiles="$home/.config/claude-cc/proxies.json"
printf '%s\n' '{"keep":true}' > "$settings"
printf '%s\n' '{"proxies":{"demo":"127.0.0.1:1080"}}' > "$profiles"
chmod 600 "$profiles"
cp "$settings" original-settings
cp "$profiles" original-profiles
mkdir -p "$home/projects/other"
touch "$home/projects/other/fscc.zsh"
current="source \"$project/fscc.zsh\""
relative='source "$HOME/projects/fscc project/fscc.zsh"'
braced='source "${HOME}/projects/fscc project/fscc.zsh"'
other='source "$HOME/projects/other/fscc.zsh"'
other_abs="source \"$home/projects/other/fscc.zsh\""
stale="source \"$tmp/old checkout/fscc.zsh\""
printf '%s\n' '# keep before' "$current" "$relative" "$braced" "$other" \
    "$start" "$stale" "$end" "$other_abs" '# keep after' > "$rc"
install_fscc
verify
for line in "$current" "$relative" "$braced" "$stale"; do
    if grep -qxF "$line" "$rc"; then echo 'stale launcher survived' >&2; exit 1; fi
done
grep -qxF "$other" "$rc"
grep -qxF "$other_abs" "$rc"
grep -qxF '# keep before' "$rc"
grep -qxF '# keep after' "$rc"
cp "$rc" installed
install_fscc
verify
cmp installed "$rc"

# A broken marker must not cause the installer to drop unrelated shell code.
for marker in "$start" "$end"; do
    printf '%s\n' "$marker" '# unrelated shell code' > "$rc"
    cp "$rc" broken
    if install_fscc 2>/dev/null; then echo 'unpaired marker accepted' >&2; exit 1; fi
    cmp broken "$rc"
done
mv "$tools/cargo" "$tools/cargo-disabled"
install_fscc --no-shell --prebuilt
cmp broken "$rc"
cmp original-settings "$settings"
cmp original-profiles "$profiles"
echo 'fscc install regression passed'
