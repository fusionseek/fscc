#!/bin/bash
# macOS ships Bash 3.2. Do not depend on Homebrew or GNU utilities.
set -euo pipefail

fail() { printf '安装失败：%s\n' "$*" >&2; exit 1; }
usage() {
  cat <<'HELP'
用法：./install.sh [--no-shell] [--prebuilt]
  默认编译并安装到 ~/.local/bin/fscc，更新交互式 zsh 入口。
  --no-shell  不修改 zsh 配置
  --prebuilt  直接使用本项目 target/release/fscc，跳过编译
  -h, --help  显示本说明
HELP
}

setup_shell=1
build=1
for arg in "$@"; do
  case "$arg" in
    --no-shell) setup_shell=0 ;;
    --prebuilt) build=0 ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

[[ $(uname -s) == Darwin ]] || fail '仅支持 macOS'
[[ -x /usr/bin/sandbox-exec ]] || fail '本机缺少 /usr/bin/sandbox-exec，无法启用网络隔离'
[[ $HOME == /* && $HOME != / ]] || fail '请用当前用户的 HOME 目录安装'
project=$(cd -P -- "$(dirname -- "$0")" && pwd)
bin_dir="$HOME/.local/bin"
dest="$bin_dir/fscc"
rc="${ZDOTDIR:-$HOME}/.zshrc"
cd "$project"

if (( build )); then
  if ! command -v cargo >/dev/null && [[ -x "$HOME/.cargo/bin/cargo" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  fi
  command -v cargo >/dev/null || fail '请先安装 Rust 和 Cargo，或用 --prebuilt 安装已编译的版本'
  cargo build --release --locked --target-dir "$project/target"
fi
artifact="$project/target/release/fscc"
[[ -x "$artifact" && -f "$artifact" ]] || fail "未找到可执行文件 $artifact"
[[ ! -L "$dest" && ( ! -e "$dest" || -f "$dest" ) ]] || fail "$dest 不是普通文件，已保留"
mkdir -p "$bin_dir"
binary_tmp=
rc_tmp=
cleanup() {
  if [[ -n $binary_tmp && -f $binary_tmp ]]; then unlink "$binary_tmp"; fi
  if [[ -n $rc_tmp && -f $rc_tmp ]]; then unlink "$rc_tmp"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

binary_tmp=$(mktemp "$bin_dir/.fscc.XXXXXXXX")
install -m 755 "$artifact" "$binary_tmp"
version=$("$binary_tmp" --version) || fail '程序无法运行，请检查 macOS 架构或重新编译'
[[ $version == 'fscc '* ]] || fail '程序版本校验失败'

if (( setup_shell )); then
  # Resolve a dotfiles symlink before staging the update beside the real file.
  if [[ -L $rc ]]; then
    [[ -f $rc ]] || fail "$rc 链接无效，可使用 --no-shell"
    rc=$(/bin/zsh -fc 'print -r -- ${1:A}' _ "$rc")
  fi
  [[ ! -e $rc || -f $rc ]] || fail "$rc 不是普通文件"
  rc_tmp=$(mktemp "$(dirname "$rc")/.fscc-zshrc.XXXXXXXX")
  input=/dev/null
  if [[ -f $rc ]]; then
    cp -p "$rc" "$rc_tmp"
    input=$rc
  fi
  block='# >>> fscc (interactive launcher) >>>
if [[ -o interactive && -x "$HOME/.local/bin/fscc" ]]; then
  function fscc {
    case "${1-}" in
      --continue|--resume) "$HOME/.local/bin/fscc" -- "$@" ;;
      *) "$HOME/.local/bin/fscc" "$@" ;;
    esac
  }
fi
# <<< fscc (interactive launcher) <<<'
  # Replace only our block, keeping its position. Refuse partial/duplicate markers.
  # Match only exact legacy source lines from this checkout, never another copy.
  home_root=$(cd -P -- "$HOME" && pwd)
  FSCC_BLOCK="$block" FSCC_SCRIPT="$project/fscc.zsh" FSCC_HOME="$home_root" awk '
    BEGIN {
      block = ENVIRON["FSCC_BLOCK"]
      script = ENVIRON["FSCC_SCRIPT"]
      home = ENVIRON["FSCC_HOME"]
      legacy["source \"" script "\""] = 1
      if (index(script, home "/") == 1) {
        suffix = substr(script, length(home) + 1)
        legacy["source \"$HOME" suffix "\""] = 1
        legacy["source \"${HOME}" suffix "\""] = 1
      }
    }
    $0 == "# >>> fscc (interactive launcher) >>>" {
      if (seen++) exit 1
      inside=1; print block; next
    }
    $0 == "# <<< fscc (interactive launcher) <<<" {
      if (!inside) exit 1
      inside=0; next
    }
    inside { next }
    $0 in legacy { next }
    { print }
    END { if (inside) exit 1; if (!seen) print block }
  ' "$input" > "$rc_tmp" || fail "请检查 $rc 中的 fscc 标记，原文件未修改"
  /bin/zsh -fn "$rc_tmp" || fail 'zsh 配置语法检查失败，原文件未修改'
fi

if [[ ! -x "$dest" ]] || ! cmp -s "$binary_tmp" "$dest"; then
  mv -f "$binary_tmp" "$dest"
  binary_tmp=
fi
if (( setup_shell )) && ! cmp -s "$rc_tmp" "$rc"; then
  mv -f "$rc_tmp" "$rc"
  rc_tmp=
fi

printf '已安装 %s → %s\n' "$version" "$dest"
if (( setup_shell )); then
  printf '新开终端后运行 fscc，或在当前 zsh 中执行 source %q\n' "$rc"
fi
if ! command -v claude >/dev/null; then
  printf '提示：当前 PATH 中没有 claude，请在使用前安装 Claude Code 并完成登录。\n' >&2
fi
