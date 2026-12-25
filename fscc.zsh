# Source this file from interactive zsh.
if [[ -o interactive ]]; then
  typeset -g _fscc_executable="${${(%):-%x}:A:h}/target/release/fscc"

  # On reload, retire only this project's previous wrapper in existing shells.
  if [[ ${_claude_cc_executable-} == "${_fscc_executable:h}/cc" &&
        ${functions[cc]-} == *'_claude_cc_executable'* ]]; then
    unfunction cc
    unset _claude_cc_executable
  fi

  function fscc {
    case "${1-}" in
      --continue|--resume) "$_fscc_executable" -- "$@" ;;
      *) "$_fscc_executable" "$@" ;;
    esac
  }
fi
