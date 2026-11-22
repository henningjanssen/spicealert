# bash completion for spicealert. Dynamic values come from `spicealert __complete`.
_spicealert() {
  local cur prev cmd
  cur=${COMP_WORDS[COMP_CWORD]}
  prev=${COMP_WORDS[COMP_CWORD - 1]}
  cmd=${COMP_WORDS[1]}
  if [[ $COMP_CWORD -eq 1 ]]; then
    mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete commands)" -- "$cur")
    return
  fi
  case $cmd in
    exclude)
      [[ $cur == /* ]] && {
        mapfile -t COMPREPLY < <(compgen -f -- "$cur")
        return
      }
      mapfile -t COMPREPLY < <(compgen -W "--user $(spicealert __complete presets)" -- "$cur")
      ;;
    unexclude) mapfile -t COMPREPLY < <(compgen -W "--user $(spicealert __complete excluded)" -- "$cur") ;;
    mode) mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete modes)" -- "$cur") ;;
    autocomplete) mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete shells)" -- "$cur") ;;
    validate) mapfile -t COMPREPLY < <(compgen -f -W "--user" -- "$cur") ;;
    apply) [[ $prev != --for-user ]] && mapfile -t COMPREPLY < <(compgen -W "--for-user" -- "$cur") ;;
  esac
}
complete -F _spicealert spicealert
