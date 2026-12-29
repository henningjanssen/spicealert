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
  if [[ $cmd == net || $cmd == files || $cmd == observe ]]; then
    if [[ $COMP_CWORD -eq 2 ]]; then
      mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete "$cmd")" -- "$cur")
      return
    fi
    cmd=$cmd-${COMP_WORDS[2]}
  fi
  case $cmd in
    net-exclude)
      [[ $cur == /* ]] && {
        mapfile -t COMPREPLY < <(compgen -f -- "$cur")
        return
      }
      mapfile -t COMPREPLY < <(compgen -W "--user --host --port $(spicealert __complete presets)" -- "$cur")
      ;;
    net-unexclude) mapfile -t COMPREPLY < <(compgen -W "--user $(spicealert __complete excluded)" -- "$cur") ;;
    net-mode) mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete modes)" -- "$cur") ;;
    files-exclude)
      [[ $prev == --watch ]] && {
        mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete watch)" -- "$cur")
        return
      }
      mapfile -t COMPREPLY < <(compgen -W "--watch --path $(spicealert __complete readers)" -- "$cur")
      ;;
    files-block)
      [[ $prev == --watch ]] && {
        mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete watch)" -- "$cur")
        return
      }
      mapfile -t COMPREPLY < <(compgen -W "--watch --path --program --except" -- "$cur")
      ;;
    files-unexclude) mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete files-excluded)" -- "$cur") ;;
    files-unblock) mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete files-blocked)" -- "$cur") ;;
    observe-enable) mapfile -t COMPREPLY < <(compgen -W "--grafana-host --grafana-port $(spicealert __complete components)" -- "$cur") ;;
    observe-disable) mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete components)" -- "$cur") ;;
    install) mapfile -t COMPREPLY < <(compgen -W "falco tetragon" -- "$cur") ;;
    autocomplete) mapfile -t COMPREPLY < <(compgen -W "$(spicealert __complete shells)" -- "$cur") ;;
    validate) mapfile -t COMPREPLY < <(compgen -f -W "--user" -- "$cur") ;;
    apply) [[ $prev != --for-user ]] && mapfile -t COMPREPLY < <(compgen -W "--for-user" -- "$cur") ;;
  esac
}
complete -F _spicealert spicealert
