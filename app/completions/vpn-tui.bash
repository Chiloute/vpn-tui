# bash completion for vpn-tui
_vpn_tui_ids() {
  vpn-tui list --json 2>/dev/null | grep -o '"id":"[^"]*"' | cut -d'"' -f4
}

_vpn_tui() {
  local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]} cmd=${COMP_WORDS[1]}
  local cmds="status import list up down lhost env logs verify report evidence panic-off exec scope forbid hosts edit rm notify"
  if ((COMP_CWORD == 1)); then
    COMPREPLY=($(compgen -W "$cmds --help --version" -- "$cur"))
    return
  fi
  case $prev in
    --ks|--internet|--require-scope|--nat|--record-egress|--dns-force) COMPREPLY=($(compgen -W "on off" -- "$cur")); return ;;
    --ipv6) COMPREPLY=($(compgen -W "block allow" -- "$cur")); return ;;
    import) COMPREPLY=($(compgen -f -- "$cur")); return ;;
  esac
  case $cmd in
    status) COMPREPLY=($(compgen -W "--json --format --waybar --watch" -- "$cur")) ;;
    lhost) COMPREPLY=($(compgen -W "-6" -- "$cur")) ;;
    import) COMPREPLY=($(compgen -f -W "--name --id" -- "$cur")) ;;
    list) COMPREPLY=($(compgen -W "--json" -- "$cur")) ;;
    logs) COMPREPLY=($(compgen -W "--since --json" -- "$cur")) ;;
    verify) COMPREPLY=($(compgen -W "--json" -- "$cur")) ;;
    report) COMPREPLY=($(compgen -W "--since --profile --md --csv --json" -- "$cur")) ;;
    evidence)
      if ((COMP_CWORD == 2)); then COMPREPLY=($(compgen -W "list verify verify-archive export" -- "$cur"))
      else COMPREPLY=($(compgen -f -W "--dir --json --journal --since -o --output" -- "$cur")); fi ;;
    panic-off) COMPREPLY=($(compgen -W "--yes" -- "$cur")) ;;
    exec) ((COMP_CWORD == 2)) && COMPREPLY=($(compgen -W "--root" -c -- "$cur")) || COMPREPLY=($(compgen -c -f -- "$cur")) ;;
    up) [[ $cur == -* ]] && COMPREPLY=($(compgen -W "--otp" -- "$cur")) || COMPREPLY=($(compgen -W "$(_vpn_tui_ids)" -- "$cur")) ;;
    rm) [[ $cur == -* ]] && COMPREPLY=($(compgen -W "--yes" -- "$cur")) || COMPREPLY=($(compgen -W "$(_vpn_tui_ids)" -- "$cur")) ;;
    scope|forbid)
      if ((COMP_CWORD == 2)); then COMPREPLY=($(compgen -W "add rm set" -- "$cur"))
      elif ((COMP_CWORD == 3)); then COMPREPLY=($(compgen -W "$(_vpn_tui_ids)" -- "$cur"))
      else COMPREPLY=($(compgen -f -W "--file" -- "$cur")); fi ;;
    hosts)
      if ((COMP_CWORD == 2)); then COMPREPLY=($(compgen -W "add rm list" -- "$cur"))
      elif ((COMP_CWORD == 3)); then COMPREPLY=($(compgen -W "$(_vpn_tui_ids)" -- "$cur")); fi ;;
    edit)
      if [[ $cur == -* ]]; then
        COMPREPLY=($(compgen -W "--name --tag --color --ks --internet --ipv6 --require-scope --nat --not-before --not-after --record-egress --dns --dns-domain --dns-force" -- "$cur"))
      else COMPREPLY=($(compgen -W "$(_vpn_tui_ids)" -- "$cur")); fi ;;
  esac
}
complete -F _vpn_tui vpn-tui
