# fish completion for vpn-tui
function __vpn_tui_ids
    vpn-tui list --json 2>/dev/null | string match -rg '"id":"([^"]*)"'
end
set -l c "__fish_seen_subcommand_from"
complete -c vpn-tui -f
complete -c vpn-tui -n __fish_use_subcommand -a "status import list up down lhost env logs verify report evidence panic-off exec scope forbid hosts edit rm notify"
complete -c vpn-tui -n "$c status" -l json -l waybar -l watch
complete -c vpn-tui -n "$c status" -l format -r
complete -c vpn-tui -n "$c import" -l name -l id -r
complete -c vpn-tui -n "$c import" -F
complete -c vpn-tui -n "$c list" -l json
complete -c vpn-tui -n "$c up" -l otp -r
complete -c vpn-tui -n "$c up rm edit" -a "(__vpn_tui_ids)"
complete -c vpn-tui -n "$c lhost" -s 6
complete -c vpn-tui -n "$c logs" -l since -r
complete -c vpn-tui -n "$c logs" -l json
complete -c vpn-tui -n "$c panic-off rm" -l yes
complete -c vpn-tui -n "$c exec" -l root -d "keep root (nmap -sS)"
complete -c vpn-tui -n "$c exec" -a "(__fish_complete_subcommand --fcs-skip=2)"
complete -c vpn-tui -n "$c scope forbid" -a "add rm set" -s f -l file -r
complete -c vpn-tui -n "$c scope forbid hosts" -a "(__vpn_tui_ids)"
complete -c vpn-tui -n "$c hosts" -a "add rm list"
complete -c vpn-tui -n "$c edit" -l name -l tag -l color -l not-before -l not-after -l dns -l dns-domain -r
complete -c vpn-tui -n "$c edit" -l ks -l internet -l require-scope -l nat -l record-egress -l dns-force -x -a "on off"
complete -c vpn-tui -n "$c edit" -l ipv6 -x -a "block allow"
complete -c vpn-tui -n "$c verify" -l json
complete -c vpn-tui -n "$c report" -l since -l profile -r
complete -c vpn-tui -n "$c report" -l md -l csv -l json
complete -c vpn-tui -n "$c evidence" -a "list verify verify-archive export"
complete -c vpn-tui -n "$c evidence" -l dir -l journal -l since -s o -l output -r
complete -c vpn-tui -n "$c evidence" -l json
