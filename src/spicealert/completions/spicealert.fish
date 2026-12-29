# fish completion for spicealert. Dynamic values come from `spicealert __complete`.
complete -c spicealert -f
complete -c spicealert -n __fish_use_subcommand -a '(spicealert __complete commands)'
complete -c spicealert -n '__fish_seen_subcommand_from net; and not __fish_seen_subcommand_from exclude unexclude mode' -a '(spicealert __complete net)'
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from exclude' -a '(spicealert __complete presets)' -F
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from unexclude' -a '(spicealert __complete excluded)'
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from exclude unexclude' -l user -d 'only for your own user'
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from mode' -a '(spicealert __complete modes)'
complete -c spicealert -n '__fish_seen_subcommand_from files; and not __fish_seen_subcommand_from exclude unexclude block unblock' -a '(spicealert __complete files)'
complete -c spicealert -n '__fish_seen_subcommand_from files; and __fish_seen_subcommand_from exclude' -a '(spicealert __complete readers)'
complete -c spicealert -n '__fish_seen_subcommand_from files; and __fish_seen_subcommand_from exclude block' -l watch -r -a '(spicealert __complete watch)'
complete -c spicealert -n '__fish_seen_subcommand_from files; and __fish_seen_subcommand_from exclude block' -l path -r -F
complete -c spicealert -n '__fish_seen_subcommand_from files; and __fish_seen_subcommand_from block' -l program -r
complete -c spicealert -n '__fish_seen_subcommand_from files; and __fish_seen_subcommand_from block' -l except -r
complete -c spicealert -n '__fish_seen_subcommand_from files; and __fish_seen_subcommand_from unexclude' -a '(spicealert __complete files-excluded)'
complete -c spicealert -n '__fish_seen_subcommand_from files; and __fish_seen_subcommand_from unblock' -a '(spicealert __complete files-blocked)'
complete -c spicealert -n '__fish_seen_subcommand_from observe; and not __fish_seen_subcommand_from enable disable' -a '(spicealert __complete observe)'
complete -c spicealert -n '__fish_seen_subcommand_from observe; and __fish_seen_subcommand_from enable disable' -a '(spicealert __complete components)'
complete -c spicealert -n '__fish_seen_subcommand_from observe; and __fish_seen_subcommand_from enable' -l grafana-host -x -d 'address Grafana listens on'
complete -c spicealert -n '__fish_seen_subcommand_from observe; and __fish_seen_subcommand_from enable' -l grafana-port -x -d 'local port for Grafana'
complete -c spicealert -n '__fish_seen_subcommand_from install' -a 'falco tetragon'
complete -c spicealert -n '__fish_seen_subcommand_from autocomplete' -a '(spicealert __complete shells)'
complete -c spicealert -n '__fish_seen_subcommand_from validate' -F
complete -c spicealert -n '__fish_seen_subcommand_from apply' -l for-user -r -d 'apply one user layer'
