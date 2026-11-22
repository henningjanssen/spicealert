# fish completion for spicealert. Dynamic values come from `spicealert __complete`.
complete -c spicealert -f
complete -c spicealert -n __fish_use_subcommand -a '(spicealert __complete commands)'
complete -c spicealert -n '__fish_seen_subcommand_from net; and not __fish_seen_subcommand_from exclude unexclude mode' -a '(spicealert __complete net)'
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from exclude' -a '(spicealert __complete presets)' -F
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from unexclude' -a '(spicealert __complete excluded)'
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from exclude unexclude' -l user -d 'only for your own user'
complete -c spicealert -n '__fish_seen_subcommand_from net; and __fish_seen_subcommand_from mode' -a '(spicealert __complete modes)'
complete -c spicealert -n '__fish_seen_subcommand_from autocomplete' -a '(spicealert __complete shells)'
complete -c spicealert -n '__fish_seen_subcommand_from validate' -F
complete -c spicealert -n '__fish_seen_subcommand_from apply' -l for-user -r -d 'apply one user layer'
