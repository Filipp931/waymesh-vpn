# Linux test harness injected instead of the production root assignment.
root=$PWD
[[ -f $root/fixture ]] || exit 99
uname() { echo 'Linux x86_64'; }
getent() { return 2; }
stat() {
    # Tests may run as an unprivileged user. Keep real mode and link count.
    case $2 in
        %u) echo 0 ;;
        %u:%g:*) command stat "$@" | sed -E 's/^[0-9]+:[0-9]+:/0:0:/' ;;
        *) command stat "$@" ;;
    esac
}
nft() { :; }
iptables-save() { :; }
ufw() {
    if [[ -e blocked ]]; then echo 'Status: active'; else echo 'Status: inactive'; fi
}
ss() {
    if [[ $2 == -ltnu ]]; then
        if [[ -e occupied ]]; then echo 'tcp LISTEN'; fi
    elif [[ -e $unit.started ]]; then
        echo 'tcp LISTEN users:(("relay",pid=123,fd=5))'
        echo 'udp UNCONN users:(("relay",pid=123,fd=6))'
    fi
}
systemctl() {
    case $1 in
        show)
            case $3 in
                --property=LoadState)
                    if [[ -L $link ]]; then echo loaded; else echo not-found; fi ;;
                --property=FragmentPath) echo "$link" ;;
                --property=DropInPaths) if [[ -f override ]]; then echo 'override.conf'; fi ;;
                --property=MainPID) echo 123 ;;
                *) return 1 ;;
            esac ;;
        is-active) [[ $3 == "$unit" && -e $unit.started ]] ;;
        daemon-reload) return 0 ;;
        start)
            [[ $2 == "$unit" && ! -f fail ]] || return 1
            touch "$unit.started" ;;
        stop)
            [[ $2 == "$unit" ]] || return 1
            rm -f -- "$unit.started" ;;
        *) return 1 ;;
    esac
}
