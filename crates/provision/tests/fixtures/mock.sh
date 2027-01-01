# Linux test harness injected instead of the production root assignment.
root=$PWD
[[ -f $root/fixture ]] || exit 99
uname() {
    if [[ -f wrong-arch ]]; then echo 'Linux aarch64'; else echo 'Linux x86_64'; fi
}
getent() { return 2; }
available() {
    [[ ! -e missing-$1 ]] && command -v "$1" >/dev/null
}
dpkg() { [[ $* == --audit && ! -e unfinished ]]; }
dpkg-query() { return 1; }
dpkg-deb() { return 1; }
apt-get() {
    if [[ -e apt-lock ]]; then echo 'Could not get lock'; return 1; fi
    if [[ $* == *' update' ]]; then
        mkdir -p var/lib/apt/lists
        echo indexes > var/lib/apt/lists/demo_Packages
    elif [[ $* == *' --simulate '* ]]; then
        if [[ -e plan ]]; then cat plan; else echo 'Inst iproute2 (1 Debian)'; fi
    elif [[ $* == *' --assume-yes --no-install-recommends --no-upgrade --no-remove install iproute2' ]]; then
        local arg
        for arg in "$@"; do
            if [[ $arg == DPkg::Pre-Install-Pkgs::=* ]]; then
                printf '%s\n' "${arg#*=}" > guard
            fi
        done
        touch apt-install
        [[ ! -e partial ]] && rm -f missing-ss
    else return 1; fi
}
stat() {
    # Tests may run as an unprivileged user. Keep real mode and link count.
    if [[ $1 == -f && -f low-disk ]]; then echo '1 4096'; return; fi
    case $2 in
        %u) echo 0 ;;
        %u:%g:*) command stat "$@" | sed -E 's/^[0-9]+:[0-9]+:/0:0:/' ;;
        *) command stat "$@" ;;
    esac
}
nft() { :; }
iptables-save() { :; }
ufw() {
    [[ $* == status ]] || return 1
    if [[ -f ufw-rules ]]; then cat ufw-rules; return; fi
    if [[ -e blocked ]]; then echo 'Status: active'; else echo 'Status: inactive'; fi
}
ss() {
    if [[ $2 == -antu ]]; then
        if [[ -e occupied ]]; then echo 'tcp LISTEN 0 128 0.0.0.0:9001 0.0.0.0:*'; fi
        if [[ -e sockets ]]; then cat sockets; fi
    elif [[ -e $unit.started ]]; then
        echo "tcp LISTEN 0 128 0.0.0.0:$port 0.0.0.0:* users:((\"relay\",pid=123,fd=5))"
        echo "udp UNCONN 0 0 0.0.0.0:$port 0.0.0.0:* users:((\"relay\",pid=123,fd=6))"
        if [[ -e competing ]]; then
            echo "udp UNCONN 0 0 0.0.0.0:$port 0.0.0.0:* users:((\"foreign\",pid=456,fd=6))"
        fi
    fi
}
systemctl() {
    case $1 in
        show)
            if [[ $2 == --property=Version ]]; then
                [[ ! -f no-manager ]] || return 1
                echo 250; return 0
            fi
            case $3 in
                --property=LoadState)
                    if [[ -L $link ]]; then echo loaded; else echo not-found; fi ;;
                --property=FragmentPath) echo "$link" ;;
                --property=DropInPaths)
                    if [[ -f no-dropins ]]; then return 1; fi
                    if [[ -f override ]]; then echo 'override.conf'; fi ;;
                --property=MainPID) if [[ -e stale-pid ]]; then echo 999; else echo 123; fi ;;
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
