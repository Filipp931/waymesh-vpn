# Linux test harness injected instead of the production root assignment.
root=$PWD
[[ -f $root/fixture ]] || exit 99
uname() {
    if [[ -f wrong-arch ]]; then echo 'Linux aarch64'; else echo 'Linux x86_64'; fi
}
getent() { return 2; }
findmnt() {
    [[ $* == "-n -o VFS-OPTIONS -T $root/opt" ]] || return 1
    if [[ -e noexec ]]; then echo rw,nosuid,nodev,noexec
    elif [[ -e readonly ]]; then echo ro,relatime
    else echo rw,relatime; fi
}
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
    if [[ $1 == -f && $3 == %T ]]; then
        if [[ -f persistent ]]; then echo ext4; else echo tmpfs; fi
        return
    fi
    if [[ $1 == -f && -f low-disk ]]; then echo '1 4096'; return; fi
    case $2 in
        %u) echo 0 ;;
        %u:%g:*) command stat "$@" | sed -E 's/^[0-9]+:[0-9]+:/0:0:/' ;;
        *) command stat "$@" ;;
    esac
}
nft() { if [[ -e nft-rules ]]; then cat nft-rules; fi; }
iptables-save() { if [[ -e iptables-rules ]]; then cat iptables-rules; fi; }
ufw() {
    [[ $* == status ]] || return 1
    if [[ -f ufw-rules ]]; then cat ufw-rules; return; fi
    if [[ -e blocked ]]; then echo 'Status: active'; else echo 'Status: inactive'; fi
}
ss() {
    local mode
    if [[ $2 == -ltnu || $2 == -ltn || $2 == -lnu ]]; then
        if [[ $2 != -lnu && ( -e residual || -e other-tcp ) ]]; then echo 'tcp LISTEN'; fi
        if [[ $2 != -ltn && ( -e other-udp || -e residual-udp ) ]]; then echo 'udp UNCONN'; fi
    elif [[ $2 == -antu || $2 == -ant || $2 == -anu ]]; then
        if [[ $2 != -anu && ( -e occupied || -e other-tcp ) ]]; then echo 'tcp LISTEN 0 128 0.0.0.0:9001 0.0.0.0:*'; fi
        if [[ $2 != -ant && -e other-udp ]]; then echo 'udp UNCONN 0 0 0.0.0.0:9001 0.0.0.0:*'; fi
        if [[ $2 == -antu && -e sockets ]]; then cat sockets; fi
    elif [[ -e $unit.started ]]; then
        if [[ $unit == waymesh-trial-*.service ]]; then
            mode=$transport
        elif grep -Eq '"protocol":"(wireguard|hysteria2|tuic)"' "$dir/config.json"; then mode=udp
        elif grep -q '"certificate_pem"' "$dir/config.json"; then mode=tcp
        else mode=both; fi
        if [[ $mode != udp || -e extra-tcp ]]; then
            echo "tcp LISTEN 0 128 0.0.0.0:$port 0.0.0.0:* users:((\"relay\",pid=123,fd=5))"
        fi
        if [[ $mode != tcp || -e extra-udp ]]; then
            echo "udp UNCONN 0 0 0.0.0.0:$port 0.0.0.0:* users:((\"relay\",pid=123,fd=6))"
        fi
        if [[ -e competing || -e other-udp ]]; then
            echo "udp UNCONN 0 0 0.0.0.0:$port 0.0.0.0:* users:((\"foreign\",pid=456,fd=6))"
        fi
        if [[ -e other-tcp || -e competing-tcp ]]; then
            echo "tcp LISTEN 0 0 0.0.0.0:$port 0.0.0.0:* users:((\"foreign\",pid=456,fd=6))"
        fi
    fi
}
firewall-cmd() {
    [[ $1 == "--query-port=$port/tcp" && -e allow-tcp ||
       $1 == "--query-port=$port/udp" && -e allow-udp ]]
}
systemctl() {
    if [[ ${2:-} == waymesh-trial-*.service ]]; then trial_manager "$@"; return; fi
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
        is-active)
            if [[ $3 == firewalld ]]; then [[ -e firewalld ]]; return; fi
            [[ $3 == "$unit" && -e $unit.started ]] ;;
        daemon-reload) return 0 ;;
        restart)
            [[ $2 == "$unit" ]] || return 1
            rm -f -- "$unit.started"
            echo "$port" >> restarts
            if [[ -f fail-once ]]; then rm -- fail-once; return 1; fi
            [[ ! -f fail ]] || return 1
            digest "$dir/config.json" > "$unit.started" ;;
        start)
            [[ $2 == "$unit" && ! -f fail ]] || return 1
            touch "$unit.started" ;;
        stop)
            [[ $2 == "$unit" ]] || return 1
            rm -f -- "$unit.started" ;;
        *) return 1 ;;
    esac
}
