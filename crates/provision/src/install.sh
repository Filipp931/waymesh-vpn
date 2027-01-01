# Run by ssh.rs under bash with an empty environment and an outer deadline.
set -euo pipefail
umask 077
export SYSTEMD_PAGER=cat
root=
opt=$root/opt
units=$root/etc/systemd/system
wants=$units/multi-user.target.wants

read -r action id port size config_size binary_sum config_sum extra || exit 45
[[ $id =~ ^[0-9a-f]{32}$ && -z $extra ]] || exit 45
if [[ $action == install ]]; then
    [[ $port =~ ^[1-9][0-9]{3,4}$ && $size =~ ^[1-9][0-9]{1,8}$ &&
       $config_size =~ ^[1-9][0-9]{0,3}$ && $binary_sum =~ ^[0-9a-f]{64}$ &&
       $config_sum =~ ^[0-9a-f]{64}$ ]] || exit 45
    (( port >= 1024 && port <= 65535 && size <= 134217728 && config_size <= 1024 )) || exit 45
elif [[ $action != remove || -n $port ]]; then
    exit 45
fi

name=waymesh-relay-$id
unit=$name.service
account=wm-${id:0:26}
dir=$opt/$name
fragment=$dir/$unit
link=$units/$unit
boot=$wants/$unit
files=(owner port relay config.json "$unit" manifest)

# Reject untrusted parents before opening a file or following any links.
safe_parent() {
    [[ -d $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] &&
        (( (8#$(stat -c %a "$1") & 0022) == 0 ))
}
platform() {
    [[ $EUID == 0 && $(uname -sm) == 'Linux x86_64' && -d $root/run/systemd/system ]] || return 1
    # Read only the two fields needed here. Do not execute os-release.
    local distro version
    distro=$(sed -n 's/^ID=//p' "$root/etc/os-release" | tr -d '"') || return 1
    version=$(sed -n 's/^VERSION_ID=//p' "$root/etc/os-release" | tr -d '"') || return 1
    case $distro in
        debian) [[ $version =~ ^[0-9]+$ ]] && (( version >= 12 )) || return 1 ;;
        ubuntu) [[ $version =~ ^([0-9]+)\.([0-9]+)$ ]] &&
            (( BASH_REMATCH[1] > 24 || (BASH_REMATCH[1] == 24 && 10#${BASH_REMATCH[2]} >= 4) )) || return 1 ;;
        *) return 1 ;;
    esac
    command -v systemctl ss flock sha256sum getent >/dev/null || return 1
    safe_parent "$opt" && safe_parent "$units" && safe_parent "$wants"
}
platform || exit 40
# Directory flock has no persistent lock file. Serialize checks across ports.
exec 9<"$opt"
flock -n 9 || exit 41

present() { [[ -e $1 || -L $1 ]]; }
our_link() { [[ -L $1 && $(readlink "$1") == "$fragment" ]]; }
property() { systemctl show "$unit" --property="$1" --value; }
loaded() {
    [[ $(property LoadState) == loaded ]] &&
        [[ $(realpath -e "$(property FragmentPath)") == "$fragment" ]] &&
        [[ -z $(property DropInPaths) ]]
}
digest() { sha256sum "$1" | cut -d ' ' -f1; }
manifest() { (cd "$1" && sha256sum owner port relay config.json "$unit"); }
owned() {
    local file mode
    [[ ! -L $dir && -d $dir && $(stat -c '%u:%g:%a' "$dir") == 0:0:755 ]] || return 1
    our_link "$link" && our_link "$boot" || return 1
    [[ $(find "$dir" -mindepth 1 -maxdepth 1 -printf .) == ...... ]] || return 1
    for file in "${files[@]}"; do
        mode=600
        case $file in
            relay) mode=755 ;;
            "$unit") mode=644 ;;
        esac
        [[ ! -L $dir/$file && -f $dir/$file &&
           $(stat -c '%u:%g:%h:%a' "$dir/$file") == "0:0:1:$mode" ]] || return 1
    done
    [[ $(<"$dir/owner") == "waymesh-v1 $id" ]] &&
        manifest "$dir" | cmp -s - "$dir/manifest" && loaded
}
erase_files() {
    local file
    for file in "${files[@]}"; do
        rm -f -- "$1/$file" || return 1
    done
    rmdir -- "$1"
}
ready() {
    local pid sockets
    systemctl is-active --quiet "$unit" || return 1
    pid=$(property MainPID) || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    sockets=$(ss -H -ltnup "sport = :$port") || return 1
    grep -Eq "^tcp .*pid=$pid," <<< "$sockets" &&
        grep -Eq "^udp .*pid=$pid," <<< "$sockets"
}
if present "$dir" || present "$link" || present "$boot"; then
    owned || exit 42
    if [[ $action == remove ]]; then
        systemctl stop "$unit" || exit 47
        rm -- "$boot" "$link" || exit 47
        systemctl daemon-reload || exit 47
        erase_files "$dir" || exit 47
    else
        [[ $(<"$dir/port") == "$port" && $(digest "$dir/relay") == "$binary_sum" &&
           $(digest "$dir/config.json") == "$config_sum" ]] || exit 42
        ready || exit 46
    fi
    echo unchanged
    exit 0
fi
[[ $(property LoadState) == not-found ]] || exit 42
if [[ $action == remove ]]; then
    echo unchanged
    exit 0
fi
for db in passwd group; do
    if getent "$db" "$account" >/dev/null; then exit 42; else [[ $? == 2 ]] || exit 40; fi
done

# Even a stopped managed unit has a reserved port. Never stop any other unit.
for other in "$opt"/waymesh-relay-*; do
    [[ $other =~ /waymesh-relay-[a-f0-9]{32}$ && ! -L $other && -d $other &&
       ! -L $other/port && -f $other/port ]] || continue
    if grep -Fqx "$port" "$other/port"; then exit 43; fi
done
listeners=$(ss -H -ltnu "sport = :$port") || exit 40
[[ -z $listeners ]] || exit 43

# Never change a firewall. Recognize simple allow rules, and defer complicated
# rulesets to the operator. Cloud firewall verification requires an outside probe.
check_firewall() {
    local rules proto
    if command -v ufw >/dev/null; then
        rules=$(ufw status) || return 1
        if grep -q '^Status: active' <<< "$rules"; then
            for proto in tcp udp; do
                grep -Eq "^$port(/$proto)?[[:space:]]+ALLOW[[:space:]]+Anywhere[[:space:]]*$" <<< "$rules" || return 1
            done
            return 0
        fi
    fi
    if systemctl is-active --quiet firewalld; then
        firewall-cmd --query-port="$port/tcp" >/dev/null &&
            firewall-cmd --query-port="$port/udp" >/dev/null
        return
    fi
    if command -v nft >/dev/null; then
        rules=$(nft list ruleset) || return 1
        if grep -Eq 'hook (input|ingress)' <<< "$rules" &&
            grep -Ewq 'drop|reject' <<< "$rules"; then return 1; fi
    fi
    if command -v iptables-save >/dev/null; then
        rules=$(iptables-save -t filter) || return 1
        if grep -Eq '^:INPUT DROP|^-A INPUT .* -j (DROP|REJECT)' <<< "$rules"; then return 1; fi
    fi
    return 0
}
check_firewall || exit 44

stage=
published=0
linked=0
enabled=0
started=0
rollback() {
    local rc=$?
    trap - EXIT HUP INT TERM
    if (( started )); then
        loaded && systemctl stop "$unit" || exit 47
    fi
    if (( enabled )); then our_link "$boot" && rm -- "$boot" || exit 47; fi
    if (( linked )); then
        our_link "$link" && rm -- "$link" || exit 47
        systemctl daemon-reload || rc=47
    fi
    if (( published )); then erase_files "$dir" || exit 47; fi
    if [[ -n $stage && -d $stage ]]; then erase_files "$stage" || exit 47; fi
    exit "$rc"
}
trap rollback EXIT
trap 'exit 45' HUP INT TERM

stage=$(mktemp -d "$opt/.waymesh.XXXXXXXXXX")
head -c "$size" > "$stage/relay" || exit 45
head -c "$config_size" > "$stage/config.json" || exit 45
[[ $(digest "$stage/relay") == "$binary_sum" &&
   $(digest "$stage/config.json") == "$config_sum" ]] || exit 45
echo "waymesh-v1 $id" > "$stage/owner"
echo "$port" > "$stage/port"
cat > "$stage/$unit" <<UNIT
[Unit]
Description=Waymesh relay $id
After=network.target

[Service]
Type=exec
DynamicUser=yes
User=$account
LoadCredential=config.json:$dir/config.json
ExecStartPre=$dir/relay --check %d/config.json
ExecStart=$dir/relay --config %d/config.json
Restart=on-failure
RestartSec=3
TimeoutStartSec=10
TimeoutStopSec=5
LimitNOFILE=8192
LimitCORE=0
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
UNIT
manifest "$stage" > "$stage/manifest"
chmod 0755 "$stage/relay" "$stage"
chmod 0644 "$stage/$unit"
mv -Tn -- "$stage" "$dir"
[[ ! -e $stage ]] || exit 42
published=1
ln -sT -- "$fragment" "$link" || exit 42
linked=1
ln -sT -- "$fragment" "$boot" || exit 42
enabled=1
systemctl daemon-reload || exit 46
owned || exit 42
started=1
systemctl start "$unit" || exit 46
# Type=exec reports successful exec before both bind calls have finished.
deadline=$((SECONDS + 5))
until ready; do
    (( SECONDS < deadline )) && systemctl is-active --quiet "$unit" || exit 46
done
trap - EXIT HUP INT TERM
echo created
