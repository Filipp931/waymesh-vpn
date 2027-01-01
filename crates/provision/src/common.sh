# Run by ssh.rs under bash with an empty environment and an outer deadline.
set -euo pipefail
umask 077
export SYSTEMD_PAGER=cat PYTHONDONTWRITEBYTECODE=1
available() { command -v "$1" >/dev/null; }
root=
opt=$root/opt
units=$root/etc/systemd/system
wants=$units/multi-user.target.wants

scope() {
    name=waymesh-relay-$id
    unit=$name.service
    account=wm-${id:0:26}
    dir=$opt/$name
    receipt=$opt/.waymesh.removing.$id
    fragment=$dir/$unit
    link=$units/$unit
    boot=$wants/$unit
    files=(owner port relay config.json "$unit" manifest)
}
# Reject untrusted parents before opening a file or following any links.
safe_parent() {
    [[ -d $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] &&
        (( (8#$(stat -c %a "$1") & 0022) == 0 ))
}
required=(uname stat systemctl ss flock sha256sum getent readlink realpath cut
          cmp find rm rmdir grep mktemp head cat chmod mv ln timeout)
has_indexes() {
    local file
    for file in "$root"/var/lib/apt/lists/*_Packages*; do
        if [[ -f $file && -s $file ]]; then return 0; fi
    done
    return 1
}
os_release() {
    # Read only the two fields needed here. Do not execute os-release.
    local distro='' version='' key value
    while IFS='=' read -r key value; do
        case $key in
            ID) distro=${value//\"/} ;;
            VERSION_ID) version=${value//\"/} ;;
        esac
    done < "$root/etc/os-release" || return 1
    case $distro in
        debian) [[ $version =~ ^[0-9]{1,3}$ ]] && (( 10#$version >= 12 )) || return 1 ;;
        ubuntu) [[ $version =~ ^([0-9]{1,3})\.([0-9]{1,2})$ ]] &&
            (( 10#${BASH_REMATCH[1]} > 24 || (10#${BASH_REMATCH[1]} == 24 && 10#${BASH_REMATCH[2]} >= 4) )) || return 1 ;;
        *) return 1 ;;
    esac
    echo "$distro"
}
parents() {
    safe_parent "$opt" && safe_parent "$units" && safe_parent "$wants"
}
platform() {
    local tool
    for tool in "${required[@]}"; do available "$tool" || return 1; done
    [[ $EUID == 0 && $(uname -sm) == 'Linux x86_64' && -d $root/run/systemd/system ]] &&
        os_release >/dev/null && systemctl show --property=Version --value >/dev/null && parents
}
enough_space() {
    local free block
    read -r free block < <(stat -f -c '%a %S' "$opt") || return 1
    [[ $free =~ ^[0-9]+$ && $block =~ ^[1-9][0-9]*$ ]] &&
        (( free * block >= $1 + 16777216 ))
}
# Account for stopped installations without exposing their identities.
declare -A reserved=()
reservations() {
    local other used
    for other in "$opt"/waymesh-relay-*; do
        [[ $other =~ /waymesh-relay-[a-f0-9]{32}$ && ! -L $other && -d $other &&
           ! -L $other/port && -f $other/port ]] || continue
        [[ $other != "${1:-}" ]] || continue
        safe_parent "$other" && valid_port "$other/port" || return 1
        used=$(<"$other/port") || return 1
        reserved[$used]=1
    done
}
present() { [[ -e $1 || -L $1 ]]; }
our_link() { [[ -L $1 && $(readlink "$1") == "$fragment" ]]; }
property() { systemctl show "$unit" --property="$1" --value; }
loaded() {
    local dropins
    [[ $(property LoadState) == loaded ]] &&
        [[ $(realpath -e "$(property FragmentPath)") == "$fragment" ]] &&
        dropins=$(property DropInPaths) && [[ -z $dropins ]]
}
digest() { sha256sum "$1" | cut -d ' ' -f1; }
manifest() { (cd "$1" && sha256sum owner port relay config.json "$unit"); }
unit_text() {
    cat <<UNIT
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
}
valid_port() {
    local bytes value
    bytes=$(stat -c %s "$1") && [[ $bytes == 5 || $bytes == 6 ]] || return 1
    value=$(<"$1") || return 1
    [[ $value =~ ^[1-9][0-9]{3,4}$ ]] && (( value >= 1024 && value <= 65535 )) &&
        printf '%s\n' "$value" | cmp -s - "$1"
}
regular() {
    [[ ! -L $1 && -f $1 && $(stat -c '%u:%g:%h:%a' "$1") == "0:0:1:$2" ]]
}
intent() {
    printf 'waymesh-install-v1 %s %s %s %s\n' "$id" "$1" "$2" "$3"
}
intact() {
    local file mode count expected=......
    [[ ! -L $dir && -d $dir && $(stat -c '%u:%g:%a' "$dir") == 0:0:755 ]] || return 1
    if present "$dir/pending"; then
        regular "$dir/pending" 600 || return 1
        expected+=.
    fi
    count=$(find "$dir" -mindepth 1 -maxdepth 1 -printf .) && [[ $count == "$expected" ]] || return 1
    for file in "${files[@]}"; do
        mode=600
        case $file in
            relay) mode=755 ;;
            "$unit") mode=644 ;;
        esac
        regular "$dir/$file" "$mode" || return 1
    done
    valid_port "$dir/port" &&
        printf 'waymesh-v1 %s\n' "$id" | cmp -s - "$dir/owner" &&
        unit_text | cmp -s - "$fragment" &&
        manifest "$dir" | cmp -s - "$dir/manifest" || return 1
    if present "$dir/pending"; then
        intent "$(<"$dir/port")" "$(digest "$dir/relay")" "$(digest "$dir/config.json")" |
            cmp -s - "$dir/pending" || return 1
    fi
}
owned() {
    intact && our_link "$link" && our_link "$boot" && loaded
}
# Called only for a complete, verified directory. Missing links can be
# repaired only for a marked transaction. Never adopt a different service.
compatible() {
    if present "$link"; then our_link "$link" || return 1; fi
    if present "$boot"; then our_link "$boot" && our_link "$link" || return 1; fi
    [[ $(property LoadState) == not-found ]] || { our_link "$link" && loaded; }
}
ready() {
    local pid sockets proto state rx tx local_addr peer users tcp=0 udp=0
    systemctl is-active --quiet "$unit" || return 1
    pid=$(property MainPID) || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    sockets=$(ss -H -ltnup "sport = :$port") || return 1
    while read -r proto state rx tx local_addr peer users; do
        [[ $local_addr == "0.0.0.0:$port" && $users == *",pid=$pid,"* ]] || return 1
        case "$proto $state" in
            'tcp LISTEN') (( ++tcp )) ;;
            'udp UNCONN') (( ++udp )) ;;
            *) return 1 ;;
        esac
    done <<< "$sockets"
    (( tcp == 1 && udp == 1 )) && [[ $(property MainPID) == "$pid" ]]
}
# Never change a firewall. Recognize simple allow rules, and defer complicated
# rulesets to the operator. Cloud firewall verification requires an outside probe.
ufw_allows() {
    local rule action from rest
    while read -r rule action from rest; do
        [[ $rule == "$port" || $rule == "$port/$1" || $rule == Anywhere ]] || continue
        if [[ $action == DENY || $action == REJECT || $action == LIMIT ]]; then return 1; fi
        [[ $rule != Anywhere && $action == ALLOW && ( -z $rest || $rest == '#'* ) ]] || continue
        if [[ $from == Anywhere || ( $source != - && ( $from == "$source" || $from == "$source/32" ) ) ]]; then
            return 0
        fi
    done <<< "$rules"
    return 1
}
