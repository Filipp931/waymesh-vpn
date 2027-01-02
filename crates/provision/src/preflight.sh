# Read-only. No uploads, temporary files, port binds or remote probes.
read -r action ssh size count extra || exit 45
[[ ( $action == check || $action == trial ) && $ssh =~ ^[1-9][0-9]{0,4}$ && $size =~ ^[1-9][0-9]{1,8}$ &&
   $count =~ ^[1-9][0-9]?$ && -z $extra ]] || exit 45
(( ssh <= 65535 && size >= 64 && size <= 134217728 && count <= 16 )) || exit 45
declare -A ids=() sources=() transports=() tcp=() udp=()
suggest=
ports=()
for ((i=0; i<count; i++)); do
    read -r id port source extra || exit 45
    transport=both
    if [[ $source != - && ! $source =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        transport=$(engine_transport "$source") || exit 45
        source=-
    fi
    if [[ -z $suggest ]]; then suggest=$transport
    elif [[ $suggest != "$transport" ]]; then suggest=both; fi
    [[ $action != trial || ( $id == - && $source == - ) ]] || exit 45
    [[ ( $id == - || $id =~ ^[0-9a-f]{32}$ ) && $port =~ ^[1-9][0-9]{3,4}$ &&
       -z $extra ]] || exit 45
    (( port >= 1024 && port <= 65535 )) || exit 45
    [[ -z ${ids[$port]:-} ]] || exit 45
    ids[$port]=$id
    sources[$port]=$source
    transports[$port]=$transport
    ports+=("$port")
done

os=$(os_release) || os=unsupported
arch=0 systemd=0 admin=0 space=0 paths=0 busy=0 apt=0 indexes=0
missing=()
for tool in "${required[@]}"; do available "$tool" || missing+=("$tool"); done
relay_runtime || missing+=("libstdc++.so.6")
if [[ $action == trial ]] && ! available systemd-run; then missing+=("systemd-run"); fi
if [[ $EUID == 0 ]]; then admin=1; fi
if available uname && [[ $(uname -sm) == 'Linux x86_64' ]]; then arch=1; fi
if available systemctl && [[ -d $root/run/systemd/system ]] &&
    systemctl show --property=Version --value >/dev/null; then systemd=1; fi
if available apt-get && available dpkg && available dpkg-query && available dpkg-deb; then apt=1; fi
if has_indexes; then indexes=1; fi
if available stat && parents; then
    paths=1
    if available flock; then
        exec 9<"$opt"
        flock -sn 9 || busy=1
    fi
    if [[ $action == trial ]]; then
        if trial_paths; then
            if trial_space "$size"; then space=1; fi
        else paths=0; fi
    elif enough_space "$((size * count))"; then space=1; fi
fi
printf 'check %s %d %d %d %d %d %d %d %d' "$os" "$arch" "$systemd" "$admin" "$space" "$paths" "$busy" "$apt" "$indexes"
if (( ${#missing[@]} )); then printf ' %s' "${missing[@]}"; fi
printf '\n'

# The only candidate window is 20000..20127. Parse local ports only. A
# partial or malformed snapshot cannot produce any "free" result.
snapshot() {
    local proto state rx tx local_addr peer rest number
    local filter='( sport >= :20000 and sport <= :20127 )'
    for number in "${ports[@]}"; do filter+=" or sport = :$number"; done
    # A busy service can have many connections. Stream the rows and keep
    # only a bit per occupied local port. Require a successful end marker.
    while read -r proto state rx tx local_addr peer rest; do
        if [[ $proto == complete && -z $state ]]; then return 0; fi
        number=${local_addr##*:}
        [[ $number =~ ^[1-9][0-9]{0,4}$ && -n $peer ]] || return 1
        case $proto in
            tcp) tcp[$number]=1 ;;
            udp) udp[$number]=1 ;;
            *) return 1 ;;
        esac
    done < <(ss -H -antu "$filter" && echo complete)
    return 1
}
known=0
if (( admin && paths && !busy )) && available ss && available flock &&
    reservations && snapshot; then known=1; fi
rules=''
if (( admin )) && available ufw; then rules=$(ufw status) || rules=''; fi
report() {
    local firewall=unknown
    if [[ $rules == 'Status: active'* ]]; then
        if ufw_ready; then firewall=allowed; else firewall=restricted; fi
    fi
    printf '%d %s %s\n' "$port" "$1" "$firewall"
}
inspect() {
    if [[ $port == "$ssh" ]]; then report ssh; return; fi
    if (( !known )); then report unknown; return; fi
    if [[ $id != - ]]; then
        if (( !systemd || ${#missing[@]} )); then report unknown; return; fi
        scope
        if present "$receipt" || changing; then report conflict; return; fi
        if present "$dir" || present "$link" || present "$boot"; then
            if ! intact || [[ $(<"$dir/port") != "$port" ]]; then report conflict
            elif present "$dir/pending" && compatible; then report incomplete
            elif ! our_link "$link" || ! our_link "$boot" || ! loaded; then report conflict
            elif ready; then report owned
            else report unhealthy; fi
            return
        fi
        if [[ $(property LoadState) != not-found ]]; then report conflict; return; fi
        for db in passwd group; do
            if getent "$db" "$account" >/dev/null; then report conflict; return
            elif [[ $? != 2 ]]; then report unknown; return; fi
        done
    fi
    if [[ -n ${reserved[$port]:-} ]]; then report conflict
    elif [[ $transport == tcp ]]; then
        if [[ -n ${tcp[$port]:-} ]]; then report tcp; else report free; fi
    elif [[ $transport == udp ]]; then
        if [[ -n ${udp[$port]:-} ]]; then report udp; else report free; fi
    elif [[ -n ${tcp[$port]:-} && -n ${udp[$port]:-} ]]; then report tcp_udp
    elif [[ -n ${tcp[$port]:-} ]]; then report tcp
    elif [[ -n ${udp[$port]:-} ]]; then report udp
    else report free; fi
}
for port in "${ports[@]}"; do
    id=${ids[$port]}
    source=${sources[$port]}
    transport=${transports[$port]}
    inspect
done
# Never inherit a narrow source rule across unrelated requests.
if (( count > 1 )); then source=-; fi
transport=$suggest
for ((port=20000; known && port<=20127 && count>0; port++)); do
    [[ $port != "$ssh" && -z ${ids[$port]:-} && -z ${reserved[$port]:-} &&
       ( $transport == udp || -z ${tcp[$port]:-} ) &&
       ( $transport == tcp || -z ${udp[$port]:-} ) ]] || continue
    report free
    count=$((count - 1))
done
