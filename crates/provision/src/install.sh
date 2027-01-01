read -r action id port size config_size binary_sum config_sum source extra || exit 45
[[ $id =~ ^[0-9a-f]{32}$ && -z $extra ]] || exit 45
if [[ $action == install || $action == verify ]]; then
    [[ $port =~ ^[1-9][0-9]{3,4}$ && $size =~ ^[1-9][0-9]{1,8}$ &&
       $config_size =~ ^[1-9][0-9]{0,3}$ && $binary_sum =~ ^[0-9a-f]{64}$ &&
       $config_sum =~ ^[0-9a-f]{64}$ &&
       ( $source == - || $source =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ) ]] || exit 45
    (( port >= 1024 && port <= 65535 && size <= 134217728 && config_size <= 1024 )) || exit 45
elif [[ $action != remove || -n $port ]]; then
    exit 45
fi

scope
platform || exit 40
# Directory flock has no persistent lock file. Serialize checks across ports.
exec 9<"$opt"
flock -n 9 || exit 41

erase_files() {
    local file
    for file in "${files[@]}" pending; do
        rm -f -- "$1/$file" || return 1
    done
    rmdir -- "$1"
}

# Keep a receipt until the last unlink. After interruption only another
# explicit remove can finish, and only for the same directory and bytes.
begin_removal() {
    local temp
    temp=$(mktemp "$opt/.waymesh.remove.XXXXXXXXXX") || return 1
    {
        echo "waymesh-remove-v1 $id $(stat -c '%d:%i' "$dir")"
        (cd "$dir" && sha256sum "${files[@]}" && {
            if present pending; then sha256sum pending; fi
        })
    } > "$temp" || { rm -f -- "$temp"; return 1; }
    mv -Tn -- "$temp" "$receipt" && [[ ! -e $temp ]]
}
finish_removal() {
    local format owner inode extra sum file expected count mode
    local -a remaining=()
    regular "$receipt" 600 || return 1
    {
        read -r format owner inode extra || return 1
        [[ $format == waymesh-remove-v1 && $owner == "$id" && $inode =~ ^[0-9]+:[0-9]+$ && -z $extra ]] || return 1
        if present "$dir"; then
            [[ ! -L $dir && -d $dir && $(stat -c '%u:%g:%a:%d:%i' "$dir") == "0:0:755:$inode" ]] || return 1
        fi
        for expected in "${files[@]}" pending; do
            if ! read -r sum file extra; then [[ $expected == pending ]] || return 1; break; fi
            [[ $file == "$expected" && $sum =~ ^[a-f0-9]{64}$ && -z $extra ]] || return 1
            mode=600
            case $file in
                owner) [[ $sum == "$(printf 'waymesh-v1 %s\n' "$id" | digest -)" ]] || return 1 ;;
                relay) mode=755 ;;
                "$unit") mode=644; [[ $sum == "$(unit_text | digest -)" ]] || return 1 ;;
            esac
            if present "$dir/$file"; then
                regular "$dir/$file" "$mode" && [[ $(digest "$dir/$file") == "$sum" ]] || return 1
                remaining+=("$file")
            fi
        done
        if read -r extra; then return 1; fi
    } < "$receipt"
    if present "$dir"; then
        count=$(find "$dir" -mindepth 1 -maxdepth 1 -printf .) || return 1
        (( ${#count} == ${#remaining[@]} )) || return 1
    fi
    if present "$link" || present "$boot"; then
        intact && compatible || return 1
        if [[ $(property LoadState) != not-found ]]; then loaded && systemctl stop "$unit" || return 1; fi
        if present "$boot"; then our_link "$boot" && rm -- "$boot" || return 1; fi
        if present "$link"; then our_link "$link" && rm -- "$link" || return 1; fi
    fi
    systemctl daemon-reload && [[ $(property LoadState) == not-found ]] || return 1
    if present "$dir"; then
        for file in "${remaining[@]}"; do rm -- "$dir/$file" || return 1; done
        rmdir -- "$dir" || return 1
    fi
    rm -- "$receipt"
}
if [[ $action == remove ]]; then
    # A private upload can only be verified against a matching retry.
    for old in "$opt/.waymesh.$id."*; do
        if present "$old"; then exit 42; fi
    done
fi
if present "$receipt"; then
    [[ $action == remove ]] || exit 42
    finish_removal || exit 47
    echo unchanged
    exit 0
fi
resume=0
if present "$dir" || present "$link" || present "$boot"; then
    intact && compatible || exit 42
    if present "$dir/pending"; then
        [[ $action != verify ]] || exit 42
        resume=1
    else
        our_link "$link" && our_link "$boot" && loaded || exit 42
    fi
    if [[ $action == remove ]]; then
        begin_removal && finish_removal || exit 47
        echo unchanged
        exit 0
    fi
    [[ $(<"$dir/port") == "$port" && $(digest "$dir/relay") == "$binary_sum" &&
       $(digest "$dir/config.json") == "$config_sum" ]] || exit 42
    if (( !resume )); then
        ready || exit 46
        echo unchanged
        exit 0
    fi
    if loaded && systemctl is-active --quiet "$unit"; then
        owned && ready || exit 46
        rm -- "$dir/pending" || exit 47
        echo unchanged
        exit 0
    fi
else
    [[ $(property LoadState) == not-found && $action != verify ]] || exit 42
    if [[ $action == remove ]]; then
        echo unchanged
        exit 0
    fi
fi
for db in passwd group; do
    if getent "$db" "$account" >/dev/null; then exit 42; else [[ $? == 2 ]] || exit 40; fi
done

# Even a stopped managed unit has a reserved port. Never stop any other unit.
reservations "$dir" || exit 42
[[ -z ${reserved[$port]:-} ]] || exit 43
(( resume )) || enough_space "$size" || exit 49
listeners=$(ss -H -antu "sport = :$port") || exit 40
[[ -z $listeners ]] || exit 43

check_firewall() {
    local rules proto
    if command -v ufw >/dev/null; then
        rules=$(ufw status) || return 1
        if grep -q '^Status: active' <<< "$rules"; then
            for proto in tcp udp; do
                ufw_allows "$proto" || return 1
            done
            return 0
        elif ! grep -q '^Status: inactive' <<< "$rules"; then
            return 1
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

# A hard interruption during upload leaves a private staging tree. Only
# discard a matching prefix after checking a complete replacement upload.
discard_partial() {
    local old=$1 file bytes members expected=.
    [[ ! -L $old && -d $old && $(stat -c '%u:%g:%a' "$old") =~ ^0:0:7(00|55)$ ]] &&
        regular "$old/pending" 600 && cmp -s "$old/pending" "$stage/pending" || return 1
    for file in "${files[@]}"; do
        if present "$old/$file"; then
            [[ ! -L $old/$file && -f $old/$file && $(stat -c '%u:%g:%h' "$old/$file") == 0:0:1 ]] || return 1
            bytes=$(stat -c %s "$old/$file") && cmp -s -n "$bytes" "$old/$file" "$stage/$file" || return 1
            expected+=.
        fi
    done
    members=$(find "$old" -mindepth 1 -maxdepth 1 -printf .) && [[ $members == "$expected" ]] || return 1
    erase_files "$old"
}

stage=
published=0
linked=0
enabled=0
started=0
rollback() {
    local rc=$?
    trap - EXIT HUP INT TERM
    if (( started )); then
        owned && systemctl stop "$unit" || exit 47
    fi
    if (( enabled )); then our_link "$boot" && rm -- "$boot" || exit 47; fi
    if (( linked )); then
        our_link "$link" && rm -- "$link" || exit 47
        systemctl daemon-reload || rc=47
    fi
    if (( published )); then intact && erase_files "$dir" || exit 47; fi
    if [[ -n $stage && -d $stage ]]; then erase_files "$stage" || exit 47; fi
    exit "$rc"
}
trap rollback EXIT
trap 'exit 45' HUP INT TERM

if (( !resume )); then
    stage=$(mktemp -d "$opt/.waymesh.$id.XXXXXXXXXX")
    intent "$port" "$binary_sum" "$config_sum" > "$stage/pending"
    echo upload
    head -c "$size" > "$stage/relay" || exit 45
    head -c "$config_size" > "$stage/config.json" || exit 45
    [[ $(digest "$stage/relay") == "$binary_sum" &&
       $(digest "$stage/config.json") == "$config_sum" ]] || exit 45
    echo "waymesh-v1 $id" > "$stage/owner"
    echo "$port" > "$stage/port"
    unit_text > "$stage/$unit"
    manifest "$stage" > "$stage/manifest"
    chmod 0755 "$stage/relay" "$stage"
    chmod 0644 "$stage/$unit"
    for old in "$opt/.waymesh.$id."*; do
        if [[ $old != "$stage" ]] && present "$old"; then discard_partial "$old" || exit 42; fi
    done
    mv -Tn -- "$stage" "$dir"
    [[ ! -e $stage ]] || exit 42
fi
published=1
if ! present "$link"; then ln -sT -- "$fragment" "$link" || exit 42; fi
our_link "$link" || exit 42
linked=1
if ! present "$boot"; then ln -sT -- "$fragment" "$boot" || exit 42; fi
our_link "$boot" || exit 42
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
owned || exit 42
trap - EXIT HUP INT TERM
rm -- "$dir/pending" || exit 47
if (( resume )); then echo resumed; else echo created; fi
