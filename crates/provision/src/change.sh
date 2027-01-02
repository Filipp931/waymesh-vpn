# One pinned SSH channel holds the installation lock through the external probe.
# Only fixed data files change. Keep the executable, unit and links in place.
read -r action id change old_port new_port size binary_sum old_sum new_sum old_mode new_mode extra || exit 45
[[ ( $action == change || $action == reconcile ) && -z $extra &&
   $id =~ ^[a-f0-9]{32}$ && $change =~ ^[a-f0-9]{32}$ && $id != "$change" &&
   $old_port =~ ^[1-9][0-9]{3,4}$ && $new_port =~ ^[1-9][0-9]{3,4}$ &&
   $size =~ ^[1-9][0-9]{0,3}$ && $binary_sum =~ ^[a-f0-9]{64}$ &&
   $old_sum =~ ^[a-f0-9]{64}$ && $new_sum =~ ^[a-f0-9]{64}$ && $old_sum != "$new_sum" ]] || exit 45
if [[ -z $old_mode && -z $new_mode ]]; then old_mode=ss; new_mode=ss; fi
if [[ $old_mode == ss ]]; then old_mode=both; else old_mode=$(engine_transport "$old_mode") || exit 45; fi
if [[ $new_mode == ss ]]; then new_mode=both; else new_mode=$(engine_transport "$new_mode") || exit 45; fi
max_config=1024
if [[ $new_mode != both ]]; then max_config=4096; fi
(( old_port >= 1024 && old_port <= 65535 && new_port >= 1024 && new_port <= 65535 && size <= max_config )) || exit 45

refuse() { echo refused; exit "$1"; }
scope
platform && available mkdir || refuse 40
relay_runtime || refuse 40
exec 9<"$opt"
flock -n 9 || refuse 41
if [[ $action == change ]] && changing; then exit 42; fi
if present "$receipt" || present "$dir/pending"; then exit 42; fi
for upload in "$opt/.waymesh.$id."*; do
    if present "$upload"; then exit 42; fi
done

# An interrupted switch can have a mixed manifest. Check every fixed file,
# then allow only bytes from the two exact versions bound to this change.
immutable() {
    installation_files && ! present "$dir/pending" &&
        our_link "$link" && our_link "$boot" && loaded &&
        [[ $(digest "$dir/relay") == "$binary_sum" ]]
}
matches() {
    local expected=
    if [[ $2 == "$old_sum" ]]; then expected=${old[manifest]}; else expected=${new[manifest]}; fi
    [[ $(<"$dir/port") == "$1" && $(digest "$dir/config.json") == "$2" &&
       $(digest "$dir/manifest") == "$expected" ]]
}
healthy() {
    local port=$1 transport=$old_mode
    if [[ $2 == "$new_sum" ]]; then transport=$new_mode; fi
    immutable && matches "$@" && ready
}
restart() {
    local port=$1 deadline transport=$old_mode
    if [[ $2 == "$new_sum" ]]; then transport=$new_mode; fi
    immutable && matches "$@" || return 1
    # A failed trial must not exhaust the unit's systemd start limit.
    if [[ $2 == "$old_sum" ]] && systemctl is-failed --quiet "$unit"; then
        systemctl reset-failed "$unit" || return 1
    fi
    systemctl restart "$unit" || return 1
    deadline=$((SECONDS + 5))
    until ready; do
        (( SECONDS < deadline )) && systemctl is-active --quiet "$unit" || return 1
    done
    immutable && matches "$@"
}
immutable || refuse 42
# A directory rename publishes the phase atomically. Bind its name to the
# installation inode, both IDs, ports and digests, including the executable.
inode=$(stat -c '%d:%i' "$dir") || exit 42
token=$(echo "waymesh-change-v1 $inode $id $change $old_port $new_port $binary_sum $old_sum $new_sum" | digest -)
base=$opt/.waymesh.change.$id.$old_port.$new_port.$token
mutable=(port config.json manifest)
declare -A old=() new=()
expected_manifest() {
    (cd "$dir" && sha256sum owner &&
        printf '%s  port\n%s  relay\n%s  config.json\n' "$1" "$binary_sum" "$2" &&
        sha256sum "$unit")
}
old[port]=$(echo "$old_port" | digest -)
new[port]=$(echo "$new_port" | digest -)
old[config.json]=$old_sum
new[config.json]=$new_sum
old[manifest]=$(expected_manifest "${old[port]}" "$old_sum" | digest -)
new[manifest]=$(expected_manifest "${new[port]}" "$new_sum" | digest -)

# Never clean up unknown files or a different pending change. Any missing
# backup in a trial must have already been renamed back into place.
inspect_journal() {
    local candidate file sum count expected=
    journal=
    for candidate in "$opt/.waymesh.change.$id."*; do
        present "$candidate" || continue
        [[ -z $journal && ( $candidate == "$base.stage" || $candidate == "$base.trial" ||
           $candidate == "$base.commit" ) ]] || return 1
        journal=$candidate
    done
    [[ -n $journal && -d $journal && ! -L $journal && $(stat -c '%u:%g:%a' "$journal") == 0:0:700 &&
       $(stat -c '%d:%i' "$dir") == "$inode" ]] && immutable || return 1
    for file in "${mutable[@]}"; do
        sum=$(digest "$dir/$file") || return 1
        [[ $sum == "${old[$file]}" || $sum == "${new[$file]}" ]] || return 1
        if present "$journal/old-$file"; then
            regular "$journal/old-$file" 600 && [[ $(digest "$journal/old-$file") == "${old[$file]}" ]] || return 1
            expected+=.
        elif [[ $journal == "$base.trial" && $sum != "${old[$file]}" ]]; then
            return 1
        fi
        if present "$journal/new-$file"; then
            regular "$journal/new-$file" 600 && [[ $(digest "$journal/new-$file") == "${new[$file]}" ]] || return 1
            expected+=.
        fi
    done
    count=$(find "$journal" -mindepth 1 -maxdepth 1 -printf .) && [[ $count == "$expected" ]] &&
        [[ ${1:-} != complete || $count == ...... ]]
}
advance() {
    mv -Tn -- "$journal" "$base.$1" && ! present "$journal" || return 1
    journal=$base.$1
}
finish() {
    local file
    inspect_journal || return 1
    if [[ $journal == "$base.trial" ]]; then
        for file in "${mutable[@]}"; do
            if present "$journal/old-$file"; then
                mv -T -- "$journal/old-$file" "$dir/$file" || return 1
            fi
        done
        # Always restart. On the same port a socket alone cannot identify
        # which key the running process has loaded from its credential.
        restart "$old_port" "$old_sum" && advance stage || return 1
    fi
    if [[ $journal == "$base.commit" ]]; then
        healthy "$new_port" "$new_sum" || return 1
        result=committed
    else
        healthy "$old_port" "$old_sum" || return 1
        result=reverted
    fi
    for file in "${mutable[@]}"; do
        rm -f -- "$journal/old-$file" "$journal/new-$file" || return 1
    done
    rmdir -- "$journal"
}
if [[ $action == reconcile ]]; then
    if changing; then
        finish || exit 47
        echo "$result"
    elif healthy "$new_port" "$new_sum"; then echo committed
    elif healthy "$old_port" "$old_sum"; then echo reverted
    else exit 42; fi
    exit 0
fi
matches "$old_port" "$old_sum" || refuse 42
port=$old_port
transport=$old_mode
ready || refuse 46
reservations "$dir" || refuse 42
check_destination() {
    local port=$new_port transport=$new_mode source=-
    [[ -z ${reserved[$port]:-} && -z ${reserved[$old_port]:-} ]] || refuse 43
    if [[ $port != "$old_port" ]]; then
        unused_port || refuse "$?"
    elif [[ $old_mode != both && $old_mode != "$new_mode" ]]; then
        # Same-port switches need the socket not held by the previous relay.
        if [[ $old_mode == tcp ]]; then unused_port udp || refuse "$?"
        else unused_port tcp || refuse "$?"; fi
    fi
    check_firewall || refuse 44
}
check_destination
enough_space "$size" || refuse 49

echo upload
# Keep the upload in a non-exported shell variable until complete. Builtins
# only: no key in a child process argument, environment or diagnostic.
IFS= read -r -t 20 -N "$size" config || refuse 45
[[ $(builtin printf '%s' "$config" | digest -) == "$new_sum" ]] || refuse 45
healthy "$old_port" "$old_sum" || refuse 46
check_destination
journal=$base.stage
rollback() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM PIPE
    finish || exit 47
    if (( rc == 0 )); then echo "$result"
    elif [[ $result == reverted ]]; then echo refused; fi
    exit "$rc"
}
trap 'exit 45' HUP INT TERM PIPE
mkdir -m 700 -- "$journal" || exit 42
trap rollback EXIT
for file in "${mutable[@]}"; do
    cat "$dir/$file" > "$journal/old-$file"
done
builtin printf '%s' "$config" > "$journal/new-config.json"
unset config
echo "$new_port" > "$journal/new-port"
expected_manifest "${new[port]}" "$new_sum" > "$journal/new-manifest"
inspect_journal complete && healthy "$old_port" "$old_sum" || exit 42
advance trial || exit 47
for file in "${mutable[@]}"; do
    mv -T -- "$journal/new-$file" "$dir/$file"
done
restart "$new_port" "$new_sum" || exit 46
echo trial
if IFS= read -r -t 25 decision && [[ $decision == commit ]]; then
    inspect_journal && healthy "$new_port" "$new_sum" || exit 46
    advance commit || exit 47
fi
# EXIT resolves either phase. EOF, timeout or any other answer rolls back.
exit 0
