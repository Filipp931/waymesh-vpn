# One direct probe, serialized with permanent installs. No staging files:
# systemd owns the executable's entire lifetime, including partial uploads.
read -r action id port size sum mode extra || exit 45
[[ $id =~ ^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$ && -z $extra ]] || exit 45
label="Waymesh probe-only"
if [[ -n $mode ]]; then
    [[ $action == trial ]] || exit 45
    transport=$(engine_transport "$mode") || exit 45
    label+=" $mode"
fi
name=waymesh-trial-$id
unit=$name.service
account=wmt-${id:0:26}
run=$root/run
runtime=$run/$name
fragment=$run/systemd/transient/$unit
source=-
platform && safe_parent "$run" && [[ $(stat -f -c %T "$run") == tmpfs ]] || exit 40
exec 9<"$opt"

valid_trial_port() {
    [[ $1 =~ ^[1-9][0-9]{3,4}$ ]] && (( $1 >= 1024 && $1 <= 65535 ))
}
absent() {
    [[ $(property LoadState) == not-found ]] &&
        ! present "$runtime" && ! present "$fragment"
}
# Never stop by name alone, never remove a directory by hand. Reject static
# units, overrides, unrelated transient units and ambiguous service state.
trial_owned() {
    local dropins
    [[ $(property LoadState) == loaded && $(property Transient) == yes &&
       $(property Description) == "$label $id $port" &&
       $(property FragmentPath) == "$fragment" && $(property User) == "$account" &&
       $(property DynamicUser) == yes && $(property RuntimeDirectory) == "$name" &&
       $(property KillMode) == control-group ]] &&
        dropins=$(property DropInPaths) && [[ -z $dropins ]]
}
confirm_absence() {
    local deadline=$((SECONDS + 4)) listeners options=-ltnu
    # --collect can finish asynchronously after systemd-run returns.
    until absent; do (( SECONDS < deadline )) || return 1; done
    # A collected unit has no description. Always use the original port,
    # including on a second cleanup attempt. TIME_WAIT is not a listener.
    if [[ $transport == tcp ]]; then options=-ltn; fi
    if [[ $transport == udp ]]; then options=-lnu; fi
    listeners=$(ss -H "$options" "sport = :$port") || return 1
    if [[ -n $listeners ]]; then
        if [[ $action == cleanup ]]; then echo occupied; fi
        return 1
    fi
    echo clean
}
stop_trial() {
    local description
    if ! absent; then
        # Older receipts did not record the transport. Only the exact
        # original unit can narrow their listener check to TCP alone.
        if [[ $size == unknown ]]; then
            description=$(property Description) || return 1
            if [[ $description == "Waymesh probe-only vless $id $port" ]]; then
                transport=tcp; label+=" vless"
            fi
        fi
        trial_owned && systemctl stop "$unit" || return 1
    fi
    # A previous invocation may still be starting. Do not acknowledge
    # removal until it has released the installer lock.
    flock -w 5 9 && confirm_absence
}
if [[ $action == cleanup ]]; then
    valid_trial_port "$port" && [[ -z $sum ]] || exit 45
    if [[ $size != ss && $size != unknown ]]; then
        transport=$(engine_transport "$size") || exit 45
        label+=" $size"
    fi
    stop_trial || exit 47
    exit 0
fi
[[ $action == trial && $size =~ ^[1-9][0-9]{1,8}$ && $sum =~ ^[0-9a-f]{64}$ ]] &&
    (( size >= 64 && size <= 134217728 )) && valid_trial_port "$port" || exit 45
available systemd-run && relay_runtime && trial_paths || exit 40
flock -n 9 || exit 41
absent || exit 42
for db in passwd group; do
    if getent "$db" "$account" >/dev/null; then exit 42; else [[ $? == 2 ]] || exit 40; fi
done
reservations || exit 42
[[ -z ${reserved[$port]:-} ]] || exit 43
unused_port || exit "$?"
check_firewall || exit 44
trial_space "$size" || exit 49

# The relay reads one bounded private JSON line directly from SSH stdin.
# Only validated numeric metadata and the public binary checksum enter exec.
# Keep the dynamic user and private runtime directory under systemd control.
monitor() {
    local event
    read -r event && [[ $event == upload ]] && trial_owned || return 1
    echo upload
    read -r event && [[ $event == ready ]] || return 1
    if ! trial_owned || ! ready; then echo refused; return 1; fi
    echo ready
    if read -r event; then return 1; fi
}
rc=0
systemd-run --quiet --pipe --wait --collect --service-type=exec \
    --unit="$unit" --description="$label $id $port" \
    --property=RuntimeMaxSec=120 --property=TimeoutStartSec=10 --property=TimeoutStopSec=3 \
    --property=KillMode=control-group --property=Restart=no --property=DynamicUser=yes \
    --property="User=$account" --property="RuntimeDirectory=$name" \
    --property=RuntimeDirectoryMode=0700 --property=RuntimeDirectoryPreserve=no \
    --property=UMask=0077 --property=NoNewPrivileges=yes --property=LimitCORE=0 \
    --property=CapabilityBoundingSet= --property=ProtectSystem=strict --property=ProtectHome=yes \
    --property=PrivateDevices=yes --property=RestrictSUIDSGID=yes --property=LockPersonality=yes \
    --property=MemoryDenyWriteExecute=yes --property=RestrictAddressFamilies=AF_INET \
    --property="TemporaryFileSystem=/opt:rw,nosuid,nodev,size=$size,mode=1703" \
    --working-directory=/opt /bin/bash -ec \
    "stat -f -c %T . | grep -Fxq tmpfs
     mkdir -m 0700 $name
     cd $name
     echo upload
     head -c $size > relay
     echo '$sum  relay' | sha256sum --status -c -
     chmod 0500 relay
     exec ./relay --probe-only $port" | monitor || rc=46
confirm_absence || exit 47
exit "$rc"
