# Test-only replacement for systemd-run and transient systemctl actions.
# A pipe releases the manager after the monitor consumes all output.
[[ -p ack ]] || mkfifo ack
exec 8<>ack
trial_manager() {
    [[ $2 == "$unit" ]] || return 1
    if [[ $1 == stop ]]; then
        [[ ! -e stop-fail ]] || return 1
        touch stopped
        rm -f -- "$fragment" "$unit.started"
        rmdir -- "$runtime"
        return
    fi
    [[ $1 == show ]] || return 1
    case $3 in
        --property=LoadState)
            if [[ -f $fragment ]]; then echo loaded; else echo not-found; fi ;;
        --property=Description)
            if [[ -e wrong-id ]]; then echo unrelated
            elif [[ -e protocol ]]; then echo "Waymesh probe-only $(<protocol) $id 9001"
            else echo "Waymesh probe-only $id 9001"; fi ;;
        --property=FragmentPath) echo "$fragment" ;;
        --property=User) echo "$account" ;;
        --property=RuntimeDirectory) echo "$name" ;;
        --property=KillMode) echo control-group ;;
        --property=Transient|--property=DynamicUser)
            if [[ -e static ]]; then echo no; else echo yes; fi ;;
        --property=DropInPaths)
            if [[ -e override ]]; then echo override.conf; fi ;;
        --property=MainPID) echo 123 ;;
        *) return 1 ;;
    esac
}
systemd-run() {
    local command=${!#} rc=0 config
    [[ $* == *"--pipe --wait --collect --service-type=exec"* &&
       $* == *"--unit=$unit"* && $* == *"--description=$label $id $port"* &&
       $* == *"--property=RuntimeMaxSec=120"* && $* == *"--property=DynamicUser=yes"* &&
       $* == *"--property=RuntimeDirectory=$name"* &&
       $* == *"--property=TemporaryFileSystem=/opt:rw,nosuid,nodev,size=$size,mode=1703"* &&
       $* == *"--working-directory=/opt"* && $command == *"exec ./relay --probe-only $port" ]] || exit 98
    mkdir "$runtime" || exit 98
    touch "$fragment" "$unit.started" launched
    # Exercise the actual staged read and checksum. Never execute the image.
    command=${command%exec ./relay --probe-only *}
    [[ $command != *'exec '* ]] || exit 98
    (cd "$runtime" && export -f stat && /bin/bash -ec "$command") || rc=1
    [[ ! -d $runtime/$name || $(command stat -c %a "$runtime/$name") == 700 ]] || exit 98
    if (( !rc )) && read -r config && [[ $config == fixture ]]; then
        echo ready
    else
        rc=1
    fi
    exec 1>&-
    read -r -t 10 -u 8 event && [[ $event == done ]] || exit 98
    rm -f -- "$runtime/$name/relay" "$fragment" "$unit.started"
    rmdir -- "$runtime/$name"
    rmdir -- "$runtime"
    return "$rc"
}
