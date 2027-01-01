# Only invoked by a separate owner action. No relay artifacts are uploaded.
read -r -a fields || exit 45
(( ${#fields[@]} >= 3 && ${#fields[@]} <= 7 )) || exit 45
[[ ${fields[0]} == packages && ${fields[1]} =~ ^[01]$ ]] || exit 45
[[ $EUID == 0 && $(uname -sm) == 'Linux x86_64' && -d $root/run/systemd/system ]] || exit 40
os_release >/dev/null && systemctl show --property=Version --value >/dev/null || exit 40
available apt-get && available dpkg && available dpkg-query && available dpkg-deb || exit 48
declare -A approved=()
packages=()
for package in "${fields[@]:2}"; do
    case $package in
        iproute2) tool=ss ;;
        util-linux) tool=flock ;;
        diffutils) tool=cmp ;;
        findutils) tool=find ;;
        grep) tool=grep ;;
        *) exit 45 ;;
    esac
    [[ -z ${approved[$package]:-} ]] || exit 45
    approved[$package]=$tool
    if ! available "$tool"; then packages+=("$package"); fi
done
if (( !${#packages[@]} )); then echo installed; exit 0; fi
# The plan and the final APT hook must enforce the same approval, even
# when the solver sees different packages between the two transactions.
allowed="${packages[*]}"
if [[ " $allowed " == *' iproute2 '* ]]; then
    allowed+=' libbpf1 libmnl0 libxtables12 libelf1 libelf1t64'
fi

# Fail closed on local overrides that bypass package authentication.
for list in "$root"/etc/apt/sources.list "$root"/etc/apt/sources.list.d/*.{list,sources}; do
    [[ -f $list ]] || continue
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%%#*}
        if [[ ${line,,} =~ (trusted|allow-insecure|allow-weak)[[:space:]]*[:=][[:space:]]*(true|yes|1|on) ]]; then exit 48; fi
    done < "$list"
done
audit=$(dpkg --audit 2>&1) || exit 48
[[ -z $audit ]] || exit 48
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
options=(-o DPkg::Lock::Timeout=0 -o Acquire::Retries=0
         -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowWeakRepositories=false
         -o Acquire::AllowDowngradeToInsecureRepositories=false
         -o APT::Get::AllowUnauthenticated=false -o APT::Get::allow-Downgrades=false)
apt_run() {
    if ! result=$(apt-get "${options[@]}" "$@" 2>&1); then
        case $result in
            *'Could not get lock'*|*'Unable to acquire the dpkg frontend lock'*) exit 41 ;;
            *) exit 48 ;;
        esac
    fi
}
if [[ ${fields[1]} == 1 ]]; then apt_run -o APT::Update::Error-Mode=any update; fi
has_indexes || exit 48
install=(--no-install-recommends --no-upgrade --no-remove install "${packages[@]}")
apt_run --simulate "${install[@]}"
# Accept new packages only. The optional libraries cover the runtime
# dependencies of iproute2 on supported minimal distributions.
while read -r op name details; do
    case $op in
        Remv|Purg) exit 48 ;;
        Inst|Conf)
            [[ $details == '('* ]] || exit 48
            [[ " $allowed " == *" $name "* ]] || exit 48 ;;
    esac
done <<< "$result"
# Recheck the actual archives under APT's lock before dpkg receives them.
# A changed solver result must not bring in another service or an upgrade.
guard='allowed=" '"$allowed"' "
while IFS= read -r path; do
    pkg=$(dpkg-deb --field "$path" Package) || exit 1
    case "$allowed" in *" $pkg "*) ;; *) exit 1 ;; esac
    if state=$(dpkg-query --show --showformat="\${db:Status-Status}" "$pkg" 2>/dev/null); then
        case $state in not-installed|config-files) ;; *) exit 1 ;; esac
    elif [ "$?" -ne 1 ]; then exit 1; fi
done'
apt_run -o "DPkg::Pre-Install-Pkgs::=$guard" --assume-yes "${install[@]}"
for tool in "${approved[@]}"; do available "$tool" || exit 48; done
echo installed
