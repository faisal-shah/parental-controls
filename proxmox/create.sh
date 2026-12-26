#!/usr/bin/env bash
# Make a Proxmox container with the app in it.
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/faisal-shah/parental-controls/main/proxmox/create.sh)"
#
# Run in the shell of the Proxmox host, as root. It asks what it needs, checks the
# answers, and only then makes an unprivileged Debian 12 container. If something
# fails it removes that container again. It changes no other container, except
# for the route on AdGuard's, which it asks about.
#
# Any question can be answered beforehand, for example: var_ip=192.168.10.3/24
# and so on, with the names below; var_yes=1 skips the last question. To reserve the
# address in your router beforehand, choose a MAC address too: var_mac=BC:24:11:...
set -euo pipefail

title="Parental controls"
repo=${var_repo:-https://github.com/faisal-shah/parental-controls}
branch=${var_branch:-main}
home=/opt/parental-controls
made='' log=''
: "${var_ip:=}" "${var_gateway:=}" "${var_adguard:=}" "${var_adguard_user:=}" "${var_adguard_password:=}"
: "${var_router:=}" "${var_children:=}" "${var_password:=}"

say() { printf '\e[32m  \u2713\e[0m %s\n' "$*"; }
fail() {
    printf '\e[31m  \u2717 %s\e[0m\n' "$*" >&2
    exit 1
}
step() { printf '    %s\n' "$*"; }
finish() {
    local status=$?
    trap '' INT TERM HUP # nothing may stop the cleaning up, nor may a closed terminal
    set +e
    if [[ $status -ne 0 && $made ]]; then
        [[ -s $log ]] && tail -n 15 "$log" >&2
        echo "Removing the unfinished container $made." >&2
        pct stop "$made" >/dev/null 2>&1 || true
        pct destroy "$made" --purge >/dev/null 2>&1 || true
    fi
    rm -f "$log"
    exit "$status"
}
ask() { # ask NAME TEXT [DEFAULT]
    [[ -n ${!1:-} ]] && return
    local answer
    answer=$(whiptail --backtitle "$title" --title "$title" --inputbox "$2" 12 70 "${3:-}" 3>&1 1>&2 2>&3) || fail "Stopped. Nothing was changed."
    [[ $answer ]] || fail "An answer is needed. Nothing was changed."
    printf -v "$1" %s "$answer"
}
ask_secret() { # ask_secret NAME TEXT
    [[ -n ${!1:-} ]] && return
    local answer
    answer=$(whiptail --backtitle "$title" --title "$title" --passwordbox "$2" 12 70 3>&1 1>&2 2>&3) || fail "Stopped. Nothing was changed."
    printf -v "$1" %s "$answer"
}
is_net() { # is_net ADDRESS/SIZE
    python3 -c 'import ipaddress, sys; ipaddress.ip_interface(sys.argv[1]); sys.exit("/" not in sys.argv[1])' "$1" 2>/dev/null
}
is_address() {
    python3 -c 'import ipaddress, sys; ipaddress.IPv4Address(sys.argv[1])' "$1" 2>/dev/null
}
inside() { pct exec "$made" -- "$@"; }
add_route() { # add_route CONTAINER: now, and at each start
    pct exec "$1" -- sh -c "
        set -e
        cp /etc/network/interfaces /tmp/interfaces
        sed -i -e '\\|route replace $var_children |d' -e '/^iface eth0 inet static/a\\	up ip route replace $var_children via $var_router || true' /tmp/interfaces
        grep -q 'route replace $var_children via $var_router ' /tmp/interfaces
        cp /tmp/interfaces /etc/network/interfaces
        rm /tmp/interfaces
        ip route replace $var_children via $var_router"
}

[[ $EUID -eq 0 ]] || fail "Run this as root."
command -v pct pveam pvesm >/dev/null || fail "Run this in the shell of the Proxmox host."
trap finish EXIT
trap 'exit 130' INT TERM
trap 'exit 129' HUP
log=$(mktemp)
for conf in $(grep -lE '^tags:.*parental-controls' /etc/pve/nodes/*/lxc/*.conf 2>/dev/null || true); do
    id=$(basename "$conf" .conf)
    if grep -q '^#UNFINISHED' "$conf"; then
        fail "Container $id is left from an installation that was interrupted. Remove it, then run this again: pct stop $id; pct destroy $id --purge"
    fi
    fail "The app is already in container $id, and two would undo each other's work. Open its page instead. To replace it, first take it out: pct exec $id -- $home/app/remove.sh; pct stop $id; pct destroy $id --purge"
done

# What to make.
ask var_ip "A free address for the app, with the size of the network. It must stay the same, so choose one outside the range your router hands out.\n\nExample: 192.168.10.3/24"
is_net "$var_ip" || fail "$var_ip is not an address such as 192.168.10.3/24"
! ping -c 1 -W 1 "${var_ip%/*}" >/dev/null 2>&1 || fail "Something already answers at ${var_ip%/*}. Choose another address."
ask var_gateway "The main router's address" "$(ip -4 route show default | awk '{print $3; exit}')"
is_address "$var_gateway" || fail "$var_gateway is not an address"
ask var_adguard "Where is AdGuard Home's page?\n\nExample: http://192.168.10.2 or http://192.168.10.2:3000"
var_adguard=${var_adguard%/}
[[ $var_adguard =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || fail "$var_adguard is not an address such as http://192.168.10.2:3000"
ask var_adguard_user "The name you log in to AdGuard with"
ask_secret var_adguard_password "The password for AdGuard"
[[ $var_adguard_user$var_adguard_password != *[\'\\$'\n']* ]] || fail "This script cannot write a name or password with ' or \\ in it. Change it in AdGuard first."
status=$(curl -s -o /dev/null -m 10 -w '%{http_code}' -K - "$var_adguard/control/status" <<<"user = \"${var_adguard_user//\"/\\\"}:${var_adguard_password//\"/\\\"}\"" || true)
case $status in
200) say "AdGuard accepts the login" ;;
401 | 403) fail "AdGuard does not accept that name and password. After five wrong tries it refuses the right one too, for 15 minutes. Nothing was changed." ;;
*) fail "No AdGuard Home answers at $var_adguard. Nothing was changed." ;;
esac
ask var_router "The children's router: its address on the main network"
is_address "$var_router" || fail "$var_router is not an address"
ask var_children "The network behind the children's router.\n\nExample: 192.168.20.0/24"
python3 -c 'import ipaddress, sys; ipaddress.IPv4Network(sys.argv[1]); sys.exit("/" not in sys.argv[1])' "$var_children" 2>/dev/null ||
    fail "$var_children is not a network such as 192.168.20.0/24"
ask_secret var_password "Choose a password for the app's page, at least 8 characters"
[[ ${#var_password} -ge 8 ]] || fail "The password needs at least 8 characters."
[[ $var_password != *[\'\\$'\n']* ]] || fail "The password cannot have ' or \\ in it."

adguard_host=${var_adguard#*//}
adguard_host=${adguard_host%:*}
neighbour=
for id in $(pct list | awk 'NR > 1 && $2 == "running" {print $1}'); do
    if pct config "$id" | grep -qE "^net[0-9]+:.*ip=${adguard_host//./\\.}/"; then neighbour=$id; fi
done

var_id=${var_id:-$(pvesh get /cluster/nextid)}
var_bridge=${var_bridge:-vmbr0}
var_storage=${var_storage:-$(pvesm status --content rootdir | awk 'NR > 1 && $3 == "active" {print $1; exit}')}
templates=${var_templates:-$(pvesm status --content vztmpl | awk 'NR > 1 && $3 == "active" {print $1; exit}')}
var_mac=$(tr '[:lower:]' '[:upper:]' <<<"${var_mac:-}")
[[ ! $var_mac || $var_mac =~ ^[0-9A-F][02468ACE](:[0-9A-F]{2}){5}$ ]] || fail "$var_mac is not a MAC address such as BC:24:11:12:34:56"
! { [[ $var_mac ]] && grep -rqi -- "$var_mac" /etc/pve/nodes/*/lxc /etc/pve/nodes/*/qemu-server; } || fail "Another machine here has the MAC address $var_mac."
[[ $var_storage && $templates ]] || fail "There is no storage for containers or templates."
! pct status "$var_id" >/dev/null 2>&1 || fail "Container $var_id exists already."

if [[ ! ${var_yes:-} ]]; then
    whiptail --backtitle "$title" --title "$title" --yesno "Make container $var_id?

Address     $var_ip, on $var_bridge
Disk        4 GB on $var_storage; 512 MB memory, 1 core
AdGuard     $var_adguard
Children    $var_children behind $var_router

No device's filtering changes yet." 17 70 || fail "Stopped. Nothing was changed."
fi

pveam update >>"$log" 2>&1 || true
template=$(pveam list "$templates" | awk '{print $1}' | grep -E '/debian-12-standard_.*\.tar\.' | sort -V | tail -n 1 || true)
if [[ ! $template ]]; then
    name=$(pveam available --section system | awk '{print $2}' | grep '^debian-12-standard' | sort -V | tail -n 1 || true)
    [[ $name ]] || fail "Proxmox offers no Debian 12 template."
    step "Downloading the Debian 12 template, 120 MB"
    pveam download "$templates" "$name" >>"$log" 2>&1 || fail "The Debian 12 template could not be downloaded."
    template=$templates:vztmpl/$name
fi
say "Debian 12 template ready"

pct create "$var_id" "$template" --hostname modes --unprivileged 1 --features nesting=1 --onboot 0 \
    --cores 1 --memory 512 --swap 512 --rootfs "$var_storage:4" --timezone host \
    --net0 "name=eth0,bridge=$var_bridge,ip=$var_ip,gw=$var_gateway${var_mac:+,hwaddr=$var_mac}${var_vlan:+,tag=$var_vlan}" \
    --tags parental-controls --description "UNFINISHED" >>"$log" 2>&1 ||
    fail "Proxmox could not make the container."
made=$var_id
pct start "$made" >>"$log" 2>&1 || fail "The container does not start."
for _ in {1..30}; do
    inside getent hosts deb.debian.org >/dev/null 2>&1 && break
    sleep 1
done
inside getent hosts deb.debian.org >/dev/null 2>&1 || fail "The container cannot reach the internet. Is the gateway right?"
say "Container $made made"
step "Installing Python and git in it"

inside env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 sh -c 'apt-get -qq update && apt-get -qq -y install git python3 ca-certificates' >>"$log" 2>&1 ||
    fail "Installing git and Python failed."
inside git clone --quiet --branch "$branch" "$repo" "$home" >>"$log" 2>&1 || fail "$repo could not be cloned."
add_route "$made" || fail "The route to the children's network could not be set."
inside sh -c 'umask 077; cat > /etc/modes.env' <<E2
# Made by proxmox/create.sh. app/modes.env.example explains each line.
ADGUARD_URL=$var_adguard
ADGUARD_USER='$var_adguard_user'
ADGUARD_PASSWORD='$var_adguard_password'
ROUTER_IP=$var_router
CHILDREN_NET=$var_children
MODES_PASSWORD='$var_password'
E2
step "Starting the app and watching it for a minute"
inside "$home/app/install.sh" >>"$log" 2>&1 || fail "The app did not start."
curl -fs -m 10 -o /dev/null "http://${var_ip%/*}/" || fail "The app's page does not answer."
pct set "$made" --onboot 1 --description "Parental controls: http://${var_ip%/*} ($repo)" >>"$log" 2>&1 || fail "Proxmox could not finish the container."
kept=$made
made=''
say "The app is running in container $kept"

if [[ $neighbour ]]; then
    if [[ ${var_adguard_route:-} == yes ]] || { [[ ! ${var_yes:-} ]] && whiptail --backtitle "$title" --title "$title" --yesno "AdGuard is in container $neighbour. Give it the route to the children's network too?

By itself this changes nothing, and AdGuard is not restarted. The router change needs it." 12 70; }; then
        if add_route "$neighbour"; then
            say "AdGuard's container $neighbour has the route"
        else
            echo "  AdGuard's container $neighbour did not take the route: see router/README.md."
        fi
    fi
fi

cat <<E2

  Open  http://${var_ip%/*}  and log in.

  Reserve ${var_ip%/*} in your main router, so that no other device gets it. The
  container's MAC address is $(pct config "$kept" | sed -n 's/^net0:.*hwaddr=\([^,]*\).*/\1/p').

  For commands in the app's container, first: pct enter $kept

  Until the router is changed, no profile has any effect and nothing changes for
  any device. The steps for the router are in router/README.md; its values here:

    the line in crontab: APP_IP is ${var_ip%/*}
    wget -O /root/apply.sh https://raw.githubusercontent.com/faisal-shah/parental-controls/main/router/apply.sh
    sh /root/apply.sh $adguard_host ${var_ip%/*} $var_children
E2
