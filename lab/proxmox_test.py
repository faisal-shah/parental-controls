#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""Run proxmox/create.sh on a real Proxmox VE 8, in a virtual machine.

    ./proxmox_test.py IMAGE

IMAGE is the Debian 12 image of install_test.py. Proxmox is installed on it from
Proxmox's own package server. AdGuard Home runs in a container there, as it
would at home. Needs 2 GB of memory and 10 GB in /var/tmp while it runs.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

import bcrypt

import agh
import install_test
from install_test import LOGIN, Machine, check, working_tree

ADGUARD, APP, ROUTER, CHILDREN = "10.9.0.2", "10.9.0.3", "10.9.0.4", "10.9.20.0/24"
ANSWERS = {"var_ip": f"{APP}/24", "var_gateway": "10.9.0.1", "var_adguard": f"http://{ADGUARD}:3000", "var_adguard_user": "lab",
           "var_adguard_password": LOGIN, "var_router": ROUTER, "var_children": CHILDREN, "var_password": "long enough $1 \"x\"",
           "var_repo": "http://10.9.0.1:8000/.git", "var_yes": "1", "var_mac": "bc:24:11:12:34:56", "var_adguard_route": "yes"}
PROXMOX = """set -e
export DEBIAN_FRONTEND=noninteractive
hostnamectl set-hostname pve
echo '127.0.0.1 localhost
10.0.2.15 pve.example.com pve' > /etc/hosts
echo 'manage_etc_hosts: false' > /etc/cloud/cloud.cfg.d/99-hosts.cfg
wget -q https://enterprise.proxmox.com/debian/proxmox-release-bookworm.gpg -O /etc/apt/trusted.gpg.d/proxmox-release-bookworm.gpg
echo '7da6fe34168adc6e479327ba517796d4702fa2f8b4f0a9833f5ea6e6b48f6507a6da403a274fe201595edc86a84463d50383d07f64bdde2e3658108db7d6dc87  /etc/apt/trusted.gpg.d/proxmox-release-bookworm.gpg' | sha512sum -c --quiet
echo 'deb http://download.proxmox.com/debian/pve bookworm pve-no-subscription' > /etc/apt/sources.list.d/pve.list
echo 'postfix postfix/main_mailer_type select Local only' | debconf-set-selections
apt-get -qq update
apt-get -qq install -y --no-install-recommends proxmox-default-kernel pve-manager pve-container git whiptail curl iptables python3 >/root/apt.log 2>&1 || { tail -5 /root/apt.log; exit 1; }
apt-get -qq purge -y 'linux-image-*' >/dev/null 2>&1 || true
rm -f /etc/apt/sources.list.d/pve-enterprise.list
update-grub 2>/dev/null
echo installed
"""
NETWORK = """ip link add vmbr0 type bridge; ip addr add 10.9.0.1/24 dev vmbr0; ip link set vmbr0 up
sysctl -qw net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -s 10.9.0.0/24 ! -d 10.9.0.0/24 -j MASQUERADE
systemd-run --quiet --unit=repo --working-directory=/srv/repo python3 -m http.server 8000
"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="modes-vm-", dir="/var/tmp") as folder:
        vm = Machine(Path(folder), Path(sys.argv[1]).resolve(), 2048, "14G")
        try:
            run(vm)
        finally:
            vm.proc.kill()
            vm.proc.wait()
    print(f"\n{install_test.failures} failed")
    return 1 if install_test.failures else 0


def run(vm: Machine) -> None:
    print("Installing Proxmox")
    out = vm.run(PROXMOX, timeout=900)
    if "installed" not in out:
        raise RuntimeError(out)
    vm.run("systemctl reboot")
    time.sleep(8)
    vm.wait()
    print("  " + vm.run("pveversion; uname -r").replace("\n", " "), flush=True)
    # Debian's own kernel refuses in containers what Proxmox's allows.
    check("it runs Proxmox's own kernel", vm.run("uname -r").strip().endswith("-pve"))
    vm.put("/root/tree.tar", working_tree())
    vm.run("git config --global user.name lab; git config --global user.email lab@example.com; git config --global init.defaultBranch main; "
           "mkdir -p /srv/repo; cd /srv/repo; tar xf /root/tree.tar; git init -q; git add -A; git commit -qm One; git update-server-info")
    vm.run(NETWORK)
    conf = agh.config(3000, 53, bcrypt.hashpw(LOGIN.encode(), bcrypt.gensalt(4)).decode(), ["10.0.2.3"], None)
    conf["http"]["address"], conf["dns"]["bind_hosts"], conf["filters"] = "0.0.0.0:3000", ["0.0.0.0"], []
    conf["filtering"] |= {"parental_enabled": False, "safebrowsing_enabled": False}
    vm.put("/root/agh/AdGuardHome", agh.install()[0].read_bytes())
    vm.put("/root/agh/AdGuardHome.yaml", json.dumps(conf).encode())
    out = vm.run("pveam update >/dev/null; T=$(pveam available --section system | awk '{print $2}' | grep ^debian-12-standard | tail -1); "
                 "pveam download local $T >/dev/null 2>&1; pvesm set local --content rootdir,vztmpl,iso,backup; "
                 f"pct create 102 local:vztmpl/$T --hostname adguard --unprivileged 1 --rootfs local:2 --onboot 1 --net0 name=eth0,bridge=vmbr0,ip={ADGUARD}/24,gw=10.9.0.1 --features nesting=1 2>&1 | tail -3; "
                 "pct start 102; sleep 5; pct exec 102 mkdir /opt/agh; for f in AdGuardHome AdGuardHome.yaml; do pct push 102 /root/agh/$f /opt/agh/$f; done; "
                 "pct exec 102 -- chmod +x /opt/agh/AdGuardHome; printf '[Service]\\nExecStart=/opt/agh/AdGuardHome --no-check-update -w /opt/agh\\n[Install]\\nWantedBy=multi-user.target\\n' > /root/agh.service; "
                 "pct push 102 /root/agh.service /etc/systemd/system/agh.service; pct exec 102 -- systemctl enable --now agh; sleep 4; pct list", timeout=600)
    check("AdGuard runs in a container", "adguard" in out and "running" in out, out)

    def create(**change: str) -> str:
        script = "".join(f"export {k}={quoted(v)}\n" for k, v in (ANSWERS | change).items())
        vm.put("/root/answers", script.encode())
        return vm.run('. /root/answers; bash -c "$(cat /srv/repo/proxmox/create.sh)"; echo exit $?', timeout=600)

    print("Wrong answers")
    for what, change in (("an address in use", {"var_ip": f"{ADGUARD}/24"}), ("no address", {"var_ip": "10.9.0"}),
                         ("a wrong password", {"var_adguard_password": "no"}), ("no AdGuard there", {"var_adguard": "http://10.9.0.77"}),
                         ("a bad network", {"var_children": "10.9.20.1/24"}), ("a short password", {"var_password": "short"}), ("a bad MAC address", {"var_mac": "bc:24:11"})):
        out = create(**change)
        check(f"{what}: refused", "exit 1" in out and "\u2717" in out, out)
    out = create(var_branch="nothing")
    check("a failure halfway removes the container again", "exit 1" in out and "Removing" in out and vm.run("pct list | wc -l").strip() == "2", out)

    print("Interrupted")
    for what, how in (("the terminal is closed", "HUP"), ("Ctrl-C is pressed twice", "INT")):
        script = "".join(f"export {k}={quoted(v)}\n" for k, v in ANSWERS.items())
        vm.put("/root/answers", script.encode())
        # In a session of its own, as in a terminal; a shell's background job would ignore Ctrl-C.
        vm.put("/root/start.py", b"import os, signal\nsignal.signal(signal.SIGINT, signal.SIG_DFL)\nos.setsid()\n"
               b"open('/root/pid', 'w').write(str(os.getpid()))\n"
               b"os.execvp('bash', ['bash', '-c', open('/srv/repo/proxmox/create.sh').read()])\n")
        vm.run("rm -f /root/cut.log; . /root/answers; python3 /root/start.py >/root/cut.log 2>&1 & "
               "for i in $(seq 200); do sleep 0.5; grep -q 'Installing Python' /root/cut.log && break; done; sleep 2", timeout=300)
        check("it is halfway", "running                 modes" in vm.run("pct list"), vm.run("pct list; tail -5 /root/cut.log"))
        vm.run(f"P=$(cat /root/pid); kill -{how} -- -$P; sleep 1; kill -{how} -- -$P; sleep 25")
        check(f"{what}: the container is removed", vm.run("pct list | wc -l").strip() == "2", vm.run("pct list; tail -5 /root/cut.log"))
    vm.run("pct create 100 $(pveam list local | awk 'NR==2 {print $1}') --hostname modes --rootfs local:1 --tags parental-controls --description UNFINISHED")
    out = create()
    check("one left by a power cut is named, with what to do", "exit 1" in out and "pct destroy 100" in out, out)
    vm.run("pct destroy 100 --purge")
    # A wrong route from an earlier try.
    vm.run("pct exec 102 -- sed -i '/^iface eth0 inet static/a up ip route replace 10.9.20.0/24 via 10.9.0.99 || true' /etc/network/interfaces")

    print("Right answers")
    out = create()
    check("it succeeds", "exit 0" in out and "The app is running" in out, out)
    print("    " + out.replace("\n", "\n    "))
    check("it has the chosen MAC address and says so", "BC:24:11:12:34:56" in out and "hwaddr=BC:24:11:12:34:56" in vm.run("pct config 100"))
    check("the page answers", "<title>" in vm.run(f"curl -s http://{APP}/"))
    vm.put("/root/login", json.dumps({"password": ANSWERS["var_password"]}).encode())
    check("the chosen password works", '"ok": true' in vm.run(f"curl -s -H 'Content-Type: application/json' -d @/root/login http://{APP}/api/login"))
    check("the app reaches AdGuard", "Everything else" in vm.run(f"curl -s -u 'lab:{LOGIN}' http://{ADGUARD}:3000/control/clients"))
    check("the settings are for root only", vm.run("pct exec 100 -- stat -c '%a %U' /etc/modes.env").strip() == "600 root")
    zone = vm.run("pct exec 100 -- date +%Z").strip()
    check("the clock has the host's time zone", zone == vm.run("date +%Z").strip(), zone)

    def routes() -> list[bool]:
        return [f"{CHILDREN} via {ROUTER}" in vm.run(f"pct exec {i} ip route") for i in (100, 102)]

    check("both have the route", routes() == [True, True])
    print("After a restart of the containers, then of Proxmox")
    vm.run("pct reboot 100; pct reboot 102; sleep 12")
    check("both have the route", routes() == [True, True], vm.run("pct exec 102 cat /etc/network/interfaces"))
    vm.run("systemctl reboot")
    time.sleep(8)
    vm.wait()
    vm.run(NETWORK + "for i in 102 100; do pct stop $i; pct start $i; done; sleep 15", timeout=300)
    check("both have the route", routes() == [True, True])
    check("the app runs", "<title>" in vm.run(f"curl -s http://{APP}/"))
    check("and starts with Proxmox", "onboot: 1" in vm.run("pct config 100"))
    states = vm.run("pct exec 100 -- systemctl is-active modes modes-update.path modes-update.timer")
    check("with its updater", states == "active\n" * 3, states)
    out = create(var_ip="10.9.0.5/24")
    check("a second app beside it is refused", "exit 1" in out and "already in container 100" in out, out)
    check("a wrong route from before is gone", "10.9.0.99" not in vm.run("pct exec 102 cat /etc/network/interfaces"))
    print("Updating inside the container")
    vm.run("cd /srv/repo; echo >> README.md; git commit -qam Two; git update-server-info; pct exec 100 -- systemctl start modes-update.service")
    now = json.loads(vm.run("pct exec 100 -- cat /var/lib/modes-update/status.json"))
    check("a new version is found", [c["says"] for c in now["newer"]] == ["Two"], now)
    vm.put("/root/request", json.dumps({"do": "to", "hash": now["newer"][0]["hash"]}).encode())
    vm.run("pct push 100 /root/request /run/modes/request; sleep 60")
    now = json.loads(vm.run("pct exec 100 -- cat /var/lib/modes-update/status.json"))
    check("and installed", now["installed"]["says"] == "Two" and now["result"]["ok"], now)
    used = vm.run("pct exec 100 -- sh -c 'df -m / | tail -n 1; free -m; cat /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory.events'")
    disk, memory = used.splitlines()[0].split(), used.split("Mem:")[1].split()
    check("its disk is at most half full", int(disk[2]) * 2 <= int(disk[1]), used)
    check("with memory to spare, and none was refused", int(memory[5]) * 3 > int(memory[0]) and "oom_kill 0" in used, used)


def quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


if __name__ == "__main__":
    sys.exit(main())
