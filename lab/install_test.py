#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""Install the app on a real Debian machine, then update it, go back, and give it
bad releases, the way the app's own page does it.

    ./install_test.py IMAGE

IMAGE is debian-12-genericcloud-amd64.qcow2 from
https://cloud.debian.org/images/cloud/bookworm/latest/. The virtual machine
reaches the internet for two packages; only a port on 127.0.0.1 leads into it.
Its disk goes to /var/tmp, which unlike /tmp is not in memory.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import bcrypt

import agh

REPO = Path(__file__).resolve().parent.parent
LOGIN = "it is a $ecret #1"
HERE = "/opt/parental-controls"
UPSTREAM = "/srv/git/parental-controls"
SETTINGS = f"""ADGUARD_URL=http://127.0.0.1:3000
ADGUARD_USER=lab
ADGUARD_PASSWORD='{LOGIN}'
ROUTER_IP=192.168.10.4
CHILDREN_NET=192.168.20.0/24
MODES_PASSWORD=long-enough
"""
# The parent's browser: api.py PATH [JSON]
API = """import http.client, json, pathlib, sys
kept = pathlib.Path("/root/cookie")
def call(path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", timeout=20)
    conn.request("POST" if body else "GET", path, body, {"Content-Type": "application/json",
                 "Cookie": kept.read_text() if kept.exists() else ""})
    reply = conn.getresponse()
    if cookie := reply.getheader("Set-Cookie"):
        kept.write_text(cookie.split(";")[0])
    return reply.read().decode()
if not kept.exists():
    call("/api/login", json.dumps({"password": "long-enough"}))
print(call(*sys.argv[1:]))
"""
failures = 0


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok else ""), flush=True)


class Machine:
    def __init__(self, folder: Path, image: Path, memory: int = 1024, disk: str = "6G"):
        self.folder, self.port = folder, agh.free_port()
        run = lambda *args: subprocess.run(args, check=True, capture_output=True, cwd=folder)
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "key")
        run("qemu-img", "create", "-q", "-f", "qcow2", "-b", str(image), "-F", "qcow2", "disk.qcow2", disk)
        (folder / "meta-data").write_text("instance-id: test\nlocal-hostname: modes\n")
        (folder / "user-data").write_text("#cloud-config\ndisable_root: false\nusers:\n  - name: root\n"
                                          f"    ssh_authorized_keys: ['{(folder / 'key.pub').read_text().strip()}']\n")
        run("genisoimage", "-quiet", "-o", "seed.iso", "-V", "cidata", "-J", "-r", "user-data", "meta-data")
        self.proc = subprocess.Popen([
            "setpriv", "--pdeathsig", "KILL", "qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", str(memory),
            "-smp", "2", "-display", "none", "-serial", "file:serial.log", "-drive", "file=disk.qcow2,if=virtio",
            "-drive", "file=seed.iso,if=virtio,format=raw,readonly=on",
            "-nic", f"user,model=virtio,hostfwd=tcp:127.0.0.1:{self.port}-:22"], cwd=folder)
        self.wait()

    def wait(self) -> None:
        for _ in range(60):
            with contextlib.suppress(subprocess.TimeoutExpired):
                if self.run("systemctl is-system-running --wait", timeout=60).strip() in ("running", "degraded"):
                    return
            time.sleep(2)
        raise RuntimeError("the machine did not start")

    def ssh(self, command: str, given: bytes | None, timeout: int) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["ssh", "-i", "key", "-p", str(self.port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "root@127.0.0.1", command],
            cwd=self.folder, input=given, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)

    def run(self, command: str, given: bytes | None = None, timeout: int = 180) -> str:
        return self.ssh(command, given, timeout).stdout.decode()

    def put(self, path: str, data: bytes) -> None:
        self.run(f"mkdir -p $(dirname {path}); cat > {path}", data)

    def api(self, path: str, body: dict | None = None) -> dict:
        out = self.run(f"python3 /root/api.py {path}" + (f" '{json.dumps(body)}'" if body else ""))
        return json.loads(out) if out.startswith("{") else {"error": out}

    def release(self, says: str, change: str) -> None:
        """Someone pushes a commit."""
        print(self.run(f"set -e; cd {UPSTREAM}; {change}; git add -A; git commit -qm '{says}'"), end="")

    def ask(self, **request: object) -> dict:
        """Ask the updater, as the page does, and wait until it is done."""
        first = self.api("/api/updates", request)
        if "error" in first:
            return first
        for _ in range(90):
            time.sleep(1)
            now = self.api("/api/updates").get("updates")  # nothing while the app restarts
            if now and not now["busy"]:
                return now
        raise RuntimeError("the updater did not finish: " + self.run("journalctl -u modes-update -n 20 -o cat"))


def working_tree() -> bytes:
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=REPO, capture_output=True, check=True).stdout
    there = b"\0".join(f for f in files.split(b"\0") if f and (REPO / f.decode()).exists())
    return subprocess.run(["tar", "-c", "--null", "-T", "-"], cwd=REPO, input=there, capture_output=True, check=True).stdout


def prepare(vm: Machine) -> None:
    conf = agh.config(3000, 53, bcrypt.hashpw(LOGIN.encode(), bcrypt.gensalt(4)).decode(), ["10.0.2.3"], None)
    conf["dns"]["bind_hosts"], conf["filters"] = ["0.0.0.0"], []
    conf["filtering"] |= {"parental_enabled": False, "safebrowsing_enabled": False}
    vm.put("/opt/agh/AdGuardHome", agh.install()[0].read_bytes())
    vm.put("/opt/agh/AdGuardHome.yaml", json.dumps(conf).encode())
    vm.put("/root/api.py", API.encode())
    vm.put("/root/tree.tar", working_tree())
    vm.run("export DEBIAN_FRONTEND=noninteractive; apt-get -qq update; apt-get -qq install -y git bind9-dnsutils; "
           "systemctl disable -q --now systemd-resolved; rm /etc/resolv.conf; echo nameserver 10.0.2.3 > /etc/resolv.conf; "
           "chmod +x /opt/agh/AdGuardHome; systemd-run --unit=adguard /opt/agh/AdGuardHome --no-check-update -w /opt/agh; "
           "ip link add kids type dummy; ip addr add 192.168.20.11/24 dev kids; ip link set kids up; "
           "git config --global user.name lab; git config --global user.email lab@example.com; git config --global init.defaultBranch main; "
           f"mkdir -p {UPSTREAM}; cd {UPSTREAM}; tar xf /root/tree.tar; git init -q", timeout=400)
    vm.release("Before updates existed", "mv app/updater.py /root/")
    vm.release("First with updates", "mv /root/updater.py app/")
    vm.release("Third", "echo >> README.md")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="modes-vm-", dir="/var/tmp") as folder:
        vm = Machine(Path(folder), Path(sys.argv[1]).resolve())
        try:
            prepare(vm)
            run(vm)
        finally:
            vm.proc.kill()
            vm.proc.wait()
    print(f"\n{failures} failed")
    return 1 if failures else 0


def run(vm: Machine) -> None:
    install = f"cd {HERE} && MODES_WATCH=3 app/install.sh; echo exit $?"
    vm.run("systemctl set-environment MODES_WATCH=3")

    def opens(name: str) -> bool:
        out = vm.run(f"dig +noall +answer @192.168.20.11 -b 192.168.20.11 {name} A")
        if "\tA\t" not in out:
            raise RuntimeError(f"no answer for {name}: {out}")
        return "\t0.0.0.0" not in out

    def settles(name: str, wanted: bool) -> bool:
        """AdGuard loads changed rules in the background."""
        started = time.monotonic()
        while opens(name) != wanted and time.monotonic() < started + 40:
            time.sleep(0.5)
        print(f"       {name} {'open' if wanted else 'blocked'} after {time.monotonic() - started:.0f} s")
        return opens(name) == wanted

    def state() -> dict:
        return vm.api("/api/state")

    print("Installing")
    out = vm.run(f"git clone -q {UPSTREAM} {HERE}; {install}")
    check("the first run makes the settings file", "Fill in /etc/modes.env" in out and out.endswith("exit 0\n"), out)
    check("only root can read it", vm.run("stat -c '%a %U' /etc/modes.env") == "600 root\n")
    out = vm.run(install)
    check("a missing setting is named", "set ADGUARD_URL" in out and "exit 1" in out, out)
    vm.put("/etc/modes.env", SETTINGS.replace("ADGUARD_URL=", "PROFILES='/root/none.json'\nADGUARD_URL=").encode())
    out = vm.run(install)
    check("so is a profiles file that is not there", "/root/none.json" in out and "exit 1" in out, out)
    vm.put("/etc/modes.env", SETTINGS.encode())
    out = vm.run(install)
    check("it starts", "The app is running" in out and out.endswith("exit 0\n"), out)
    check("not as root", vm.run("ps -o user= -C python3").strip() != "root")
    check("an unknown device gets the default profile", settles("example.com", True))
    vm.api("/api/modes", {"changes": [{"mac": "others", "mode": "study"}]})
    check("and can be put on a list of sites", settles("example.com", False) and opens("www.khanacademy.org"))
    now = vm.api("/api/updates")["updates"]
    check("the page knows the version", now["installed"]["number"] == 3 and now["installed"]["says"] == "Third", now)
    check("earlier versions without the updater are not offered", [c["number"] for c in now["earlier"]] == [2], now)
    check("automatic updates start switched off", now["auto"] is False)

    print("Updating from the page")
    vm.release("Example opens in Study", "sed -i 's/\"only\": \\[/\"only\": [{\"name\": \"Example\", \"domains\": [\"example.com\"]}, /' profiles.json")
    now = vm.ask(do="check")
    check("a new version is found", [c["number"] for c in now["newer"]] == [4] and now["checked"], now)
    check("and shown on the main page", state()["installed"]["newer"] == 1)
    now = vm.ask(do="to", hash=now["newer"][0]["hash"])
    check("it is installed", now["installed"]["number"] == 4 and now["result"]["ok"] and not now["newer"], now)
    check("its profiles apply", settles("example.com", True))
    check("still logged in", "devices" in state())

    print("Bad releases")
    vm.release("Does not start", "echo 'raise SystemExit(\"broken on purpose\")' >> app/profiles.py")
    now = vm.ask(do="check")
    bad = now["newer"][0]["hash"]
    now = vm.ask(do="to", hash=bad)
    check("one that does not start is not installed", now["installed"]["number"] == 4 and not now["result"]["ok"]
          and "goes on as before" in now["result"]["text"], now)
    check("with the reason", "broken on purpose" in now["result"]["log"], now["result"])
    check("the app works", opens("example.com") and "devices" in state())
    tried = vm.ask(do="auto", on=True)["result"]["at"]
    vm.run("systemctl start modes-update.service")
    now = vm.api("/api/updates")["updates"]
    check("the nightly run does not try it again", now["auto"] and now["installed"]["number"] == 4 and now["failed"] == bad
          and now["result"]["at"] == tried, now)
    vm.release("Falls over after starting", "git checkout -q HEAD~1 -- app/profiles.py; "
               "sed -i 's/^    server.serve_forever()/    time.sleep(1.5); raise SystemExit(\"fell over\")/' app/server.py")
    vm.run("systemctl start modes-update.service", timeout=300)
    now = vm.api("/api/updates")["updates"]
    check("one that falls over after starting is undone at night", now["installed"]["number"] == 4
          and now["result"]["text"].startswith("Version 6 did not start"), now)
    vm.release("A mistake in the profiles", "git checkout -q HEAD~2 -- app/server.py; sed -i 's/khanacademy/khanacadmy/' profiles.json")
    started = vm.run("systemctl show --value -p ActiveEnterTimestampMonotonic modes")
    now = vm.ask(do="check")
    now = vm.ask(do="to", hash=now["newer"][0]["hash"])
    check("a mistake in the profiles is reported", 'no site list "khanacadmy"' in now["result"]["log"] and now["installed"]["number"] == 4, now)
    check("the app was running all along", vm.run("systemctl show --value -p ActiveEnterTimestampMonotonic modes") == started and "devices" in state())
    vm.release("Good again", "sed -i 's/khanacadmy/khanacademy/' profiles.json")
    vm.run("systemctl start modes-update.service", timeout=300)
    now = vm.api("/api/updates")["updates"]
    check("the next good one is installed at night", now["installed"]["number"] == 8 and now["result"]["ok"], now)

    print("Going back")
    old = next(c for c in now["earlier"] if c["number"] == 3)
    now = vm.ask(do="to", hash=old["hash"])
    check("the earlier version runs", now["installed"]["number"] == 3 and now["result"]["ok"], now)
    check("automatic updates are then off", now["auto"] is False and "now off" in now["result"]["text"], now["result"])
    vm.run("systemctl start modes-update.service")
    now = vm.api("/api/updates")["updates"]
    check("the nightly run leaves it there", now["installed"]["number"] == 3 and len(now["newer"]) == 5, now)
    check("with its own profiles", settles("example.com", False))
    out = vm.run(f"cd {HERE} && git pull -q && MODES_WATCH=3 app/install.sh; echo exit $?")
    now = vm.api("/api/updates")["updates"]
    check("git pull and install.sh by hand still work", "exit 0" in out and now["installed"]["number"] == 8, out)
    check("the version runs from a copy", "/versions/" in vm.run("grep ExecStart /etc/systemd/system/modes.service"))

    print("What the page may not do")
    first = vm.run(f"cd {UPSTREAM}; git rev-list --max-parents=0 HEAD").strip()
    for what, wanted in (("a version from before the updater", first), ("not a version", "--upload-pack=touch /root/bad"), ("a branch name", "main")):
        now = vm.ask(do="to", hash=wanted)
        check(f"refused: {what}", now["installed"]["number"] == 8 and not now["result"]["ok"], now)
    check("without logging in", "Log in" in vm.run("rm /root/cookie.no 2>/dev/null; python3 - <<'X'\nimport urllib.request, urllib.error\n"
          "try: urllib.request.urlopen(urllib.request.Request('http://127.0.0.1/api/updates', b'{\"do\":\"check\"}', {'Content-Type': 'application/json'}))\n"
          "except urllib.error.HTTPError as e: print(e.read().decode())\nX"))
    vm.run("ln -s /etc/shadow /run/modes/request; sleep 3")
    now = vm.api("/api/updates")["updates"]
    check("a link in place of a request is not followed", "unknown" in now["result"]["text"] and not now["busy"]
          and vm.run("test -s /etc/shadow && echo there") == "there\n", now["result"])

    print("Changes made on the server")
    vm.run(f"cd {HERE} && sed -i 's/\"name\": \"AdGuard\"/\"name\": \"Kids\"/' profiles.json")
    vm.release("Another change to AdGuard", "sed -i 's/\"name\": \"AdGuard\"/\"name\": \"Children\"/' profiles.json")
    now = vm.ask(do="check")
    now = vm.ask(do="to", hash=now["newer"][0]["hash"])
    check("an edited file is not overwritten", "profiles.json" in now["result"]["text"] and now["installed"]["number"] == 8
          and "Kids" in vm.run(f"cat {HERE}/profiles.json"), now)
    vm.run(f"cd {HERE} && git checkout -q profiles.json")

    now = vm.ask(do="to", hash=vm.api("/api/updates")["updates"]["newer"][0]["hash"])
    good = now["installed"]["number"]
    check("without the edit it is installed", now["result"]["ok"] and good == 9, now)

    out = vm.run(install)
    now = vm.ask(do="check")
    check("install.sh from a clone that is behind keeps the version from the page", "exit 0" in out and "Nothing is new" in out
          and now["installed"]["number"] == good, (out, now))
    out = vm.run(f"git -C {HERE} pull -q; sed -i 's/\"name\": \"Children\"/\"name\": \"Kids\"/' {HERE}/profiles.json; {install}")
    check("a change made in the clone is installed by hand", "exit 0" in out and "Kids" in [p["name"] for p in state()["profiles"]], out)
    vm.run(f"git -C {HERE} reset -q --hard; {install}")
    vm.run(f"mkdir {HERE}/sites/school; echo school.example > {HERE}/sites/school/domains.txt")
    out = vm.run(install)
    check("a new file that git does not know is named", "sites/school/domains.txt" in out and "exit 1" in out and "devices" in state(), out)
    vm.run(f"rm -r {HERE}/sites/school")
    check("and taken back", "Kids" not in [p["name"] for p in state()["profiles"]], state()["profiles"])

    print("Going back, then changing a setting")
    old = vm.ask(do="check")["earlier"][0]
    vm.ask(do="to", hash=old["hash"])
    out = vm.run(install)
    check("install.sh keeps the version gone back to", vm.ask(do="check")["installed"]["number"] == old["number"] and "exit 0" in out, out)
    vm.run("cp /etc/modes.env /root/modes.env; sed -i 's/^CHILDREN_NET=.*/CHILDREN_NET=nonsense/' /etc/modes.env")
    started = vm.run("systemctl show --value -p InvocationID modes")
    out = vm.run(install)
    check("a wrong setting is named, and the app was not touched", "bad setting" in out and "exit 1" in out
          and vm.run("systemctl show --value -p InvocationID modes") == started and "devices" in state(), out)
    vm.run("cp /root/modes.env /etc/modes.env")
    vm.run(f"cd {HERE}; echo >> README.md; {install}; git checkout -q README.md; {install}")
    check("a change in the clone is installed again", vm.ask(do="check")["installed"]["number"] == good)

    print("An installation by hand is interrupted")
    vm.run("systemctl set-environment MODES_WATCH=3")
    vm.run(f"cd {HERE}; echo >> README.md; (MODES_WATCH=60 setsid app/install.sh >/root/hand.log 2>&1 &); "
           "for i in $(seq 60); do sleep 0.5; grep -q Watching /root/hand.log || systemctl show --value -p ActiveEnterTimestampMonotonic modes >/dev/null; "
           "test -e /var/lib/modes-update/unfinished && break; done; sleep 6; pkill -f 'updater.py by_hand'; pkill -f app/install.sh; sleep 1; echo stopped")
    for _ in range(40):
        time.sleep(1)
        now = vm.api("/api/updates").get("updates")
        if now and not now["busy"] and "interrupted" in (now["result"] or {}).get("text", ""):
            break
    check("it is undone within a minute by itself", now and "interrupted" in now["result"]["text"] and "devices" in state(), now)
    check("and the updater still listens", not vm.ask(do="check").get("error"))
    vm.run(f"git -C {HERE} checkout -q README.md")

    print("By hand, what does not run is not kept either")
    vm.run(f"cd {HERE} && echo 'raise SystemExit(\"broken by hand\")' >> app/profiles.py")
    out = vm.run(install)
    check("the version before runs", "broken by hand" in out and "exit 1" in out and "goes on as before" in out and "devices" in state(), out)
    vm.run(f"git -C {HERE} reset -q --hard; sed -i 's/^DynamicUser=yes/User=no-such-user/' {HERE}/app/modes.service")
    out = vm.run(install)
    check("when systemd cannot start it, its reason is shown", "no-such-user" in out or "user" in out.lower() and "exit 1" in out, out)
    check("and the version before runs", f"back on version {good}" in out and "devices" in state(), out)
    vm.run(f"git -C {HERE} reset -q --hard")
    now = vm.ask(do="check")
    check("the updater still listens", not now.get("error") and now["installed"]["number"] == good, now)

    print("Worse releases")

    def bad(what: str, change: str, why: str, undo: str, says: str = "back on version") -> None:
        vm.release(what, change)
        now = vm.ask(do="check")
        now = vm.ask(do="to", hash=now["newer"][0]["hash"])
        check(f"{what}: undone", now["installed"]["number"] == good and not now["result"]["ok"]
              and says in now["result"]["text"] and why in now["result"]["log"], now)
        check("the devices are as before", [(d["name"], d["mode"]) for d in (*state()["devices"], state()["others"])] == devices, state())
        vm.release("Undo that", undo)

    leases = '{"16:00:00:00:00:01": {"ipaddrs": ["192.168.20.11"], "name": "tablet"}}'
    vm.run(f"systemctl stop modes; sed -i 's/^ROUTER_IP=.*/ROUTER_IP=127.0.0.1/' /etc/modes.env; systemctl start modes; sleep 3; "
           f"curl -s -d '{leases}' http://127.0.0.1/router/devices || python3 -c \"import urllib.request as u; "
           f"u.urlopen('http://127.0.0.1/router/devices', open('/dev/stdin','rb').read())\" <<< '{leases}'")
    vm.api("/api/devices/put", {"mac": "16:00:00:00:00:01", "name": "Tablet", "mode": "adguard-off"})
    devices = [("Tablet", "adguard-off"), ("Everything else", "study")]
    check("a device is set up", [(d["name"], d["mode"]) for d in state()["devices"]] == devices[:1], state())
    was = "git checkout -q HEAD~1 -- ."
    bad("An installer without its permission", "chmod -x app/install.sh", "Permission denied", was)
    bad("An updater that does not work", "sed -i '1a raise SystemExit(5)' app/updater.py", "updater", was, "goes on as before")
    bad("A profile renamed, then a crash", "sed -i 's/\"id\": \"adguard-off\"/\"id\": \"free\"/' profiles.json; "
        "sed -i 's/^    server.serve_forever()/    time.sleep(2.5); raise SystemExit(\"fell over\")/' app/server.py", "fell over", was)

    print("The power goes during an update")
    vm.release("Starts, and never settles", "sed -i 's/^    server.serve_forever()/    time.sleep(12); raise SystemExit(\"fell over\")/' app/server.py")
    vm.run("systemctl set-environment MODES_WATCH=25")
    now = vm.ask(do="check")
    vm.api("/api/updates", {"do": "to", "hash": now["newer"][0]["hash"]})
    for _ in range(30):
        time.sleep(0.5)
        if now["newer"][0]["hash"] in vm.run("cat /etc/systemd/system/modes.service"):
            break
    time.sleep(2)
    check("it is under way", vm.run("ls /var/lib/modes-update/unfinished") == "/var/lib/modes-update/unfinished\n")
    with contextlib.suppress(subprocess.TimeoutExpired):
        vm.run("echo b > /proc/sysrq-trigger", timeout=5)
    time.sleep(8)
    vm.wait()
    vm.run("systemctl set-environment MODES_WATCH=3; systemctl is-active adguard || systemd-run --unit=adguard /opt/agh/AdGuardHome --no-check-update -w /opt/agh; "
           "ip link add kids type dummy; ip addr add 192.168.20.11/24 dev kids; ip link set kids up")
    for _ in range(90):
        now = vm.api("/api/updates").get("updates")
        if now and not now["busy"] and now["result"] and "interrupted" in now["result"]["text"]:
            break
        time.sleep(1)
    check("the update is undone by itself", now and now["installed"]["number"] == good and "interrupted" in now["result"]["text"], now)
    check("the devices are as before", [(d["name"], d["mode"]) for d in (*state()["devices"], state()["others"])] == devices, state())
    vm.release("Undo that", was)

    print("With a full disk")
    vm.release("Falls over again", "sed -i 's/^    server.serve_forever()/    time.sleep(1.5); raise SystemExit(\"fell over\")/' app/server.py")
    now = vm.ask(do="check")
    vm.run("fallocate -l $(( $(df --output=avail -B1 / | tail -1) - 200000 )) /full || true; dd if=/dev/zero of=/full2 bs=4k 2>/dev/null")
    vm.api("/api/updates", {"do": "to", "hash": now["newer"][0]["hash"]})
    time.sleep(45)
    check("an update does not stop the app", "devices" in state(), state())
    vm.run("rm -f /full /full2; systemctl start modes-update.service", timeout=300)
    now = vm.ask(do="check")
    check("with space again it goes on", now.get("installed", {}).get("number") == good and not now["busy"], now)
    vm.release("Undo that", was)

    print("The updater keeps working")
    for i in range(8):
        vm.api("/api/updates", {"do": "auto", "on": i % 2 == 0})
        time.sleep(0.7)
    time.sleep(3)
    check("after many quick taps", vm.run("systemctl is-active modes-update.path") == "active\n" and not vm.api("/api/updates")["updates"]["busy"])
    vm.run("systemctl kill -s KILL modes; sleep 8")
    check("after a crash of the app", not vm.ask(do="check").get("error"))
    vm.run("truncate -s 0 /var/lib/modes-update/status.json")
    check("with a damaged status file the page works", "devices" in state())
    vm.run("systemctl start modes-update.service")
    now = vm.api("/api/updates")["updates"]
    check("and the nightly run repairs it", now and now["installed"]["number"] == good and not now["problem"], now)
    vm.run(f"cd {HERE} && git pull -q && MODES_WATCH=3 app/install.sh")
    now = vm.ask(do="check")
    check("installing by hand puts it right", now["installed"]["number"] > good and not now["newer"] and not now["problem"], now)
    vm.run("mkdir /run/modes/request; sleep 4")
    check("a folder in place of a request does no harm", not vm.ask(do="check").get("error"))
    good = now["installed"]["number"]
    vm.run(f"cd {UPSTREAM}; git checkout -q -b other; git branch -qD main")
    now = vm.ask(do="check")
    check("a branch that is gone is reported", "is gone" in (now["problem"] or ""), now)
    old = next(c for c in now["earlier"] if c["says"] == "Undo that")
    now = vm.ask(do="to", hash=old["hash"])
    check("going back works without it", now["installed"]["number"] == old["number"] and now["result"]["ok"], now)
    vm.run(f"cd {UPSTREAM}; git branch -q main; git checkout -q main")
    out = vm.run(install)
    now = vm.ask(do="check")
    check("install.sh by hand then keeps the version gone back to", now["installed"]["number"] == old["number"] and "stays" in out, (out, now["installed"]))
    good, waiting = now["installed"]["number"], len(now["newer"])
    vm.release("One more", "echo >> README.md")

    print("After a restart of the machine")
    vm.run("systemctl reboot")
    time.sleep(8)
    vm.wait()
    check("the app and the updater are there", vm.run("systemctl is-active modes modes-update.path modes-update.timer") == "active\n" * 3)
    now = vm.ask(do="check")
    check("and take requests", len(now["newer"]) == waiting + 1 and now["installed"]["number"] == good, now)

    vm.ask(do="to", hash=now["newer"][0]["hash"])
    good = vm.ask(do="check")["installed"]["number"]

    print("Taking it out")
    adguard = "curl -s -u 'lab:" + LOGIN + "' http://127.0.0.1:3000/control/"
    vm.run("systemd-run --unit=adguard /opt/agh/AdGuardHome --no-check-update -w /opt/agh; sleep 4; "
           "ip link add kids type dummy; ip addr add 192.168.20.11/24 dev kids; ip link set kids up; systemctl restart modes; sleep 4")
    check("AdGuard has the app's clients", "Tablet" in vm.run(adguard + "clients"))
    out = vm.run(f"systemctl kill -s STOP adguard; {HERE}/app/remove.sh; echo exit $?; systemctl kill -s CONT adguard")
    check("remove.sh says so when AdGuard does not answer", "exit 1" in out and "Run this again" in out, out)
    out = vm.run(f"{HERE}/app/remove.sh; echo exit $?")
    check("and succeeds the next time", "exit 0" in out, out)
    left = vm.run(adguard + "clients") + vm.run(adguard + "filtering/status")
    check("nothing is left in AdGuard", "Tablet" not in left and "Everything else" not in left and "Modes app" not in left, left[:600])
    check("nor of the services", vm.run("ls /etc/systemd/system | grep -c modes").strip() == "0")
    check("every device follows AdGuard again", settles("example.com", True))
    vm.run(install)
    check("install.sh brings back the same version", vm.ask(do="check")["installed"]["number"] == good)
    check("install.sh brings the devices back", [(d["name"], d["mode"]) for d in (*state()["devices"], state()["others"])] == devices, state())


if __name__ == "__main__":
    sys.exit(main())
