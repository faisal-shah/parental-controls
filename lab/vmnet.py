"""A private copy of the home network made of small virtual machines.

Each network segment is a hub of Unix sockets in this process. The machines have
no other network card, so nothing can reach the real network or this computer.
Machines run from a read-only OpenWrt image; their changes vanish when they stop.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import secrets
import select
import socket
import subprocess
import tarfile
import threading
import time
from pathlib import Path


class Hub:
    """Copies every Ethernet frame from one port to all the others."""

    def __init__(self, directory: Path, name: str):
        self.directory, self.name = directory, name
        self.ports: list[tuple[socket.socket, str]] = []
        self._wake_r, self._wake_w = os.pipe()
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def port(self) -> str:
        """Add a port; return the QEMU -netdev argument (without the id)."""
        n = len(self.ports)
        mine = self.directory / f"{self.name}{n}.hub"
        theirs = self.directory / f"{self.name}{n}.vm"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.bind(str(mine))
        sock.setblocking(False)
        self.ports.append((sock, str(theirs)))
        os.write(self._wake_w, b"x")
        return (f"dgram,local.type=unix,local.path={theirs},"
                f"remote.type=unix,remote.path={mine}")

    def _run(self) -> None:
        while self._running:
            ready, _, _ = select.select([self._wake_r, *(s for s, _ in self.ports)], [], [])
            for sock in ready:
                if sock == self._wake_r:
                    os.read(self._wake_r, 100)
                    continue
                frame = sock.recv(65536)
                for other, peer in list(self.ports):
                    if other is not sock:
                        try:
                            other.sendto(frame, peer)
                        except OSError:  # machine not started, stopped or busy
                            pass

    def close(self) -> None:
        self._running = False
        os.write(self._wake_w, b"x")
        self._thread.join()
        for sock, _ in self.ports:
            sock.close()


class VM:
    """One OpenWrt machine, driven through its serial console."""

    def __init__(self, directory: Path, name: str, image: Path, nics: list[tuple[Hub, str]],
                 files: dict[str, str | bytes], memory: int = 128):
        """`files` maps absolute paths to contents; scripts become executable."""
        self.name = name
        disk = directory / f"{name}.tar"
        with tarfile.open(disk, "w") as tar:
            for path, content in files.items():
                data = content.encode() if isinstance(content, str) else content
                info = tarfile.TarInfo(path.lstrip("/"))
                info.size = len(data)
                info.mode = 0o755 if data.startswith((b"#!", b"\x7fELF")) else 0o644
                tar.addfile(info, io.BytesIO(data))
        console = directory / f"{name}.console"
        args = ["setpriv", "--pdeathsig", "KILL", "qemu-system-x86_64",
                "-name", name, "-enable-kvm", "-cpu", "host", "-smp", "1", "-m", str(memory),
                "-nodefaults", "-no-user-config", "-display", "none", "-sandbox", "on",
                "-drive", f"file={image},if=virtio,format=raw,snapshot=on",
                "-chardev", f"socket,id=con,path={console},server=on,wait=off",
                "-serial", "chardev:con",
                "-drive", f"file={disk},if=virtio,format=raw,readonly=on"]
        for n, (hub, mac) in enumerate(nics):
            args += ["-netdev", f"{hub.port()},id=n{n}",
                     "-device", f"virtio-net-pci,netdev=n{n},mac={mac}"]
        self.proc = subprocess.Popen(args, env={**os.environ, "TMPDIR": str(directory)})
        self.sock = socket.socket(socket.AF_UNIX)
        for _ in range(100):
            try:
                self.sock.connect(str(console))
                break
            except OSError:
                time.sleep(0.05)
        self._boot()

    def _read_until(self, pattern: str, timeout: float) -> str:
        data, deadline = "", time.monotonic() + timeout
        while time.monotonic() < deadline:
            if select.select([self.sock], [], [], 0.2)[0]:
                data += self.sock.recv(65536).decode(errors="replace")
                if re.search(pattern, data):
                    return data
        raise TimeoutError(f"{self.name}: no {pattern!r} in:\n{data[-1500:]}")

    def power_cut(self) -> None:
        """Start again at once, with what had reached the disk."""
        self.sock.sendall(b"echo b >/proc/sysrq-trigger\n")
        self._log_in()

    def _boot(self) -> None:
        self._log_in()
        self.run("tar xf /dev/vdb -C /", 90)

    def _log_in(self) -> None:
        self._read_until("Please press Enter to activate", 90)
        for _ in range(30):  # the console may not listen yet
            self.sock.sendall(b"\n")
            try:
                self._read_until(r"root@.*# ", 1)
                break
            except TimeoutError:
                continue
        self.sock.sendall(b"dmesg -n 1; PS1=; PS2=\n")
        time.sleep(0.5)
        for _ in range(10):  # kernel messages may still break up what is typed
            with contextlib.suppress(IndexError, TimeoutError):
                if self.run("echo ready", 10) == "ready":
                    break
        # First-boot scripts and the network must have settled.
        self.run("while [ -n \"$(ls /etc/uci-defaults 2>/dev/null)\" ]; do sleep 1; done; "
                 "ubus -t 60 wait_for network.interface.loopback; sleep 3", 90)

    def run(self, command: str, timeout: float = 60) -> str:
        """Run a shell command and return what it printed."""
        # The console repeats what is typed, and the kernel may write in between. So
        # the output is what stands between two marks, which are typed in two halves.
        begin, end = secrets.token_hex(6), secrets.token_hex(6)
        line = f"echo {begin[:6]}''{begin[6:]}; {{ {command}\n}} 2>&1 </dev/null; echo {end[:6]}''{end[6:]}\n".encode()
        for i in range(0, len(line), 64):  # the emulated serial port overruns
            self.sock.sendall(line[i:i + 64])
            time.sleep(0.01)
        return self._read_until(end, timeout).split(end)[0].split(begin)[1].replace("\r", "").strip()

    def stop(self) -> None:
        self.proc.kill()
        self.proc.wait()
        self.sock.close()
