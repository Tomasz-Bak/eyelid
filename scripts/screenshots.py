#!/usr/bin/env python3
"""Render the README screenshots from a synthetic eyelidd log.

Nothing is read from the host: the NDJSON log is generated here (documentation and private
address ranges, reserved `.test` names for the suspicious traffic, fake hashes and pids), then
fed to the release `eyelid-top` (driven in a pseudo-terminal) and `eyelid-log`. Their ANSI
output is rendered to SVG by a small terminal emulator.

Usage: scripts/screenshots.py [--out docs/screenshots] [--no-build]
"""

import argparse
import fcntl
import hashlib
import json
import os
import pty
import random
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from html import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release")
S = 1_000_000_000
MS = 1_000_000

# ---------------------------------------------------------------------------------------------
# Synthetic log
# ---------------------------------------------------------------------------------------------

TCP, UDP = 6, 17
ESTABLISHED, SYN_SENT, FIN_WAIT1, CLOSE = 1, 2, 4, 7
LAN_IP = "192.168.1.50"
LAN_RESOLVER = "192.168.1.1:53"
BOOT_ID = "3f2a9c1e-5b7d-4e08-9a61-c0ffee000001"


def fake_hash(path):
    return hashlib.blake2s(b"eyelid-synthetic:" + path.encode()).hexdigest()


class Log:
    """Accumulates records; `t` is the scenario clock in epoch nanoseconds."""

    def __init__(self, start_ns, seed=7):
        self.t = start_ns
        self.rng = random.Random(seed)
        self.lines = []  # (timestamp_ns, json line)
        self.next_pid = 4100
        self.sport = 41000

    def emit(self, ts, obj):
        self.lines.append((ts, json.dumps(obj, separators=(",", ":"))))

    def rec(self, kind, data):
        self.emit(data["timestamp_ns"], {"event_type": kind, "data": data})

    def advance(self, ms):
        self.t += int(ms * MS)

    def pid(self):
        self.next_pid += self.rng.randint(1, 9)
        return self.next_pid

    def exec(self, comm, path, ppid, uid=1000, pid=None, exe_path=None, snapshot_ts=None):
        pid = pid or self.pid()
        data = {
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "gid": uid,
            "comm": comm,
            "filename": path,
            "exe_hash": fake_hash(exe_path or path),
        }
        if exe_path:
            data["exe_path"] = exe_path
        if snapshot_ts is not None:
            data["snapshot"] = True
        data["timestamp_ns"] = snapshot_ts if snapshot_ts is not None else self.t
        self.rec("process_exec", data)
        return pid

    def exit(self, pid, started_ns, code=0):
        self.rec(
            "process_exit",
            {"pid": pid, "exit_code": code, "duration_ms": (self.t - started_ns) // MS, "timestamp_ns": self.t},
        )

    def dns(self, pid, comm, domain, answers=(), qtype=1, rcode=0, listed=False, server=LAN_RESOLVER,
            latency_us=None):
        self.sport = 30000 + self.rng.randint(0, 30000)
        data = {
            "client_addr": f"{LAN_IP}:{self.sport}",
            "server_addr": server,
            "client_pid": pid,
            "client_comm": comm,
            "domain": domain,
            "qtype": qtype,
            "action": "listed" if listed else "observed",
        }
        if rcode is not None:
            data["rcode"] = rcode
        data["latency_us"] = 0 if rcode is None else (latency_us or self.rng.randint(900, 38000))
        data["timestamp_ns"] = self.t
        if answers:
            data["answers"] = list(answers)
        self.rec("dns_query", data)

    def _sock(self, pid, proto, saddr, sport, daddr, dport, old, new, domain=None):
        data = {
            "pid": pid,
            "protocol": proto,
            "family": 10 if ":" in daddr else 2,
            "saddr": saddr,
            "daddr": daddr,
            "sport": sport,
            "dport": dport,
            "old_state": old,
            "new_state": new,
            "timestamp_ns": self.t,
        }
        if domain:
            data["remote_domain"] = domain
        self.rec("socket_state", data)

    def connect(self, pid, daddr, dport, domain=None):
        self.sport += self.rng.randint(1, 40)
        sport = self.sport
        self._sock(pid, TCP, LAN_IP, sport, daddr, dport, CLOSE, SYN_SENT, domain)
        self.advance(self.rng.randint(8, 40))
        self._sock(pid, TCP, LAN_IP, sport, daddr, dport, SYN_SENT, ESTABLISHED, domain)
        return (pid, sport, daddr, dport, domain)

    def accept(self, pid, sport, peer, peer_port):
        self._sock(pid, TCP, LAN_IP, sport, peer, peer_port, 3, ESTABLISHED)

    def close(self, conn):
        pid, sport, daddr, dport, domain = conn
        self._sock(pid, TCP, LAN_IP, sport, daddr, dport, ESTABLISHED, FIN_WAIT1, domain)
        self.advance(2)
        self._sock(pid, TCP, LAN_IP, sport, daddr, dport, FIN_WAIT1, CLOSE, domain)

    def encrypted(self, pid, comm, kind, daddr, dport, basis, domain=None, proto=TCP):
        data = {"pid": pid, "comm": comm, "kind": kind, "protocol": proto, "daddr": daddr, "dport": dport,
                "basis": basis}
        if domain:
            data["remote_domain"] = domain
        data["timestamp_ns"] = self.t
        self.rec("encrypted_dns", data)


# Sites resolved during the scenario: name -> IPv4 answers (documentation ranges only).
SITES = {
    "github.com": ["203.0.113.10"],
    "api.github.com": ["203.0.113.11"],
    "objects.githubusercontent.com": ["203.0.113.12", "203.0.113.13"],
    "crates.io": ["198.51.100.20"],
    "static.crates.io": ["198.51.100.21", "198.51.100.22"],
    "index.crates.io": ["198.51.100.23"],
    "docs.rs": ["198.51.100.30"],
    "en.wikipedia.org": ["198.51.100.40"],
    "upload.wikimedia.org": ["198.51.100.41"],
    "news.ycombinator.com": ["198.51.100.50"],
    "lwn.net": ["198.51.100.60"],
    "distfiles.gentoo.org": ["192.0.2.70", "192.0.2.71"],
    "mirror.example.net": ["192.0.2.80"],
    "pool.ntp.org": ["192.0.2.90", "192.0.2.91", "192.0.2.92"],
    "imap.example.com": ["192.0.2.100"],
    "smtp.example.com": ["192.0.2.101"],
    "fonts.example.org": ["192.0.2.110"],
    "cdn.example.org": ["192.0.2.111", "192.0.2.112"],
}


def build_log(now_ns, live_s):
    """Returns (lines, facts): log lines sorted by time and the pids/times the captures need."""
    span_s = 18 * 60
    start = now_ns - span_s * S
    log = Log(start)
    boot_time = start - (2 * 86400 + 5 * 3600) * S

    log.emit(start, {"event_type": "boot", "timestamp_ns": start, "boot_id": BOOT_ID,
                     "boot_time_ns": boot_time, "daemon_pid": 2231, "version": "0.1.0", "bpf": True,
                     "observe": True})

    # Boot-time /proc snapshot: processes that were already running.
    def snap(pid, ppid, comm, path, uid, age_s):
        log.exec(comm, path, ppid, uid=uid, pid=pid, snapshot_ts=start - int(age_s * S))

    snap(1, 0, "init", "/sbin/init", 0, 190000)
    snap(412, 1, "udevd", "/sbin/udevd", 0, 189990)
    snap(901, 1, "syslog-ng", "/usr/sbin/syslog-ng", 0, 189950)
    snap(944, 1, "dhcpcd", "/sbin/dhcpcd", 0, 189940)
    snap(978, 1, "chronyd", "/usr/sbin/chronyd", 123, 189930)
    snap(1003, 1, "sshd", "/usr/sbin/sshd", 0, 189920)
    snap(1020, 1, "cronie", "/usr/sbin/crond", 0, 189910)
    snap(1044, 1, "stubby", "/usr/bin/stubby", 105, 189900)
    snap(1290, 1, "agetty", "/sbin/agetty", 0, 189890)
    snap(2231, 1, "eyelidd", "/usr/local/bin/eyelidd", 970, 2)
    snap(2240, 2231, "eyelidd", "/usr/local/bin/eyelidd", 970, 2)
    snap(1388, 1, "login", "/bin/login", 0, 160000)
    snap(1402, 1388, "bash", "/bin/bash", 1000, 159990)
    snap(1460, 1402, "Xorg", "/usr/bin/Xorg", 1000, 159900)
    snap(1475, 1402, "i3", "/usr/bin/i3", 1000, 159890)
    snap(1502, 1475, "alacritty", "/usr/bin/alacritty", 1000, 150000)
    snap(1510, 1502, "tmux: server", "/usr/bin/tmux", 1000, 149990)
    snap(1514, 1510, "bash", "/bin/bash", 1000, 149980)
    snap(1515, 1510, "bash", "/bin/bash", 1000, 149970)
    snap(1601, 1475, "firefox", "/usr/lib64/firefox/firefox", 1000, 90000)
    snap(1622, 1601, "Socket Process", "/usr/lib64/firefox/firefox", 1000, 89990)
    snap(1640, 1601, "Isolated Web Co", "/usr/lib64/firefox/firefox", 1000, 89000)
    snap(1655, 1601, "Isolated Web Co", "/usr/lib64/firefox/firefox", 1000, 42000)
    snap(1702, 1475, "thunderbird", "/usr/lib64/thunderbird/thunderbird", 1000, 88000)
    snap(1790, 1514, "nvim", "/usr/bin/nvim", 1000, 7200)
    snap(1795, 1790, "rust-analyzer", "/home/dev/.cargo/bin/rust-analyzer", 1000, 7190)

    # Connections that already exist and stay open.
    log.advance(400)
    log.dns(1702, "thunderbird", "imap.example.com", SITES["imap.example.com"])
    log.advance(30)
    imap = log.connect(1702, "192.0.2.100", 993, "imap.example.com")
    log.advance(200)
    log.accept(1003, 22, "192.168.1.23", 52144)
    log.advance(500)
    log.encrypted(1044, "stubby", "dot", "9.9.9.9", 853, "port", "dns.quad9.net")
    log.connect(1044, "9.9.9.9", 853, "dns.quad9.net")
    log.advance(800)
    log.dns(1622, "Socket Process", "mozilla.cloudflare-dns.com", ["104.16.248.249"])
    log.advance(20)
    log.connect(1622, "104.16.248.249", 443, "mozilla.cloudflare-dns.com")
    log.encrypted(1622, "Socket Process", "doh", "104.16.248.249", 443, "known_hostname",
                  "mozilla.cloudflare-dns.com")

    def browse(domain, keep=False):
        log.dns(1622, "Socket Process", domain, SITES[domain])
        log.advance(log.rng.randint(1, 6))
        log.dns(1622, "Socket Process", domain, qtype=28, rcode=0)
        log.advance(log.rng.randint(5, 30))
        c = log.connect(1622, SITES[domain][0], 443, domain)
        if not keep:
            log.advance(log.rng.randint(800, 9000))
            log.close(c)
        return c

    heartbeat_every = 60 * S
    next_hb = start + heartbeat_every
    seq = 0

    def tick(ms):
        nonlocal next_hb, seq
        log.advance(ms)
        while log.t >= next_hb:
            seq += 1
            log.emit(next_hb, {"event_type": "heartbeat", "timestamp_ns": next_hb, "boot_id": BOOT_ID, "seq": seq})
            next_hb += heartbeat_every

    facts = {}

    # Minute 1-3: browsing.
    for d in ["news.ycombinator.com", "lwn.net", "en.wikipedia.org", "upload.wikimedia.org", "fonts.example.org"]:
        tick(log.rng.randint(4000, 20000))
        browse(d)
    tick(2500)
    log.dns(1622, "Socket Process", "ads.tracker.test", ["192.0.2.200"], listed=True)
    tick(9000)

    # Minute 3: cron job syncs the time and refreshes a mirror list.
    t0 = log.t
    run = log.exec("run-parts", "/bin/run-parts", 1020, uid=0)
    tick(15)
    sh = log.exec("sh", "/bin/sh", run, uid=0)
    tick(10)
    curl0 = log.exec("curl", "/usr/bin/curl", sh, uid=0)
    tick(4)
    log.dns(curl0, "curl", "mirror.example.net", SITES["mirror.example.net"])
    tick(20)
    c = log.connect(curl0, "192.0.2.80", 443, "mirror.example.net")
    tick(640)
    log.close(c)
    log.exit(curl0, t0 + 25 * MS)
    tick(5)
    log.exit(sh, t0 + 15 * MS)
    log.exit(run, t0)
    tick(30000)
    log.dns(978, "chronyd", "pool.ntp.org", SITES["pool.ntp.org"])
    tick(40000)

    # Minute 5-9: development in tmux.
    t_git = log.t
    git = log.exec("git", "/usr/bin/git", 1515)
    tick(6)
    ssh = log.exec("ssh", "/usr/bin/ssh", git)
    tick(3)
    log.dns(ssh, "ssh", "github.com", SITES["github.com"])
    log.dns(ssh, "ssh", "github.com", qtype=28, rcode=0)
    tick(18)
    c = log.connect(ssh, "203.0.113.10", 22, "github.com")
    tick(1900)
    log.close(c)
    log.exit(ssh, t_git + 9 * MS)
    tick(40)
    log.exit(git, t_git)
    tick(25000)

    t_cargo = log.t
    cargo = log.exec("cargo", "/home/dev/.cargo/bin/cargo", 1515)
    tick(30)
    for d in ["index.crates.io", "static.crates.io"]:
        log.dns(cargo, "cargo", d, SITES[d])
        tick(12)
    cc = log.connect(cargo, "198.51.100.23", 443, "index.crates.io")
    tick(2200)
    log.close(cc)
    rustcs = []
    for _ in range(9):
        tick(log.rng.randint(80, 900))
        p = log.exec("rustc", "/home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc", cargo)
        rustcs.append((p, log.t))
    for p, ts in rustcs:
        tick(log.rng.randint(400, 6000))
        log.exit(p, ts)
    tick(800)
    log.exit(cargo, t_cargo)
    tick(12000)
    for d in ["docs.rs", "crates.io", "api.github.com"]:
        tick(log.rng.randint(3000, 15000))
        browse(d)
    tick(2000)
    log.dns(1622, "Socket Process", "docs.rs.example", rcode=3)  # typo: NXDOMAIN
    tick(30000)

    # Minute 10: a script from a downloaded archive runs a dropped binary.
    t_sh = log.t
    sh2 = log.exec("sh", "/bin/sh", 1514)
    facts["dropper_sh"] = sh2
    tick(40)
    curl = log.exec("curl", "/usr/bin/curl", sh2)
    tick(3)
    log.dns(curl, "curl", "cdn.example.org", SITES["cdn.example.org"])
    tick(15)
    c = log.connect(curl, "192.0.2.111", 443, "cdn.example.org")
    tick(1300)
    log.close(c)
    log.exit(curl, t_sh + 40 * MS)
    tick(30)
    chmod = log.exec("chmod", "/bin/chmod", sh2)
    tick(2)
    log.exit(chmod, log.t - 2 * MS)
    tick(10)
    upd = log.exec("upd", "./upd", sh2, exe_path="/tmp/.cache/x/upd")
    facts["upd"] = upd
    facts["upd_ts"] = log.t
    tick(25)
    log.dns(upd, "upd", "beacon.evil.test", ["198.51.100.66"], listed=True, server="8.8.8.8:53")
    tick(30)
    beacon = log.connect(upd, "198.51.100.66", 4444, "beacon.evil.test")
    tick(500)
    log.dns(upd, "upd", "update.evil.test", rcode=None, server="8.8.8.8:53")
    tick(2000)
    log.exit(sh2, t_sh)
    tick(20000)

    # Minute 11-18: background traffic; the dropped binary keeps beaconing.
    domains = ["github.com", "objects.githubusercontent.com", "en.wikipedia.org", "lwn.net", "docs.rs",
               "news.ycombinator.com", "distfiles.gentoo.org"]
    kept = []
    while log.t < now_ns - (live_s + 25) * S:
        tick(log.rng.randint(5000, 25000))
        r = log.rng.random()
        if r < 0.55:
            c = browse(log.rng.choice(domains), keep=len(kept) < 5 and log.rng.random() < 0.4)
            if c[4] and len(kept) < 5 and not any(k[4] == c[4] for k in kept):
                kept.append(c)
        elif r < 0.75:
            log.dns(upd, "upd", "beacon.evil.test", ["198.51.100.66"], listed=True, server="8.8.8.8:53")
        elif r < 0.85:
            log.dns(1702, "thunderbird", "smtp.example.com", SITES["smtp.example.com"])
        else:
            t = log.t
            p = log.exec("date", "/usr/bin/date", 1514)
            tick(2)
            log.exit(p, t)
    log.close(imap)
    tick(100)
    log.dns(1702, "thunderbird", "imap.example.com", SITES["imap.example.com"])
    tick(20)
    log.connect(1702, "192.0.2.100", 993, "imap.example.com")

    # The tail, written while eyelid-top is running so the header shows a live rate: a small cargo
    # build, page loads in the browser and the dropped binary beaconing.
    log.t = now_ns
    end = now_ns + live_s * S
    cargo = log.exec("cargo", "/home/dev/.cargo/bin/cargo", 1515)
    rustc = "/home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc"
    running, open_conns = [], []
    while log.t < end:
        tick(log.rng.randint(100, 300))
        r = log.rng.random()
        if r < 0.2 and len(running) < 3:
            running.append((log.exec("rustc", rustc, cargo), log.t))
        elif r < 0.4 and running:
            log.exit(*running.pop(0))
        elif r < 0.6:
            d = log.rng.choice(domains)
            log.dns(1622, "Socket Process", d, SITES[d])
            tick(3)
            log.dns(1622, "Socket Process", d, qtype=28, rcode=0)
            tick(15)
            open_conns.append(log.connect(1622, SITES[d][0], 443, d))
        elif r < 0.8 and open_conns:
            log.close(open_conns.pop(0))
        elif r < 0.9:
            log.dns(upd, "upd", "beacon.evil.test", ["198.51.100.66"], listed=True, server="8.8.8.8:53")
        else:
            log.dns(1702, "thunderbird", "smtp.example.com", SITES["smtp.example.com"])

    log.lines.sort(key=lambda x: x[0])
    facts["beacon"] = beacon
    return log.lines, facts


# ---------------------------------------------------------------------------------------------
# Terminal emulation (just what eyelid-top and eyelid-log emit) and SVG rendering
# ---------------------------------------------------------------------------------------------

PALETTE = {
    30: "#484f58", 31: "#ff7b72", 32: "#3fb950", 33: "#d29922", 34: "#58a6ff", 35: "#bc8cff", 36: "#39c5cf",
    37: "#b1bac4", 90: "#6e7681", 91: "#ffa198", 92: "#56d364", 93: "#e3b341", 94: "#79c0ff", 95: "#d2a8ff",
    96: "#56d4dd", 97: "#ffffff",
}
DEFAULT_FG, DEFAULT_BG = "#c9d1d9", "#0d1117"
CSI = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])")


class Screen:
    def __init__(self, cols, rows=None):
        self.cols = cols
        self.fixed = rows is not None
        self.rows = rows or 1
        self.grid = [self._blank() for _ in range(self.rows)]
        self.x = self.y = 0
        self.style = (None, None, False, False)  # fg, bg, bold, reverse

    def _blank(self):
        return [(" ", (None, None, False, False)) for _ in range(self.cols)]

    def _ensure_row(self):
        while self.y >= len(self.grid):
            if self.fixed:
                self.grid.pop(0)
                self.y -= 1
            self.grid.append(self._blank())

    def _sgr(self, params):
        fg, bg, bold, rev = self.style
        codes = [int(p) for p in params.split(";") if p] or [0]
        for c in codes:
            if c == 0:
                fg, bg, bold, rev = None, None, False, False
            elif c == 1:
                bold = True
            elif c == 22:
                bold = False
            elif c == 7:
                rev = True
            elif c == 27:
                rev = False
            elif 30 <= c <= 37 or 90 <= c <= 97:
                fg = c
            elif c == 39:
                fg = None
            elif 40 <= c <= 47:
                bg = c - 10
            elif c == 49:
                bg = None
        self.style = (fg, bg, bold, rev)

    def feed(self, text):
        i = 0
        while i < len(text):
            ch = text[i]
            if ch == "\x1b":
                m = CSI.match(text, i)
                if not m:
                    i += 1
                    continue
                params, final = m.groups()
                i = m.end()
                if params.startswith("?"):
                    continue
                if final == "m":
                    self._sgr(params)
                elif final in "Hf":
                    parts = [int(p) if p else 1 for p in params.split(";")] if params else [1, 1]
                    parts += [1] * (2 - len(parts))
                    self.y, self.x = parts[0] - 1, parts[1] - 1
                    self._ensure_row()
                elif final == "K":
                    row = self.grid[self.y]
                    for c in range(self.x, self.cols):
                        row[c] = (" ", self.style)
                elif final == "J" and params == "2":
                    self.grid = [self._blank() for _ in range(len(self.grid))]
                continue
            i += 1
            if ch == "\n":
                self.y += 1
                self.x = 0
                self._ensure_row()
            elif ch == "\r":
                self.x = 0
            elif ch >= " ":
                if self.x >= self.cols:
                    self.x = 0
                    self.y += 1
                    self._ensure_row()
                self.grid[self.y][self.x] = (ch, self.style)
                self.x += 1

    def trimmed(self):
        rows = list(self.grid)
        while rows and all(c == " " for c, _ in rows[-1]):
            rows.pop()
        return rows


def to_svg(rows, cols, title):
    cw, lh, fs, pad, bar = 8.4, 18, 14, 14, 30
    width = round(cols * cw + 2 * pad)
    height = round(len(rows) * lh + 2 * pad + bar)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" rx="8" fill="{DEFAULT_BG}"/>',
        f'<rect width="{width}" height="{bar}" rx="8" fill="#161b22"/>',
        f'<rect y="{bar - 8}" width="{width}" height="8" fill="#161b22"/>',
        '<circle cx="18" cy="15" r="6" fill="#ff5f57"/><circle cx="38" cy="15" r="6" fill="#febc2e"/>'
        '<circle cx="58" cy="15" r="6" fill="#28c840"/>',
        f'<text x="{width / 2}" y="20" fill="#8b949e" text-anchor="middle" '
        f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,\'DejaVu Sans Mono\',monospace" '
        f'font-size="13">{escape(title)}</text>',
        f'<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,\'DejaVu Sans Mono\',monospace" '
        f'font-size="{fs}" xml:space="preserve">',
    ]
    for r, row in enumerate(rows):
        y0 = bar + pad + r * lh
        runs = []
        for c, (ch, st) in enumerate(row):
            if runs and runs[-1][1] == st:
                runs[-1][2].append(ch)
            else:
                runs.append([c, st, [ch]])
        for start, (fg, bg, bold, rev), chars in runs:
            fgc = PALETTE.get(fg, DEFAULT_FG)
            bgc = PALETTE.get(bg) if bg else None
            if rev:
                fgc, bgc = bgc or DEFAULT_BG, fgc
            x = pad + start * cw
            w = len(chars) * cw
            if bgc:
                out.append(f'<rect x="{x:.1f}" y="{y0}" width="{w:.1f}" height="{lh}" fill="{bgc}"/>')
            text = "".join(chars)
            if text.strip():
                weight = ' font-weight="bold"' if bold else ""
                out.append(
                    f'<text x="{x:.1f}" y="{y0 + 13.5}" fill="{fgc}"{weight} textLength="{w:.1f}" '
                    f'lengthAdjust="spacingAndGlyphs">{escape(text)}</text>'
                )
    out.append("</g></svg>")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------------------------
# Captures
# ---------------------------------------------------------------------------------------------


def capture_top(log_name, cwd, cols, rows, steps, feeder):
    """Runs eyelid-top in a pty; `steps` is [(keys, settle_s, name)], returns {name: Screen}."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(cwd)
        os.environ["TERM"] = "xterm-256color"
        os.execv(os.path.join(BIN, "eyelid-top"), ["eyelid-top", log_name])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    os.kill(pid, signal.SIGWINCH)
    feeder.start()
    screen = Screen(cols, rows)
    shots = {}

    def pump(seconds):
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            r, _, _ = select.select([fd], [], [], left)
            if r:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    return
                screen.feed(data.decode("utf-8", "replace"))

    pump(1.0)
    for keys, settle, name in steps:
        if keys:
            os.write(fd, keys.encode())
        pump(settle)
        shots[name] = [list(r) for r in screen.grid]
    os.write(fd, b"q")
    pump(0.3)
    os.waitpid(pid, 0)
    feeder.join()
    return shots


def run_log(args, cwd):
    out = subprocess.run([os.path.join(BIN, "eyelid-log"), *args], cwd=cwd, check=True, capture_output=True,
                         text=True).stdout
    width = max(len(re.sub(r"\x1b\[[0-9;]*m", "", line)) for line in out.splitlines())
    screen = Screen(max(width, 60))
    screen.feed(out)
    return screen


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "screenshots"))
    ap.add_argument("--no-build", action="store_true")
    opts = ap.parse_args()

    if not opts.no_build:
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "eyelid-tui", "-p", "eyelid-log"], cwd=ROOT,
                       check=True)
    os.makedirs(opts.out, exist_ok=True)

    live_s = 6
    now_ns = time.time_ns()
    lines, facts = build_log(now_ns, live_s)
    initial = [l for ts, l in lines if ts <= now_ns]
    tail = [(ts, l) for ts, l in lines if ts > now_ns]

    tmp = tempfile.mkdtemp(prefix="eyelid-shots-")
    try:
        log_name = "eyelidd.ndjson"
        log_path = os.path.join(tmp, log_name)
        with open(log_path, "w") as f:
            f.write("\n".join(initial) + "\n")

        def feed_tail():
            with open(log_path, "a") as f:
                for ts, line in tail:
                    delay = (ts - time.time_ns()) / S
                    if delay > 0:
                        time.sleep(delay)
                    f.write(line + "\n")
                    f.flush()

        cols, rows = 132, 36
        steps = [
            ("", 1.2, "top-processes"),
            ("2", 1.2, "top-connections"),
            ("3", 1.2, "top-dns"),
            ("4", 1.2, "top-events"),
        ]
        shots = capture_top(log_name, tmp, cols, rows, steps, threading.Thread(target=feed_tail))
        for name, grid in shots.items():
            write_svg(opts.out, name, grid, cols, "eyelid-top")

        upd = facts["upd"]
        at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime((facts["upd_ts"] + 2 * S) // S))
        logs = {
            "log-summary": ["summary", "--top", "3", log_name],
            "log-filter": ["filter", "--color", "--pid", str(upd), log_name],
            "log-report": ["timeline", "--pid", str(upd), "--at", at, "--window", "2m", log_name],
        }
        for name, args in logs.items():
            screen = run_log(args, tmp)
            rows_ = screen.trimmed()
            write_svg(opts.out, name, rows_, screen.cols, "eyelid-log " + " ".join(args))
    finally:
        shutil.rmtree(tmp)


def write_svg(out_dir, name, grid, cols, title):
    path = os.path.join(out_dir, name + ".svg")
    with open(path, "w") as f:
        f.write(to_svg(grid, cols, title))
    print(path)


if __name__ == "__main__":
    sys.exit(main())
