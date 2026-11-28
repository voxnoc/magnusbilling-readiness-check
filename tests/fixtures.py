"""Original synthetic observations without daemon or application code."""

import ipaddress
import os
import stat
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

import readiness

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)
CANARY = "SYNTHETIC_SECRET_DO_NOT_PRINT"
PROC = f"/proc/{os.getpid()}/net"
ROOT_CRON = "/var/spool/cron/crontabs/root"
TCP4_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
TCP6_HEADER = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
ASTERISK_GID = 140
WEB_GID = 240


class StubFiles:
    def __init__(self):
        self.contents = {}
        self.entries = {}
        self.unavailable = set()
        self.read_requests = []

    def read(self, path, limit):
        self.read_requests.append(path)
        if path == readiness.CREDENTIALS:
            raise AssertionError("Credential file contents must never be collected")
        if path in self.unavailable:
            raise PermissionError
        if path not in self.contents:
            raise FileNotFoundError
        if len(self.contents[path].encode()) > limit:
            raise OSError
        return self.contents[path]

    def metadata(self, path):
        if path not in self.entries:
            raise FileNotFoundError
        return self.entries[path]

    def names(self, path, limit):
        if path in self.unavailable:
            raise PermissionError
        prefix = path + "/"
        names = {name[len(prefix):] for name in (*self.contents, *self.entries) if name.startswith(prefix)}
        return sorted(name for name in names if "/" not in name)[:limit]


def metadata(mode, size=0, age_days=0, uid=0, gid=0):
    return SimpleNamespace(st_mode=mode, st_size=size, st_nlink=1, st_uid=uid, st_gid=gid,
                           st_mtime=NOW.timestamp() - age_days * 86400)


def proc_endpoint(address, port):
    packed = ipaddress.ip_address(address).packed
    field = "".join(f"{int.from_bytes(packed[i:i + 4], sys.byteorder):08X}" for i in range(0, len(packed), 4))
    return f"{field}:{port:04X}"


def table(address_port="", state="0A", family=4):
    header = TCP6_HEADER if family == 6 else TCP4_HEADER
    peer = proc_endpoint("::" if family == 6 else "0.0.0.0", 0)
    return header + (f"\n   0: {address_port} {peer} {state} 00000000:00000000 00:00000000 00000000 0 0 1" if address_port else "")


def synthetic(major):
    files = StubFiles()
    mb = "7.3.0" if major == 7 else "8.0.0.20"
    asterisk = "13.35.0" if major == 7 else "20.9.2"
    driver = "chan_sip" if major == 7 else "chan_pjsip"
    jobs = readiness.MB7_JOBS if major == 7 else readiness.MB8_JOBS
    system_jobs = {"cryptocurrency", "failtwobanip"}

    files.contents.update({
        "/etc/os-release": f'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="{CANARY}"',
        "/etc/passwd": f"asterisk:x:120:{ASTERISK_GID}::/:/usr/sbin/nologin\nwww-data:x:220:{WEB_GID}::/:/usr/sbin/nologin",
        "/etc/group": f"asterisk:x:{ASTERISK_GID}:www-data\nwww-data:x:{WEB_GID}:",
        "/var/lib/dpkg/status": (
            "Package: php8.2-cli\nStatus: install ok installed\nVersion: 8.2.27-1~deb12u1\n\n"
            "Package: php8.2-fpm\nStatus: install ok installed\nVersion: 8.2.26-1~deb12u1\n\n"
            "Package: mariadb-server\nStatus: install ok installed\nVersion: 1:10.11.10-0+deb12u2\n"
        ),
        readiness.APP + "/protected/commands/UpdateMysqlCommand.php": (
            "<?php\nclass UpdateMysqlCommand extends CConsoleCommand\n{\n"
            f"    $version = '{mb}';\n"
            "}\n"
        ),
        ROOT_CRON: "\n".join(f"* */2 * * * php {readiness.APP}/cron.php {job} > /tmp/{CANARY}"
                             for job in jobs if job not in system_jobs),
        "/etc/crontab": "\n".join(f"*/2 * * * * root flock -n /tmp/local.lock php {readiness.APP}/cron.php {job}"
                                   for job in jobs if job in system_jobs),
        "/run/asterisk/asterisk.pid": "1234\n",
        "/proc/1234/comm": "asterisk\n",
        "/proc/1234/status": f"Name:\tasterisk\nUid:\t120\t120\t120\t120\nGid:\t{ASTERISK_GID}\t{ASTERISK_GID}\t{ASTERISK_GID}\t{ASTERISK_GID}\nGroups:\t",
        "/proc/1234/maps": f"1-2 r-xp 000 00:11 1 /usr/lib/asterisk/modules/{driver}.so\n",
        "/etc/asterisk/modules.conf": f"[modules]\nload => {driver}.so",
        "/etc/asterisk/sip.conf": f"[general]\nalwaysauthreject=yes ; {CANARY}\n",
        "/etc/asterisk/manager.conf": f"[general]\nenabled=yes\nbindaddr=127.0.0.1\ntlsenable=no\n[operator]\nsecret={CANARY}",
        "/etc/mysql/mariadb.conf.d/60-local.cnf": "[mariadb]\nbind-address=127.0.0.1",
        f"{PROC}/tcp": table(proc_endpoint("0.0.0.0" if major == 7 else "127.0.0.1", 5038)),
        f"{PROC}/tcp6": table(proc_endpoint("::", 3306) if major == 7 else "", family=6),
        "/run/fail2ban/fail2ban.pid": "4567\n",
        "/proc/4567/comm": "fail2ban-server\n",
        "/etc/fail2ban/jail.conf": "[DEFAULT]\nenabled=false\n[asterisk]\nenabled=no",
        "/etc/fail2ban/jail.local": "[asterisk-iptables]\nenabled=yes",
        "/etc/ufw/ufw.conf": f"ENABLED={'yes' if major == 7 else 'no'}\nPRIVATE={CANARY}",
    })
    for parent in ("/", "/etc", "/etc/asterisk", "/var", "/var/www", "/var/www/html"):
        files.entries[parent] = metadata(stat.S_IFDIR | 0o755)
    files.entries.update({
        readiness.APP: metadata(stat.S_IFDIR | 0o755),
        readiness.CREDENTIALS: metadata(stat.S_IFREG | (0o644 if major == 7 else 0o640), gid=ASTERISK_GID),
    })
    if major == 8:
        files.entries[readiness.BACKUP + "/backup_voip_softswitch.2026-11-27.tgz"] = (
            metadata(stat.S_IFREG | 0o600, size=1024, age_days=1)
        )
    return files, mb, asterisk


def fixture_report(major):
    files, mb, asterisk = synthetic(major)
    return readiness.collect(files, mb_version=mb, asterisk_version=asterisk, offsite=major == 8, now=NOW)
