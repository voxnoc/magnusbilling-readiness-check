#!/usr/bin/env python3
"""Offline MagnusBilling readiness inventory for an operator's Linux host."""

import argparse
import ipaddress
import json
import os
import re
import stat
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone

# Keep the ordinary entry point from writing an import cache.
sys.dont_write_bytecode = True
from local_files import LinuxFiles, components, write_report

APP = "/var/www/html/mbilling"
BACKUP = "/usr/local/src/magnus/backup"
CREDENTIALS = "/etc/asterisk/res_config_mysql.conf"
MB7_LAST_DAY = date(2026, 12, 31)
VERSION = r"[0-9]{1,3}(?:\.[0-9]{1,3}){2,3}"
NUMERIC_VERSION = r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,3}"
MB7_JOBS = (
    "servicescheck", "callchart", "notifyclient", "didcheck", "plancheck", "backup",
    "summarytablescdr", "phonebooksreprocess", "statussystem", "didwww", "alarm",
    "trunksipcodes", "notifyclientdaily", "cryptocurrency",
)
MB8_JOBS = MB7_JOBS + ("massivecall", "failtwobanip")
SIP_JAILS = ("asterisk", "asterisk-iptables", "magnusbilling-sip")
TRUE = {"yes", "true", "on", "1"}
FALSE = {"no", "false", "off", "0"}
KNOWN_OS = {
    "debian": "Debian", "ubuntu": "Ubuntu", "centos": "CentOS",
    "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "rhel": "Red Hat Enterprise Linux",
}


@dataclass(frozen=True)
class Check:
    id: str
    label: str
    status: str
    detail: str


def version(value):
    return tuple(map(int, value.split(".")))


def bool_value(value):
    normalized = value.casefold().strip()
    if normalized in TRUE:
        return True
    if normalized in FALSE:
        return False
    return None


def input_text(files, path, limit=512 * 1024):
    try:
        return files.read(path, limit), True
    except FileNotFoundError:
        return "", True
    except OSError:
        return "", False


def input_names(files, path, limit):
    try:
        return files.names(path, limit), True
    except FileNotFoundError:
        return [], True
    except OSError:
        return [], False


def assignments(text):
    values = {}
    for line in text.splitlines():
        match = re.fullmatch(r"\s*([A-Za-z_][\w-]*)\s*=\s*([^;#]*?)\s*(?:[;#].*)?", line, re.ASCII)
        if match:
            values[match[1].lower()] = match[2].strip("\"'")
    return values


def sections(text):
    name = ""
    for line in text.splitlines():
        clean = re.split(r"[;#]", line, maxsplit=1)[0].strip()
        heading = re.fullmatch(r"\[([\w. -]+)\]", clean, re.ASCII)
        if heading:
            name = heading[1].strip().casefold()
        elif clean.startswith("["):
            name = ""
        elif clean:
            match = re.fullmatch(r"([A-Za-z0-9_-]+)\s*(?:(?:=>|=)\s*(.*))?", clean)
            if match:
                yield name, match[1].lower(), (match[2] or "").strip()


def package_versions(text):
    selected = {}
    for block in re.split(r"\r?\n\r?\n", text):
        package = re.search(r"^Package: ([-a-z0-9.]+)$", block, re.MULTILINE)
        if not package or not re.search(r"^Status: install ok installed$", block, re.MULTILINE):
            continue
        field = re.search(rf"^Version: (?:[0-9]+:)?({VERSION})(?=[+~.\-A-Za-z]|$)", block, re.MULTILINE)
        if field:
            selected[package[1]] = field[1]
    return selected


def os_release(files):
    os_data = assignments(input_text(files, "/etc/os-release")[0])
    if not os_data.get("id"):
        os_data = assignments(input_text(files, "/usr/lib/os-release")[0])
    distro = os_data.get("id", "")
    os_version = os_data.get("version_id", "")
    return (distro, os_version) if distro in KNOWN_OS and re.fullmatch(NUMERIC_VERSION, os_version) else None


def stack(files, asterisk_version, os_info):
    if os_info:
        distro, os_version = os_info
        yield Check("os", "Operating system", "info", f"{KNOWN_OS[distro]} {os_version}")
    else:
        yield Check("os", "Operating system", "unknown", "No supported numeric os-release entry.")

    packages = package_versions(input_text(files, "/var/lib/dpkg/status", 16 * 1024 * 1024)[0])
    for label, pattern in (
        ("PHP", r"php[0-9]+\.[0-9]+-(cli|fpm)|libapache2-mod-php[0-9]+\.[0-9]+"),
        ("MariaDB", r"mariadb-server(?:-[0-9]+\.[0-9]+)?"),
        ("Asterisk", r"asterisk"),
    ):
        key = label.lower()
        matches = []
        for package, release in sorted(packages.items()):
            match = re.fullmatch(pattern, package)
            if match:
                variant = f" {match[1] or 'Apache module'}" if label == "PHP" else ""
                matches.append(f"{release}{variant}")
        if label == "Asterisk" and asterisk_version:
            yield Check(key, label, "info", f"{asterisk_version} (operator supplied)")
        elif matches:
            yield Check(key, label, "info", f"{', '.join(dict.fromkeys(matches))} (installed Debian package)")
        else:
            hint = " Supply --asterisk-version for a source build." if label == "Asterisk" else ""
            yield Check(key, label, "unknown", "No matching installed Debian package version." + hint)


def code_target(files):
    source = input_text(files, APP + "/protected/commands/UpdateMysqlCommand.php")[0]
    if re.search(r"(?m)^class UpdateMysqlCommand extends CConsoleCommand\s*$", source) is None:
        return None
    checkpoints = re.findall(rf"(?m)^\s*\$version\s*=\s*['\"]({VERSION})['\"]\s*;\s*$", source)
    return max(checkpoints, key=version, default=None)


def release_checks(code, deployed, today, os_info=None):
    if deployed:
        detail = f"{deployed} (operator supplied)"
        if code:
            detail += f". Latest local migration checkpoint: {code}."
        yield Check("mb_version", "MagnusBilling", "info", detail)
    elif code:
        yield Check("mb_version", "MagnusBilling", "unknown",
                    f"Local migration checkpoint: {code}. Supply --mb-version for the deployed version.")
    else:
        yield Check("mb_version", "MagnusBilling", "unknown", "Supply --mb-version for the deployed version.")

    major = version(deployed or code)[0] if deployed or code else None
    source = " (code series)" if code and not deployed else ""
    if major == 7:
        distro, os_version = os_info or ("", "")
        os_major = os_version.partition(".")[0]
        if distro == "centos" and os_major == "7":
            status, detail = "review", "CentOS 7 deployments are already unsupported."
        elif distro == "debian" and os_major in {"11", "12"}:
            status = "review"
            detail = ("Critical, security and compatibility maintenance runs through 31 December 2026."
                      if today <= MB7_LAST_DAY else "Regular maintenance ended after 31 December 2026.")
        else:
            status, detail = "unknown", "Platform eligibility is unconfirmed. The vendor documents Debian 11 and 12."
        yield Check("lifecycle", "MagnusBilling maintenance", status, f"MB7{source}. {detail}")
    elif major == 8:
        yield Check("lifecycle", "MagnusBilling maintenance", "info", f"MB8{source} is the active series.")
    else:
        yield Check("lifecycle", "MagnusBilling maintenance", "unknown", "No MB7 or MB8 series identified.")

    advisory = "CVE-2023-30258"
    if not deployed:
        yield Check("advisory", advisory, "unknown", "Supply the deployed version to compare the published range.")
        return
    padded = version(deployed) + (0,) * (4 - len(version(deployed)))
    if (6, 0, 0, 0) <= padded <= (7, 3, 0, 0):
        yield Check("advisory", advisory, "review", "In the NVD range 6.0.0 through 7.3.0. Verify patch provenance.")
    elif major in {6, 7}:
        yield Check("advisory", advisory, "review",
                    "Beyond the enumerated NVD range and in the described 6.x/7.x families. Verify patch provenance.")
    else:
        yield Check("advisory", advisory, "info", "Outside the published scope of this advisory.")


def cron_job(line, system):
    if not line.strip() or line.lstrip().startswith("#"):
        return None
    match = re.match(r"^\s*(?:@[a-z]+|(?:[\w*,/#?~\-]+\s+){4}[\w*,/#?~\-]+)\s+(.+)$", line, re.I | re.ASCII)
    if not match:
        return None
    command = re.split(r"\s+", match[1], maxsplit=1)[-1] if system else match[1]
    entrypoint = re.escape(APP + "/cron.php")
    direct = re.match(
        rf"""^(?:(?:/usr/bin/)?flock\s+-n\s+\S+\s+)?(?:/usr/bin/|/usr/local/bin/)?php(?:[0-9]+\.[0-9]+)?\s+["']?{entrypoint}["']?\s+([a-z][a-z0-9_-]{{0,63}})(?=\s|[<>]|$)""",
        command, re.I | re.ASCII,
    )
    return direct[1].lower() if direct else None


def cron_check(files, major):
    cron_names, complete = input_names(files, "/etc/cron.d", 1024)
    paths = [("/var/spool/cron/crontabs/root", False), ("/var/spool/cron/root", False), ("/etc/crontab", True)]
    paths.extend((f"/etc/cron.d/{name}", True) for name in cron_names if re.fullmatch(r"[A-Za-z0-9_-]+", name))
    jobs = Counter()
    for path, system in paths:
        text, accessible = input_text(files, path, 128 * 1024)
        complete &= accessible
        jobs.update(job for line in text.splitlines() if (job := cron_job(line, system)))
    observed = sum(jobs.values())
    baseline = {7: MB7_JOBS, 8: MB8_JOBS}.get(major)
    detail = f"{observed} direct PHP job(s) observed."
    if baseline:
        missing = [job for job in baseline if not jobs[job]]
        duplicates = sum(count - 1 for count in jobs.values())
        extras = sum(count for job, count in jobs.items() if job not in baseline)
        detail += f" MB{major} baseline: {len(baseline)}."
        if missing:
            detail += f" Baseline jobs not observed: {', '.join(missing)}."
        if duplicates or extras:
            detail += f" Duplicate jobs: {duplicates}. Jobs outside baseline: {extras}."
    if not complete:
        return Check("cron", "Scheduled jobs", "unknown", detail + " Some schedule sources were unavailable.")
    if not baseline:
        return Check("cron", "Scheduled jobs", "unknown", detail + " MB7 or MB8 baseline not selected.")
    return Check("cron", "Scheduled jobs", "review" if missing or duplicates or extras else "ok", detail)


def numeric_id(value):
    if re.fullmatch(r"[0-9]{1,10}", value) and int(value) < 2**32 - 1:
        return int(value)
    return None


def local_identities(files):
    passwd, _ = input_text(files, "/etc/passwd", 256 * 1024)
    group, _ = input_text(files, "/etc/group", 256 * 1024)
    accounts = ("asterisk", "www-data")
    group_records = []
    asterisk_gids = set()
    for line in group.splitlines():
        fields = line.split(":")
        if len(fields) != 4 or (gid := numeric_id(fields[2])) is None:
            continue
        if fields[0] == "asterisk":
            asterisk_gids.add(gid)
        members = set(fields[3].split(",")).intersection(accounts)
        group_records.append((gid, members))

    identities = {}
    for name in accounts:
        declarations = []
        for line in passwd.splitlines():
            fields = line.split(":")
            if len(fields) == 7 and fields[0] == name:
                uid, gid = numeric_id(fields[2]), numeric_id(fields[3])
                if uid is not None and gid is not None:
                    declarations.append((uid, gid))
        if len(declarations) == 1:
            uid, gid = declarations[0]
            groups = {group_id for group_id, members in group_records if name in members}
            identities[name] = (uid, groups | {gid})
    return identities, next(iter(asterisk_gids)) if len(asterisk_gids) == 1 else None


def process_identity(files, pid):
    if not pid:
        return None
    text, _ = input_text(files, f"/proc/{pid}/status", 32 * 1024)
    fields = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
    uid, gid = fields.get("Uid", "").split(), fields.get("Gid", "").split()
    if len(uid) != 4 or len(gid) != 4 or "Groups" not in fields:
        return None
    fsuid = numeric_id(uid[3])
    groups = {numeric_id(group) for group in [gid[3], *fields["Groups"].split()]}
    if fsuid is None or None in groups:
        return None
    return fsuid, groups


def allows_mode(info, identity, required):
    uid, groups = identity
    shift = 6 if uid == info.st_uid else (3 if info.st_gid in groups else 0)
    return (info.st_mode >> shift) & required == required


def permission_check(files, path, key, label, directory, actors, asterisk_gid=None):
    try:
        info = files.metadata(path)
    except FileNotFoundError:
        return Check(key, label, "review", "Standard path not found.")
    except OSError:
        return Check(key, label, "unknown", "Metadata inaccessible or path type unsupported.")
    expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not expected:
        return Check(key, label, "review", "Unexpected filesystem entry type or link count.")
    mode = stat.S_IMODE(info.st_mode)
    prefix = f"Mode {mode:04o}."
    if directory:
        non_owner_can_use = (mode & 0o050 == 0o050) or (mode & 0o005 == 0o005)
        if info.st_uid != 0 or mode & 0o7022 or mode & 0o500 != 0o500 or not non_owner_can_use:
            return Check(key, label, "review", prefix + " Review ownership, write restrictions and web-service access.")
    else:
        if info.st_uid != 0 or mode != 0o640:
            return Check(key, label, "review", prefix + " Expected mode 0640 and root owner.")
        if asterisk_gid is None:
            return Check(key, label, "unknown", prefix + " The local Asterisk group could not be resolved.")
        if info.st_gid != asterisk_gid:
            return Check(key, label, "review", prefix + " The group does not match the local Asterisk group.")

    try:
        parts = components(path)
        parents = [files.metadata("/")]
        parents.extend(files.metadata("/" + "/".join(parts[:i])) for i in range(1, len(parts)))
        if not all(stat.S_ISDIR(parent.st_mode) for parent in parents):
            raise OSError
    except OSError:
        return Check(key, label, "unknown", prefix + " Ancestor directory metadata unavailable.")

    needed = 0o5 if directory else 0o4
    for role, identity in actors:
        if identity and (not allows_mode(info, identity, needed)
                         or any(not allows_mode(parent, identity, 0o1) for parent in parents)):
            return Check(key, label, "review", prefix + f" Mode bits do not allow {role} access through this path.")
    if any(identity is None for _, identity in actors):
        return Check(key, label, "unknown", prefix + " Mode reviewed. Service-account access could not be established.")
    roles = " and ".join(role for role, _ in actors)
    return Check(key, label, "ok", prefix + f" Mode bits allow access for {roles}. ACLs were not evaluated.")


def permission_checks(files):
    accounts, asterisk_gid = local_identities(files)
    pid = service_pid(files, "/run/asterisk/asterisk.pid", {"asterisk"})
    running = process_identity(files, pid)
    asterisk = ("the Asterisk process", running) if running else ("the local Asterisk account", accounts.get("asterisk"))
    web = ("the local web-service account", accounts.get("www-data"))
    yield permission_check(files, CREDENTIALS, "db_config_permissions", "Database credential file",
                           False, (asterisk, web), asterisk_gid)
    yield permission_check(files, APP, "app_permissions", "Application directory", True, (web,))


def service_pid(files, pid_path, command):
    value, _ = input_text(files, pid_path, 1024)
    pid = value.strip()
    if re.fullmatch(r"[1-9][0-9]{0,8}", pid):
        name, _ = input_text(files, f"/proc/{pid}/comm", 1024)
        if name.strip() in command:
            return pid
    return None


def sip_checks(files, major):
    pid = service_pid(files, "/run/asterisk/asterisk.pid", {"asterisk"})
    maps = input_text(files, f"/proc/{pid}/maps", 4 * 1024 * 1024)[0] if pid else ""
    names = ("chan_sip", "chan_pjsip")
    runtime = {mod: bool(re.search(rf"/{mod}\.so(?: \(deleted\))?$", maps, re.M)) for mod in names}
    module_text, accessible = input_text(files, "/etc/asterisk/modules.conf")
    declared = {value.casefold(): key for section, key, value in sections(module_text)
                if section == "modules" and key in {"load", "noload", "require", "preload", "preload-require"}}
    for key, label in zip(names, ("chan_sip", "PJSIP")):
        if maps:
            running = runtime[key]
            mismatch = (major == 7 and running != (key == "chan_sip")) or (major == 8 and running != (key == "chan_pjsip"))
            status = "review" if mismatch else "info"
            detail = "Mapped in the Asterisk process." if running else "No mapped module found in the Asterisk process."
        elif declaration := declared.get(key + ".so"):
            status, detail = "unknown", f"Loader directive: {declaration}. Runtime module state unavailable."
        else:
            status, detail = "unknown", "Runtime module state unavailable."
        yield Check(key, label, status, detail)

    config, _ = input_text(files, "/etc/asterisk/sip.conf")
    value = next((entry for group, key, entry in reversed(list(sections(config)))
                  if group == "general" and key == "alwaysauthreject"), "")
    enabled = bool_value(value)
    if (maps and runtime["chan_pjsip"] and not runtime["chan_sip"]) or (
        not maps and major == 8 and accessible and declared.get("chan_sip.so") == "noload"
    ):
        yield Check("alwaysauthreject", "alwaysauthreject", "n/a", "Legacy chan_sip setting.")
    elif enabled is None:
        yield Check("alwaysauthreject", "alwaysauthreject", "unknown", "No explicit value in the main chan_sip file.")
    else:
        yield Check("alwaysauthreject", "alwaysauthreject", "ok" if enabled else "review",
                    "Enabled in the main chan_sip file." if enabled else "Disabled in the main chan_sip file.")


def backup_checks(files, additional, confirmed, now):
    backup_pattern = re.compile(r"backup_voip_softswitch\.[0-9_.:-]+\.tgz\Z", re.ASCII)
    types = (".tgz", ".tar.gz", ".sql", ".sql.gz", ".sql.zst", ".xbstream")
    count, newest, complete = 0, None, True
    for directory in dict.fromkeys(path for path in (BACKUP, additional) if path):
        names, accessible = input_names(files, directory, 4096)
        complete &= accessible
        for name in names:
            if directory == BACKUP and not backup_pattern.fullmatch(name):
                continue
            if directory != BACKUP and not name.lower().endswith(types):
                continue
            try:
                entry = files.metadata(f"{directory}/{name}")
            except OSError:
                complete = False
                continue
            if stat.S_ISREG(entry.st_mode) and entry.st_size > 0 and entry.st_nlink == 1:
                count += 1
                newest = max(newest, entry.st_mtime) if newest is not None else entry.st_mtime
    if newest is None:
        status = "review" if complete else "unknown"
        detail = "No non-empty archive found in the inspected backup locations."
    else:
        age = (now.timestamp() - newest) / 86400
        freshness = "older than 7 days" if age > 7 else "within 7 days"
        if age < 0:
            freshness = "dated in the future"
        status = "ok" if 0 <= age <= 7 else "review"
        detail = f"{count} archive candidate(s); newest {freshness}. Restore remains unverified."
    if not complete:
        detail += " Some backup metadata was unavailable."
        status = "unknown"
    yield Check("backup", "Local backup", status, detail)
    detail = "Operator confirmed an off-site copy. Verification requires an independent restore." if confirmed else "No off-site copy attested."
    yield Check("offsite", "Off-site backup", "info" if confirmed else "unknown", detail)


def scope(address):
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified:
        return "wildcard"
    if address.is_loopback:
        return "loopback"
    return "non-loopback"


def tcp_listeners(files):
    listeners = {}
    complete = True
    for family in ("tcp", "tcp6"):
        table, accessible = input_text(files, f"/proc/{os.getpid()}/net/{family}", 4 * 1024 * 1024)
        complete &= accessible
        lines = table.splitlines()
        remote_field = "rem_address" if family == "tcp" else "remote_address"
        if not lines or not {"local_address", remote_field, "st"}.issubset(lines[0].split()):
            complete = False
            continue
        for line in lines[1:]:
            cells = line.split()
            if len(cells) < 4:
                complete = False
                continue
            if cells[3] != "0A":
                continue
            address, _, raw_port = cells[1].partition(":")
            length = 8 if family == "tcp" else 32
            if not re.fullmatch(rf"[A-Fa-f0-9]{{{length}}}", address) or not re.fullmatch(r"[A-Fa-f0-9]{4}", raw_port):
                complete = False
                continue
            packed = b"".join(int(address[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, length, 8))
            listeners.setdefault(int(raw_port, 16), set()).add(scope(ipaddress.ip_address(packed)))
    return listeners, complete


def numeric_port(value, fallback):
    number = int(value) if re.fullmatch("[0-9]{1,5}", value) else 0
    return number if 0 < number <= 65535 else fallback


def bind_scope(value):
    try:
        return scope(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        return "unspecified or nonliteral"


def mariadb_options(files):
    paths = ["/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mariadb.cnf"]
    for directory in ("/etc/my.cnf.d", "/etc/mysql/conf.d", "/etc/mysql/mariadb.conf.d"):
        names, _ = input_names(files, directory, 256)
        paths.extend(f"{directory}/{name}" for name in names if re.fullmatch(r"[A-Za-z0-9_.-]+\.cnf", name))
    values = {}
    for path in paths:
        for group, key, value in sections(input_text(files, path)[0]):
            server_group = re.fullmatch(r"(?:mysqld|mariadb|mariadbd|server|client-server)(?:-[0-9]+\.[0-9]+)?", group)
            if server_group and key in {"port", "bind-address", "bind_address", "skip-networking", "skip_networking"}:
                values[key.replace("_", "-")] = value.strip("\"'")
    return values


def bind_checks(files):
    observed, complete = tcp_listeners(files)
    settings = {key: value for group, key, value in sections(input_text(files, "/etc/asterisk/manager.conf")[0])
                if group == "general"}
    tls_endpoint = settings.get("tlsbindaddr", "")
    tls_host, separator, tls_port = tls_endpoint.rpartition(":")
    if not separator or (tls_host.count(":") and not tls_host.endswith("]")):
        tls_host, tls_port = tls_endpoint, ""
    ami_ports = {numeric_port(settings.get("port", ""), 5038)}
    if bool_value(settings.get("tlsenable", "")) is not False:
        ami_ports.add(numeric_port(tls_port, 5039))
    ami_bind = bind_scope(settings.get("bindaddr", ""))
    if bool_value(settings.get("tlsenable", "")) is True:
        ami_bind += f" (TLS: {bind_scope(tls_host)})"
    if bool_value(settings.get("enabled", "")) is False:
        ami_bind = "disabled in main file"

    database = mariadb_options(files)
    db_ports = {numeric_port(database.get("port", ""), 3306)}
    db_scopes = {bind_scope(address.strip()) for address in database.get("bind-address", "").split(",")}
    db_bind = ", ".join(sorted(db_scopes))
    if "skip-networking" in database and bool_value(database["skip-networking"]) is not False:
        db_bind = "TCP disabled in inspected file"

    for key, label, ports, configuration in (
        ("ami", "AMI bind", ami_ports, ami_bind),
        ("db_bind", "MariaDB bind", db_ports, db_bind),
    ):
        scopes = set().union(*(observed.get(port, set()) for port in ports))
        network_scope = scopes & {"wildcard", "non-loopback"}
        summary = "Local TCP scope on candidate ports: " + (", ".join(sorted(scopes)) if scopes else "no listener observed") + "."
        if not complete:
            summary += " Local TCP coverage is incomplete."
        status = "review" if network_scope else "info" if complete else "unknown"
        yield Check(key, label, status, f"{summary} Static bind hint: {configuration}.")


def fail2ban_checks(files):
    pid = service_pid(files, "/run/fail2ban/fail2ban.pid", {"fail2ban-server", "fail2ban"})
    yield Check("fail2ban", "Fail2ban service", "info" if pid else "unknown",
                "PID file matches a running Fail2ban process." if pid else "No verified Fail2ban process marker.")
    jails, complete = input_names(files, "/etc/fail2ban/jail.d", 512)
    eligible = [name for name in jails if re.fullmatch(r"[A-Za-z0-9_.-]+\.(conf|local)", name)]
    paths = ["/etc/fail2ban/jail.conf"]
    paths.extend(f"/etc/fail2ban/jail.d/{name}" for name in eligible if name.endswith(".conf"))
    paths.append("/etc/fail2ban/jail.local")
    paths.extend(f"/etc/fail2ban/jail.d/{name}" for name in eligible if name.endswith(".local"))
    values, known, filters = {}, set(), {}
    for path in paths:
        text, accessible = input_text(files, path)
        complete &= accessible
        declared = re.findall(r"(?m)^\s*\[([\w-]+)\]", text)
        known.update(name.casefold() for name in declared if name.casefold() in SIP_JAILS)
        for group, key, value in sections(text):
            if group in ("default",) + SIP_JAILS and key == "enabled":
                values[group] = bool_value(value)
            if group in ("default",) + SIP_JAILS and key == "filter":
                filters[group] = value.casefold()
    if filters.get("magnusbilling-sip", filters.get("default")) != "asterisk":
        known.discard("magnusbilling-sip")
    effective = {name: values.get(name, values.get("default")) for name in known}
    enabled = [name for name in SIP_JAILS if effective.get(name) is True]
    if complete and (enabled or (effective and all(value is False for value in effective.values()))):
        detail = f"Configured enabled: {', '.join(enabled)}." if enabled else "Known SIP jails are disabled in inspected files."
        yield Check("sip_jail", "Fail2ban Asterisk SIP jail", "info" if enabled else "review",
                    detail + " Runtime jail state was not queried.")
    else:
        yield Check("sip_jail", "Fail2ban Asterisk SIP jail", "unknown",
                    "No definitive setting for a known SIP jail in available files.")


def firewall_check(files, major):
    config = assignments(input_text(files, "/etc/ufw/ufw.conf")[0])
    enabled = bool_value(config.get("enabled", ""))
    if enabled is None:
        status, detail = "unknown", "No readable UFW startup setting."
    else:
        status = "info"
        detail = "Enabled at startup." if enabled else "Disabled at startup."
    if major == 8 and enabled is not True:
        detail += " The MB8 installer can use firewalld."
    return Check("ufw", "UFW", status, detail + " Effective firewall rules were not queried.")


def collect(files, mb_version=None, asterisk_version=None, backup_dir=None, offsite=False, now=None):
    now = now or datetime.now(timezone.utc)
    code = code_target(files)
    os_info = os_release(files)
    major = version(mb_version or code)[0] if mb_version or code else None
    return [
        *stack(files, asterisk_version, os_info),
        *release_checks(code, mb_version, now.date(), os_info),
        *sip_checks(files, major),
        cron_check(files, major),
        *permission_checks(files),
        *backup_checks(files, backup_dir, offsite, now),
        *bind_checks(files),
        *fail2ban_checks(files),
        firewall_check(files, major),
    ]


def render(checks, style):
    if style == "json":
        return json.dumps({"schema_version": 1, "checks": [asdict(check) for check in checks]}, indent=2) + "\n"
    if style == "markdown":
        rows = [f"| {check.label} | {check.status.upper()} | {check.detail} |" for check in checks]
        return "\n".join(["# MagnusBilling readiness", "", "| Check | Status | Detail |", "| --- | --- | --- |", *rows, ""])
    rows = [f"{check.status.upper():7}  {check.label:28}  {check.detail}" for check in checks]
    summary = Counter(check.status for check in checks)
    counts = " · ".join(f"{summary[status]} {status}" for status in ("ok", "review", "unknown", "info", "n/a"))
    return "\n".join(["MagnusBilling readiness", "", *rows, "", counts, ""])


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. Run with --help for usage.\n")


def parse_version(value):
    if not re.fullmatch(VERSION, value):
        raise argparse.ArgumentTypeError("Expected a numeric version.")
    return value


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("--mb-version", type=parse_version, metavar="VERSION", help="Deployed MagnusBilling version observed by the operator")
    parser.add_argument("--asterisk-version", type=parse_version, metavar="VERSION", help="Asterisk version observed by the operator for a source build")
    parser.add_argument("--backup-dir", metavar="DIRECTORY", help="Additional local absolute backup directory, inspected nonrecursively")
    parser.add_argument("--offsite-confirmed", action="store_true", help="Add operator attestation of an off-site copy")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text", help="Stdout format")
    parser.add_argument("--output", metavar="FILE", help="Create a new private .md or .json report")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.exit(2, "Live collection requires Linux. Synthetic tests also run on other platforms.\n")
    report_style = None
    try:
        if args.backup_dir:
            if not components(args.backup_dir):
                raise ValueError
        if args.output:
            report_style = {"md": "markdown", "json": "json"}.get(args.output.rpartition(".")[2])
            if not report_style:
                raise ValueError
    except (OSError, ValueError):
        parser.error("Invalid local path.")
    checks = collect(LinuxFiles(), args.mb_version, args.asterisk_version, args.backup_dir, args.offsite_confirmed)
    sys.stdout.write(render(checks, args.format))
    if args.output:
        try:
            write_report(args.output, render(checks, report_style))
        except (OSError, ValueError):
            parser.exit(1, "Report could not be created. Use a new filename in a private, existing directory.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
