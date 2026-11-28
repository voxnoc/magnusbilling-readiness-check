import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import readiness
from fixtures import (
    ASTERISK_GID, CANARY, NOW, PROC, ROOT_CRON, WEB_GID, StubFiles,
    fixture_report, metadata, proc_endpoint, synthetic, table,
)
from local_files import LinuxFiles, Unavailable, components, write_report


def by_id(checks):
    return {check.id: check for check in checks}


class FixtureTests(unittest.TestCase):
    def test_mb7(self):
        checks = by_id(fixture_report(7))
        self.assertEqual(len(checks), 20)
        self.assertEqual(checks["cron"].detail, "14 direct PHP job(s) observed. MB7 baseline: 14.")
        self.assertEqual(checks["cron"].status, "ok")
        self.assertIn("runs through 31 December 2026", checks["lifecycle"].detail)
        self.assertIn("In the NVD range", checks["advisory"].detail)
        self.assertIn("Mapped", checks["chan_sip"].detail)
        self.assertIn("No mapped", checks["chan_pjsip"].detail)
        self.assertEqual(checks["alwaysauthreject"].status, "ok")
        for key in ("ami", "db_bind", "db_config_permissions", "backup"):
            self.assertEqual(checks[key].status, "review", key)
        self.assertEqual(checks["offsite"].status, "unknown")
        self.assertIn("Enabled at startup", checks["ufw"].detail)

    def test_mb8(self):
        checks = by_id(fixture_report(8))
        self.assertEqual(checks["cron"].detail, "16 direct PHP job(s) observed. MB8 baseline: 16.")
        self.assertEqual(checks["cron"].status, "ok")
        self.assertIn("active series", checks["lifecycle"].detail)
        self.assertIn("Outside the published scope", checks["advisory"].detail)
        self.assertIn("No mapped", checks["chan_sip"].detail)
        self.assertIn("Mapped", checks["chan_pjsip"].detail)
        self.assertEqual(checks["alwaysauthreject"].status, "n/a")
        self.assertIn("loopback", checks["ami"].detail)
        self.assertIn("no listener observed", checks["db_bind"].detail)
        self.assertEqual(checks["db_config_permissions"].status, "ok")
        self.assertEqual(checks["backup"].status, "ok")
        self.assertEqual(checks["app_permissions"].status, "ok")
        self.assertIn("Operator confirmed", checks["offsite"].detail)
        self.assertIn("Disabled at startup", checks["ufw"].detail)
        self.assertIn("can use firewalld", checks["ufw"].detail)
        self.assertIn("Configured enabled: asterisk-iptables", checks["sip_jail"].detail)
        self.assertEqual(checks["os"].detail, "Debian 12")
        self.assertIn("8.2.27 cli", checks["php"].detail)
        self.assertIn("8.2.26 fpm", checks["php"].detail)
        self.assertIn("10.11.10", checks["mariadb"].detail)
        self.assertIn("20.9.2", checks["asterisk"].detail)

    def test_advisory_bounds_and_maintenance_boundary(self):
        for version in ("6.0.0", "7.3.0", "7.3.0.0"):
            with self.subTest(version=version):
                checks = by_id(readiness.release_checks(None, version, readiness.MB7_LAST_DAY))
                self.assertIn("In the NVD range", checks["advisory"].detail)
        for version in ("7.3.0.1", "7.3.1", "7.7.0"):
            checks = by_id(readiness.release_checks(None, version, readiness.MB7_LAST_DAY))
            self.assertIn("Verify patch provenance", checks["advisory"].detail)
            self.assertIn("Beyond", checks["advisory"].detail)
        ended = by_id(readiness.release_checks(None, "7.7.0", readiness.date(2027, 1, 1), ("debian", "11")))
        self.assertIn("ended", ended["lifecycle"].detail)
        unknown = by_id(readiness.release_checks("8.0.0.20", None, readiness.MB7_LAST_DAY))
        self.assertEqual(unknown["advisory"].status, "unknown")

    def test_root_cron_inaccessible_is_unknown_even_with_known_jobs(self):
        files, _, _ = synthetic(8)
        files.unavailable.add(ROOT_CRON)
        check = readiness.cron_check(files, 8)
        self.assertEqual(check.status, "unknown")
        self.assertIn("2 direct PHP", check.detail)

    def test_cron_detects_missing_and_duplicate_with_same_count(self):
        files, _, _ = synthetic(7)
        files.contents[ROOT_CRON] = files.contents[ROOT_CRON].replace("servicescheck", "callchart")
        files.contents[ROOT_CRON] += "\n# @daily php /var/www/html/mbilling/cron.php servicescheck"
        check = readiness.cron_check(files, 7)
        self.assertEqual(check.status, "review")
        self.assertIn("servicescheck", check.detail)
        self.assertIn("Duplicate jobs: 1", check.detail)

    def test_if_permissions_prevent_runtime_observation_static_hints_are_labeled(self):
        files, _, _ = synthetic(7)
        files.unavailable.add("/proc/1234/maps")
        checks = by_id(readiness.sip_checks(files, 7))
        self.assertIn("Loader directive: load", checks["chan_sip"].detail)
        self.assertEqual(checks["chan_sip"].status, "unknown")

    def test_tcp_dual_stack_filters_state_and_uses_custom_port(self):
        files, _, _ = synthetic(8)
        files.contents["/etc/asterisk/manager.conf"] = "[general]\nport=5100\ntlsenable=yes\ntlsbindaddr=[::1]:5101"
        files.contents[f"{PROC}/tcp6"] = table(proc_endpoint("::ffff:127.0.0.1", 5100), family=6)
        files.contents[f"{PROC}/tcp"] = table(proc_endpoint("0.0.0.0", 5101), state="01")
        checks = by_id(readiness.bind_checks(files))
        self.assertIn("Local TCP scope on candidate ports: loopback.", checks["ami"].detail)
        self.assertEqual(checks["ami"].status, "info")

    def test_incomplete_socket_tables_do_not_produce_clear_status(self):
        files = StubFiles()
        self.assertEqual(by_id(readiness.bind_checks(files))["db_bind"].status, "unknown")
        files.contents[f"{PROC}/tcp"] = table("not-a-listener")
        self.assertEqual(by_id(readiness.bind_checks(files))["ami"].status, "unknown")

    def test_offsite_attestation_and_archive_metadata_only(self):
        files, _, _ = synthetic(8)
        extra_backup = "/synthetic/backup"
        files.entries[extra_backup + f"/{CANARY}.sql.gz"] = metadata(stat.S_IFREG | 0o600, 234, 2)
        result = by_id(readiness.backup_checks(files, extra_backup, False, NOW))
        self.assertIn("2 archive candidate", result["backup"].detail)
        self.assertEqual(result["offsite"].status, "unknown")
        self.assertNotIn(CANARY, result["backup"].detail)
        self.assertEqual(files.read_requests, [])

    def test_jail_order_and_inherited_default(self):
        files, _, _ = synthetic(8)
        files.contents["/etc/fail2ban/jail.d/99-last.local"] = "[asterisk-iptables]\nenabled=false"
        checks = by_id(readiness.fail2ban_checks(files))
        self.assertEqual(checks["sip_jail"].status, "review")
        files.contents["/etc/fail2ban/jail.d/99-last.local"] = "[DEFAULT]\nenabled=true\n[asterisk-iptables]"
        del files.contents["/etc/fail2ban/jail.local"]
        files.contents["/etc/fail2ban/jail.conf"] = "[DEFAULT]\nenabled=false\n[asterisk]"
        self.assertIn("asterisk, asterisk-iptables", by_id(readiness.fail2ban_checks(files))["sip_jail"].detail)

    def test_all_formats_are_allowlisted_and_collect_has_no_network_or_subprocess(self):
        files, mb, asterisk = synthetic(8)
        contents_before = dict(files.contents)
        entries_before = dict(files.entries)
        with patch.object(socket, "socket", side_effect=AssertionError("Socket opened")), \
             patch.object(subprocess, "Popen", side_effect=AssertionError("Command started")):
            checks = readiness.collect(files, mb, asterisk, now=NOW)
        self.assertEqual(files.contents, contents_before)
        self.assertEqual(files.entries, entries_before)
        self.assertNotIn(readiness.CREDENTIALS, files.read_requests)
        for style in ("json", "markdown", "text"):
            output = readiness.render(checks, style)
            for forbidden in (CANARY, "127.0.0.1", "/proc/1234", "/usr/lib/", "/tmp/"):
                self.assertNotIn(forbidden, output)
        parsed = json.loads(readiness.render(checks, "json"))
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(set(parsed["checks"][0]), {"id", "label", "status", "detail"})

    def test_cli_invalid_inputs_are_not_echoed(self):
        errors = StringIO()
        with patch.object(sys, "argv", ["readiness.py", "--mb-version", CANARY]), redirect_stderr(errors):
            with self.assertRaises(SystemExit) as exited:
                readiness.main()
        self.assertEqual(exited.exception.code, 2)
        self.assertNotIn(CANARY, errors.getvalue())

    def test_cli_terminal_and_optional_report(self):
        files, mb, _ = synthetic(8)
        stdout = StringIO()
        with patch.object(sys, "argv", ["readiness.py", "--mb-version", mb, "--output", "result.md"]), \
             patch.object(sys, "platform", "linux"), patch.object(readiness, "LinuxFiles", return_value=files), \
             patch.object(readiness, "write_report") as writer, redirect_stdout(stdout):
            self.assertEqual(readiness.main(), 0)
        self.assertIn("MagnusBilling readiness", stdout.getvalue())
        path, content = writer.call_args.args
        self.assertEqual(path, "result.md")
        self.assertTrue(content.startswith("# MagnusBilling readiness"))
        self.assertNotIn(CANARY, content)

    def test_real_tcp6_header_reports_ipv6_only_wildcard_and_loopback(self):
        files, _, _ = synthetic(8)
        files.contents[f"{PROC}/tcp"] = table()
        for address, expected, status in (("::", "wildcard", "review"), ("::1", "loopback", "info")):
            with self.subTest(address=address):
                files.contents[f"{PROC}/tcp6"] = table(proc_endpoint(address, 5038), family=6)
                check = by_id(readiness.bind_checks(files))["ami"]
                self.assertIn(f"candidate ports: {expected}.", check.detail)
                self.assertEqual(check.status, status)

    def test_missing_ipv6_evidence_keeps_ipv4_loopback_unknown(self):
        files, _, _ = synthetic(8)
        del files.contents[f"{PROC}/tcp6"]
        check = by_id(readiness.bind_checks(files))["ami"]
        self.assertEqual(check.status, "unknown")
        self.assertIn("loopback", check.detail)
        self.assertIn("coverage is incomplete", check.detail)

    def test_missing_ipv4_evidence_preserves_ipv6_wildcard_warning(self):
        files, _, _ = synthetic(8)
        del files.contents[f"{PROC}/tcp"]
        files.contents[f"{PROC}/tcp6"] = table(proc_endpoint("::", 3306), family=6)
        check = by_id(readiness.bind_checks(files))["db_bind"]
        self.assertEqual(check.status, "review")
        self.assertIn("wildcard", check.detail)
        self.assertIn("coverage is incomplete", check.detail)

    def test_credential_checks_correct_gid_mode_and_actual_service_group(self):
        files, _, _ = synthetic(8)
        path = readiness.CREDENTIALS
        for mode, group, expected, message in (
            (0o640, ASTERISK_GID, "ok", "Asterisk process"),
            (0o640, WEB_GID, "review", "does not match"),
            (0o400, ASTERISK_GID, "review", "Expected mode 0640"),
        ):
            with self.subTest(mode=mode, group=group):
                files.entries[path] = metadata(stat.S_IFREG | mode, gid=group)
                check = by_id(readiness.permission_checks(files))["db_config_permissions"]
                self.assertEqual(check.status, expected)
                self.assertIn(message, check.detail)
        files.entries[path] = metadata(stat.S_IFREG | 0o640, gid=ASTERISK_GID)
        files.contents["/proc/1234/status"] = (
            f"Uid:\t120\t120\t120\t120\nGid:\t{WEB_GID}\t{WEB_GID}\t{WEB_GID}\t{WEB_GID}\nGroups:\t"
        )
        check = by_id(readiness.permission_checks(files))["db_config_permissions"]
        self.assertEqual(check.status, "review")
        self.assertIn("do not allow the Asterisk process access", check.detail)

    def test_credentials_gid_missing_is_unconfirmed(self):
        files, _, _ = synthetic(8)
        files.contents["/etc/group"] = f"www-data:x:{WEB_GID}:"
        check = by_id(readiness.permission_checks(files))["db_config_permissions"]
        self.assertEqual(check.status, "unknown")
        self.assertIn("could not be resolved", check.detail)

    def test_permissions_check_directory_traversal_and_web_account(self):
        files, _, _ = synthetic(8)
        files.entries["/etc/asterisk"] = metadata(stat.S_IFDIR | 0o750, gid=ASTERISK_GID)
        files.entries[readiness.APP] = metadata(stat.S_IFDIR | 0o750, gid=WEB_GID)
        checks = by_id(readiness.permission_checks(files))
        self.assertEqual(checks["db_config_permissions"].status, "ok")
        self.assertEqual(checks["app_permissions"].status, "ok")
        files.entries["/etc/asterisk"] = metadata(stat.S_IFDIR | 0o700)
        files.entries[readiness.APP] = metadata(stat.S_IFDIR | 0o500)
        checks = by_id(readiness.permission_checks(files))
        self.assertEqual(checks["db_config_permissions"].status, "review")
        self.assertEqual(checks["app_permissions"].status, "review")
        files.entries[readiness.APP] = metadata(stat.S_IFDIR | 0o755)
        files.entries["/var/www"] = metadata(stat.S_IFDIR | 0o750, gid=0)
        checks = by_id(readiness.permission_checks(files))
        self.assertEqual(checks["app_permissions"].status, "review")
        self.assertIn("do not allow the local web-service account access", checks["app_permissions"].detail)

    def test_mb7_lifecycle_recognizes_only_verified_platforms(self):
        files, mb, asterisk = synthetic(7)
        for os_release, status, message in (
            ("ID=centos\nVERSION_ID=7", "review", "already unsupported"),
            ("ID=debian\nVERSION_ID=11", "review", "through 31 December 2026"),
            ("ID=debian\nVERSION_ID=13", "unknown", "Platform eligibility is unconfirmed"),
            ("ID=unrecognized", "unknown", "Platform eligibility is unconfirmed"),
        ):
            with self.subTest(os_release=os_release):
                files.contents["/etc/os-release"] = os_release
                checks = by_id(readiness.collect(files, mb, asterisk, now=NOW))
                self.assertEqual(checks["lifecycle"].status, status)
                self.assertIn(message, checks["lifecycle"].detail)

    def test_matching_hardening_template_jail_visible_alongside_disabled_stock_jails(self):
        files, _, _ = synthetic(8)
        path = "/etc/fail2ban/jail.d/magnusbilling-sip.local"
        files.contents["/etc/fail2ban/jail.local"] = "[asterisk-iptables]\nenabled=false"
        files.contents[path] = "[magnusbilling-sip]\nenabled=true\nfilter=asterisk"
        check = by_id(readiness.fail2ban_checks(files))["sip_jail"]
        self.assertIn("Configured enabled: magnusbilling-sip", check.detail)
        files.contents[path] = f"[magnusbilling-sip]\nenabled=true\nfilter={CANARY}"
        check = by_id(readiness.fail2ban_checks(files))["sip_jail"]
        self.assertEqual(check.status, "review")
        self.assertNotIn(CANARY, check.detail)
        self.assertNotIn("Configured enabled", check.detail)

    def test_path_components_reject_escapes(self):
        for path in ("relative", "/etc/../tmp", "/./etc", "//etc", "/etc/"):
            with self.subTest(path=path), self.assertRaises(Unavailable):
                components(path)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux descriptor semantics")
class LinuxFileTests(unittest.TestCase):
    def test_bounded_descriptor_reads_and_no_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "test"
            source.write_bytes(b"abc")
            source.chmod(0o440)
            reader = LinuxFiles(temp)
            before = source.stat()
            self.assertEqual(reader.read("/test", 3), "abc")
            with self.assertRaises(Unavailable):
                reader.read("/test", 2)
            current = source.stat()
            self.assertEqual((before.st_mtime_ns, before.st_mode, before.st_size),
                             (current.st_mtime_ns, current.st_mode, current.st_size))
            self.assertEqual([entry.name for entry in root.iterdir()], ["test"])

    def test_rejects_file_symlink_directory_symlink_fifo_and_hardlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "regular").write_text(CANARY)
            (root / "filelink").symlink_to(root / "regular")
            (root / "dirlink").symlink_to(root, target_is_directory=True)
            os.link(root / "regular", root / "hardlink")
            os.mkfifo(root / "fifo")
            reader = LinuxFiles(temp)
            for path in ("/filelink", "/dirlink/regular", "/fifo", "/hardlink"):
                with self.subTest(path=path), self.assertRaises(OSError):
                    reader.read(path)

    def test_report_is_private_exclusive_and_cleans_up_when_destination_exists(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "report.json"
            write_report(str(dest), "{}\n")
            self.assertEqual(dest.read_text(), "{}\n")
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                write_report(str(dest), "unwanted replacement")
            link = Path(temp) / "link.json"
            link.symlink_to(dest)
            with self.assertRaises(FileExistsError):
                write_report(str(link), "unwanted link replacement")
            self.assertEqual({entry.name for entry in Path(temp).iterdir()}, {"link.json", "report.json"})
            self.assertEqual(dest.read_text(), "{}\n")

    def test_report_rejects_shared_directory_and_symlink_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shared = root / "shared"
            shared.mkdir()
            shared.chmod(0o777)
            with self.assertRaises(Unavailable):
                write_report(str(shared / "file.json"), "{}")
            (root / "link").symlink_to(root, target_is_directory=True)
            with self.assertRaises(OSError):
                write_report(str(root / "link" / "file.json"), "{}")
            self.assertFalse((root / "file.json").exists())


if __name__ == "__main__":
    unittest.main()

