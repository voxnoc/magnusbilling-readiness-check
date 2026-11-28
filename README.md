# MagnusBilling Readiness Check

An offline, read-only inventory for a MagnusBilling 7 or 8 server you operate. Check your telephony stack, scheduled jobs, backup clues and local service bindings before you plan maintenance or a migration.

## Quick start

Use Python 3.8 or later on Linux with procfs available. No third-party Python packages are required. Start under your normal operator account. Restricted files stay marked as unknown.

```sh
python3 readiness.py
python3 readiness.py --mb-version 7.6.0 --asterisk-version 13.35.0
python3 readiness.py --format json
python3 readiness.py --output readiness.md
```

Replace the second example's versions with the values you observed on your deployment. `--mb-version` accepts the database version displayed by MagnusBilling. Use `--asterisk-version` when the installed Asterisk was built from source. With no deployed MagnusBilling version, the check may show the newest numeric migration checkpoint found in the installed application's source. The checkpoint identifies the code line. Advisory classification requires your deployed version.

Use `--backup-dir /absolute/local/directory` to include an additional directory of non-empty backup candidates. Use `--offsite-confirmed` only after you have independently confirmed an off-site copy. These options keep all evidence collection local.

Run `--format markdown` or `--format json` to change stdout. `--output` optionally creates a new private `.md` or `.json` report alongside the terminal summary. The output must be a fresh filename in an existing operator-owned directory without group or other write access. Use a filesystem that supports hard links. Linux runs return 0 when collection succeeds even when findings need review. Output errors return 1 and invalid usage returns 2.

## What the checks measure

| Check | Evidence and limits |
| --- | --- |
| OS, PHP, MariaDB and Asterisk | Standard OS metadata and installed Debian package versions. PHP reports installed CLI, FPM and Apache variants. A package version can differ from the loaded process. Source builds can require an operator-supplied Asterisk version. |
| MagnusBilling lifecycle and advisory | Local migration checkpoint and optional deployed version. The [official lifecycle](https://github.com/magnussolution/magnusbilling/blob/source/wiki/en/lifecycle.rst) covers MB7 critical, security and compatibility maintenance on Debian 11/12 through 31 December 2026. Legacy CentOS 7 deployments are already unsupported. Other or unidentified platforms are reported as unconfirmed. For [CVE-2023-30258](https://nvd.nist.gov/vuln/detail/CVE-2023-30258), the published NVD CPE specifies 6.0.0 through 7.3.0 inclusive. Check patch provenance independently, including on later 7.x releases. |
| Asterisk SIP drivers | The Asterisk PID marker and process mappings establish whether `chan_sip` and `chan_pjsip` are mapped. Loader directives provide static hints when mappings are unavailable. The `alwaysauthreject` result describes the main `sip.conf` file when relevant to legacy `chan_sip`. |
| Scheduled jobs | Counts direct PHP invocations of the standard `cron.php` in the root spool, `/etc/crontab` and `/etc/cron.d`. Compares observed identities with the pinned vendor [MB7 baseline of 14 PHP jobs](https://github.com/magnussolution/magnusbilling7/blob/ee4356f65fb316200dd12a2126c15482dd0c2c4c/script/install.sh#L629-L652) and [MB8 baseline of 16 PHP jobs](https://github.com/magnussolution/magnusbilling/blob/efd20ad8fa9976840f53c5f3ac5037140c8f8f1f/script/install.sh#L787-L813). Helper scripts, alternate schedulers and indirect shell wrappers fall outside this count. |
| File permissions | The `/etc/asterisk/res_config_mysql.conf` credential file and `/var/www/html/mbilling` directory metadata. Credential ownership is compared with the vendor's root:asterisk / 0640 baseline. The check uses local group and account records, Asterisk process credentials where available, and permission bits along the parent path. The web-service check models the stock local www-data account. Inspect daemon overrides, ACLs, security policy and application subdirectory access separately. |
| Local and off-site backups | Non-empty standard archive candidates and the newest candidate's age. The optional directory is nonrecursive. Archive integrity, completeness and restore success require a separate recovery rehearsal. The off-site indicator records your own confirmation. |
| AMI and MariaDB | IPv4 and IPv6 listening scopes on the configured or conventional TCP ports in the current network namespace, alongside static configuration hints. A missing or malformed IPv4 or IPv6 table leaves coverage incomplete. Inspect service attribution, includes, firewall rules, proxies and network reachability separately. |
| Fail2ban, Asterisk jail and UFW | Fail2ban PID evidence and default/override settings for the stock SIP jails and for a magnusbilling-sip jail that uses the asterisk filter. Verify runtime jail behavior separately. UFW reports its startup setting. The upstream MB8 installer can use firewalld, so check the effective firewall independently. |

The terminal summary and Markdown reports share the same checks as the JSON schema. `ok` means the inspected evidence matched the stated check, `review` flags a condition worth investigating, `unknown` indicates limited evidence, `info` describes observations, and `n/a` marks an inapplicable check. For JSON automation, key findings by the stable `id` and read their `status`.

## Read-only operation

The collector uses bounded filesystem reads and local Linux process metadata. It launches no commands and opens no network connections. It never reads the contents of the database credential file or backup archives. Reports contain allowlisted labels and observations with bind scope in place of raw addresses. Symlinks, special files and ambiguous or unreadable paths are skipped. Linux may update access times when it serves a file read. Use a local filesystem for input and report output.

Run the status check again after changes and keep a separate record of your backup restore rehearsal and service access controls.

## Tests

```sh
python3 -B -m unittest discover -s tests -v
```

The suite includes synthetic MB7 and MB8 observations, cron identity and advisory boundaries, output redaction, and filesystem safety. Live collection and the descriptor safety tests require Linux.

## Migration and operational readiness

Use this inventory with the [MagnusBilling 7 to 8 migration service](https://voxnoc.com/magnusbilling-7-to-8-migration) when planning a side-by-side move. For a guided operational review, see the [VoxNOC readiness check](https://voxnoc.com/readiness-check).

GitHub topics  
`magnusbilling` `asterisk` `voip` `pjsip` `migration` `voip-security`

Licensed under [MIT](LICENSE). See [SECURITY.md](SECURITY.md) for sensitive reports.
