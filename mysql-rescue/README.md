# mysql-rescue

Recover **one database** from a copy of a MySQL/MariaDB data folder, such as an Acronis backup mounted read-only, when the backup's own MySQL won't start or `mysqldump` crashes.

It never touches the live MySQL. Everything runs in a temporary MySQL with its own data folder and socket, no network access, and `--no-defaults`.

## Supported

Tested on 15 Dec 2026, 13 checks each, all passing:

| Version | Layout tested |
| --- | --- |
| MySQL 8.0.46 | Packaged, data in `/var/lib/mysql` (cPanel-style) |
| MySQL 8.4.7 | Self-contained in `/usr/local/mysql-8.4.7` |
| MariaDB 10.6.23 | Self-contained in `/usr/local/mariadb-10.6.23-…/` with the data folder inside it (DirectAdmin-style) |
| MariaDB 10.11.14 | Packaged, data in `/var/lib/mysql` |

The `mysqld` used **must be the same version family as the backup** (8.0 with 8.0, 8.4 with 8.4, MariaDB 10.6 with 10.6). The script looks in the usual places (`PATH`, `/usr/sbin`, `/usr/local/mysql*`, `/usr/local/mariadb*`, `/opt/*`) and picks the one that matches. If none matches, it refuses and lists what it found. Pass `-m PATH` to choose one yourself.

Not tested yet: real Docker containers (a container-like setup was tested), SELinux in enforcing mode, and bash older than 5.

## Usage

```bash
# Install (adds the 'mysql-rescue' command; run again to update)
bash <(curl -fsSL https://raw.githubusercontent.com/HanifPaan/tools/refs/heads/main/mysql-rescue/install.sh)

# 1. Mount the backup (read-only; the script never runs MySQL on it, it only copies files out)
acrocmd mount --mount_point=/mnt/backup --loc=online:// --arc=<ARCHIVE> --backup=<BACKUP_ID> --volume=<VOL>

# 2. Recover: pick the database from a list...
mysql-rescue /mnt/backup
# ...or name it directly (output: a folder or a .sql file)
mysql-rescue /mnt/backup shop /home/user/

# 3. Restore yourself (manual, on purpose): back up live first
mysqldump --single-transaction --databases shop > /root/shop_before_restore.sql
mysql < /root/shop.sql

# 4. Unmount the backup
acrocmd umount --mount_point=/mnt/backup
```

Add `--dry-run` to check first without copying or starting anything.

To run it once without installing:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/HanifPaan/tools/refs/heads/main/mysql-rescue/mysql-rescue.sh) /mnt/backup shop
```

What you see:

```
mysql-rescue: shop   (backup 8.0.46 -> mysqld 8.0.46)
[1/4] copying ~2400 MB          done
[2/4] starting temp MySQL       done
[3/4] normal dump               crashed -> table by table
      75/76 tables exported, failed: wp_links
[4/4] rebuild + final dump      done
RESULT: PARTIAL  ->  /root/shop.sql (72M)
report: /root/shop.report.txt
```

Add `-v` to see every step. Everything is also written to the report file.

## Remove

- **After an interrupted run:** `mysql-rescue cleanup` stops any leftover temporary MySQL and deletes the work folder (add `-w DIR` if you used a custom one).
- **Also delete old reports:** `mysql-rescue cleanup-full` does the same, plus deletes the `.report.txt` and `.learn.tsv` files of past runs (it keeps a list in `/var/lib/mysql-rescue/`). Recovered `.sql` files are never deleted.
- **Uninstall:** `mysql-rescue uninstall` removes the command. Nothing else is installed.

## Options

| Option | Meaning |
| --- | --- |
| `<backup>` | Mount point or data folder. If it's a mount point, the script finds the folder holding `ibdata1` by itself. |
| `<database>` | Database to recover. Leave it out to pick from a list. |
| `[output]` | Optional. A folder (the file is named `<db>_recovered_<time>.sql` inside it) or a file ending in `.sql`. Default: the current folder. It never overwrites an existing file, and refuses names that don't end in `.sql`, which usually means a pasted command got split. |
| `--dry-run` | Only check and show the plan. |
| `-v` | Show every step on screen. |
| `--per-table` | Skip the normal dump and go straight to table by table. |
| `-w DIR` | Work folder (default `/home/mysql_rescue`). Must not already exist. Deleted afterwards. |
| `-m PATH` | Which `mysqld`/`mariadbd` to use, for example `/opt/mysql-8.0.46/bin/mysqld`. |
| `-l N` | `innodb_force_recovery` level (default 6). |
| `--keep` | Keep the work folder. It's always kept when the run fails. |
| `--ignore-version` | Run even when versions don't match. Not recommended. |

## Other MySQL instances on the server (including Docker)

Before doing anything, it scans for every running MySQL/MariaDB, on the host or in containers, and lists them in the report (`--dry-run` shows them on screen).

- **It refuses to run** if the backup path or the work folder is a live instance's data folder, or inside one. Folders are compared by their real identity on disk, not by path, because a container reports paths as it sees them.
- **It can't clash with them:** its temporary MySQL has no network port, uses its own socket inside the work folder, and skips `/etc/my.cnf`. Other instances are never stopped or contacted.
- **Docker containers running MySQL/MariaDB images** are listed when Docker is installed.
- **AppArmor/SELinux:** it warns if either is enforcing, since they can block the temporary MySQL.

## What it does

1. **Checks:** root, tools, that the source isn't a running MySQL's data folder, enough disk space, and the backup's version against `mysqld`.
2. **Copies** only the system files and your one database, using the whitelist at the top of the script. Other databases, binlogs and temp files are skipped.
3. **Starts a temporary MySQL** on the copy in recovery mode.
4. **Tries a normal dump.** If it works, that's the result.
5. **If the dump crashes:** exports each table on its own (structure and rows), restarting the temporary MySQL whenever a table crashes it. Views, triggers, routines and events are exported where possible.
6. **Second chance for tables that failed:** takes a fresh copy and tries them again at recovery level 0, which replays the redo log. This often rescues a table that was being written to while the backup ran. The report marks those tables, because they can include slightly newer changes than the rest.
7. **Rebuilds** everything in a fresh, empty temporary MySQL and dumps it normally.
8. **Writes a report** and cleans up.

## Output files

Next to your `.sql` file:

| File | What's in it |
| --- | --- |
| `<name>.sql` | The recovered database, ready for `mysql < file.sql`. |
| `<name>.report.txt` | Summary (method, `OK`/`FAIL` per table with row counts, warnings, a **CODE UPDATE** section), then the full step-by-step log. |
| `<name>.learn.tsv` | One row per observation: time, host, family, category, key, value. Training data for later. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Everything recovered |
| `2` | Partial: some tables or objects are missing (listed in the report) |
| `1` | Failed or refused |

## When the report says "CODE UPDATE"

The script tells you what it didn't recognise. Typical cases and where to change the code:

| Report says | Change |
| --- | --- |
| `unknown file in data folder: 'X'` | Add a pattern for `X` to `COPY_PATTERNS` (MySQL needs it), `OPTIONAL_PATTERNS`, or `SKIP_PATTERNS` (not needed). |
| `mysqld family 'X' is not in SUPPORTED_FAMILIES` | Add it, then check `family_server_opts()` and the fresh-server step. |
| `mysqld rejected an option: unknown variable 'X'` | Remove or replace that option for the family in `family_server_opts()`. |
| `backup version could not be read` | Add another way to read the version in section 2. |
| `table 'X' has INVISIBLE columns` | Those columns' values aren't recovered yet. The export needs an explicit column list. |

## Machine learning hooks

Search the script for `ML start here`. Each one marks a decision that is a fixed rule today and could be learned later from collected `.learn.tsv` files:

| Hook | Today | Could learn |
| --- | --- | --- |
| File rules | Fixed pattern lists | New file names from `unknown_file` rows across servers |
| Training data | `learn()` writes `.learn.tsv` | (This is the data source for the others) |
| Environment | Lists every running MySQL and whether it's in a container | Setups that often need special handling |
| Version inference | Read from `mysql.ibd`, `.frm` header or upgrade files | Layouts with no version stamp |
| Startup failure diagnosis | Flags rejected options | Map error messages to fixes |
| Recovery level choice | Level 6 first, then 0 and 3 for failed tables | Best order for similar servers |
| Retry level for failed tables | Fixed order: 0, then 3 | Which level rescues the most tables on similar backups |
| Per-table failure handling | One retry after a restart | Other strategies, for example reading by key ranges |

## Requirements

Bash (tested with 5.2, written to also run on 4.2), coreutils (`timeout`), the `mysql` system user, the server and client tools for the same version (`mysqld`, `mysql`, `mysqldump`, `mysqladmin`; or `mariadbd`, `mariadb`, `mariadb-dump`, `mariadb-admin`, `mariadb-install-db`). `ibd2sdi` and `perl` are used when present.

## Limits

- **Recovery level 6** skips the redo log, so changes made in the last moments before the backup may be missing.
- **Damaged rows:** a table whose rows are damaged comes out as `FAIL`. Recovering it needs page-level tools.
- **Invisible columns** are flagged, not recovered.
- **Recovered objects:** views keep their `SQL SECURITY`; triggers and views get `root@localhost` as their definer.
- **Paths:** paths with spaces aren't supported.
