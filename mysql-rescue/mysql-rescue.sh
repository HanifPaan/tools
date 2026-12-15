#!/usr/bin/env bash
# =============================================================================
# mysql-rescue.sh - recover ONE database from a copy of a MySQL/MariaDB data
# folder (for example an Acronis backup mounted read-only) when the backup's
# MySQL won't start cleanly or mysqldump crashes.
#
# What it does, in order:
#   1. Safety checks (root, tools, not the live data folder, versions match).
#   2. Copies ONLY the system files + the one database into a work folder.
#   3. Starts a temporary MySQL on that copy in recovery mode (own socket,
#      no network, --no-defaults). The live MySQL is never touched.
#   4. Tries a normal dump. If that works, done.
#   5. If it crashes: exports every table on its own (structure + rows),
#      restarting the temporary MySQL whenever a table crashes it.
#   6. Rebuilds the database in a fresh, empty temporary MySQL and dumps it.
#   7. Writes a report (.report.txt) and a machine-readable log (.learn.tsv)
#      listing anything it did not recognise, so the rules below can be updated.
#
# Supported (tested): MySQL 8.0, MySQL 8.4, MariaDB 10.6, MariaDB 10.11.
# Anything else still runs, but is flagged in the report as "CODE UPDATE".
#
# Exit codes: 0 = everything recovered, 2 = partial (some tables/objects
#             missing), 1 = failed or refused.
# =============================================================================
set -o pipefail   # (no -u: keeps it working on older bash 4.2 with empty arrays)
SCRIPT_VERSION="1.5.0"

# =============================================================================
# RULES - update these when the report says "CODE UPDATE".
# =============================================================================
# ML start here (file rules): these three lists decide what happens to every
# top-level entry in the data folder. A learner can grow them from the
# "unknown_file" rows in the .learn.tsv files collected from many servers.

# Copied: what MySQL/MariaDB needs to start. Missing names are just skipped.
COPY_PATTERNS=(
  'ibdata*'            # shared system tablespace (all versions)
  'mysql.ibd'          # MySQL 8.0+ data dictionary
  'undo_*'             # MySQL 8.0+ undo logs (undo_001, undo_002)
  'undo[0-9]*'         # MariaDB extra undo logs (undo001)
  '*.ibu'              # MySQL 8.0+ extra undo tablespaces
  '#innodb_redo'       # MySQL 8.0.30+ redo log folder
  'ib_logfile*'        # older MySQL / MariaDB redo logs
  '#ib_*.dblwr'        # MySQL 8.0.20+ doublewrite buffer (any page size)
  'aria_log*'          # MariaDB Aria system log
  'ddl_recovery*.log'  # MariaDB 10.6+ unfinished DDL log
  'mysql'              # system tables (folder)
  'sys'                # sys schema (folder)
  'performance_schema' # performance schema (folder)
)
# Copied too, but not required (tiny, harmless).
OPTIONAL_PATTERNS=( 'auto.cnf' '*.pem' 'ib_buffer_pool' 'mysql_upgrade_info' 'mysql_upgrade_history' 'mariadb_upgrade_info' )
# Known and deliberately NOT copied.
SKIP_PATTERNS=(
  'ibtmp1' '#innodb_temp' '*.sock' '*.sock.lock' '*.pid' '*.err' '*.log'
  'binlog.*' '*-bin.[0-9]*' '*-bin.index' '*relay-bin*' 'relay-log.info' 'master.info'
  'multi-master.info' 'tc.log' '*.sql' '*.sql.gz' 'RPM_UPGRADE_*' '*.flag'
  'xtrabackup_*' '#sql*' 'lost+found' '*.state' 'mysql_upgrade_info.*'
)

# Families this script knows how to drive. Anything else = "CODE UPDATE".
SUPPORTED_FAMILIES=( 'mysql-8.0' 'mysql-8.4' 'mariadb-10.6' 'mariadb-10.11' )

# Extra server options per family (added to every temporary server).
family_server_opts() {
  case "$1" in
    mysql-*)   echo "--mysqlx=OFF" ;;
    mariadb-*) echo "" ;;
    *)         echo "" ;;
  esac
}

# =============================================================================
# Settings (from the command line)
# =============================================================================
SRC=""; DB=""; OUTPUT=""; WORK="/home/mysql_rescue"; MYSQLD=""
REG_DIR=/var/lib/mysql-rescue; REG="$REG_DIR/reports.list"   # list of report files written, for cleanup-full
LEVEL=6; PER_TABLE=0; KEEP=0; DRY_RUN=0; IGNORE_VERSION=0; START_TIMEOUT=900; VERBOSE=0; CLEANUP=0

usage() {
  cat <<EOF
mysql-rescue $SCRIPT_VERSION - recover one database from a mounted MySQL/MariaDB backup.
It copies only the needed files to local disk and works there; the backup is only read.

  mysql-rescue <backup path>                    list the databases in the backup and pick one
  mysql-rescue <backup path> <database> [out]   recover that database; out = a folder or a .sql file
                                                (default: ./<db>_recovered_<time>.sql)
  mysql-rescue cleanup                          remove leftovers of an interrupted run
  mysql-rescue cleanup-full                     same, plus delete the .report.txt/.learn.tsv files of past runs (.sql files are kept)
  mysql-rescue install | uninstall              add/remove the 'mysql-rescue' command (/usr/local/bin)

Options: --dry-run  -v (show every step)  --per-table  -w DIR  -m MYSQLD  -l LEVEL  --keep  --ignore-version
Exit codes: 0 = all recovered, 2 = partial, 1 = failed/refused
EOF
}

POS=()
while [ $# -gt 0 ]; do
  case "$1" in
    -s|--source) SRC="${2:-}"; shift 2 ;;
    -d|--database) DB="${2:-}"; shift 2 ;;
    -o|--output) OUTPUT="${2:-}"; shift 2 ;;
    -w|--workdir) WORK="${2:-}"; shift 2 ;;
    -m|--mysqld) MYSQLD="${2:-}"; shift 2 ;;
    -l|--level) LEVEL="${2:-}"; shift 2 ;;
    --per-table) PER_TABLE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --keep) KEEP=1; shift ;;
    --ignore-version) IGNORE_VERSION=1; shift ;;
    -v|--verbose) VERBOSE=1; shift ;;
    cleanup) CLEANUP=1; shift ;;
    cleanup-full) CLEANUP=1; CLEANUP_FULL=1; shift ;;
    install) INSTALL=1; shift ;;
    uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1"; usage; exit 1 ;;
    *) POS+=("$1"); shift ;;
  esac
done
[ -z "$SRC" ] && SRC="${POS[0]:-}"
[ -z "$DB" ] && DB="${POS[1]:-}"
[ -z "$OUTPUT" ] && OUTPUT="${POS[2]:-}"

# install / uninstall the command.
BIN_TARGET=/usr/local/bin/mysql-rescue
if [ "${INSTALL:-0}" = 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
  install -m 755 "$(readlink -f "$0")" "$BIN_TARGET" && echo "installed: $BIN_TARGET  (run: mysql-rescue /mnt/backup)"; exit $?
fi
if [ "${UNINSTALL:-0}" = 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
  rm -f "$BIN_TARGET" && echo "removed: $BIN_TARGET"; exit 0
fi

# cleanup: stop temporary servers of an interrupted run and delete its work folder.
if [ "$CLEANUP" = 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
  pids=$(pgrep -f -- "--datadir=$WORK/" || true)
  [ -n "$pids" ] && { kill -9 $pids 2>/dev/null; echo "stopped temporary MySQL: $(echo $pids)"; }
  if [ -d "$WORK" ]; then rm -rf "$WORK"; echo "deleted $WORK"; else echo "nothing to delete ($WORK not found)"; fi
  if [ "${CLEANUP_FULL:-0}" = 1 ]; then
    n=0
    if [ -f "$REG" ]; then
      while IFS= read -r f; do
        case "$f" in *.report.txt|*.learn.tsv) [ -f "$f" ] && rm -f -- "$f" && n=$((n+1));; esac
      done < "$REG"
      rm -f "$REG"; rmdir "$REG_DIR" 2>/dev/null
    fi
    echo "deleted $n report file(s) of past runs (.sql files kept)"
  fi
  exit 0
fi

# =============================================================================
# Output helpers, report and learn log
# =============================================================================
TS=$(date +%Y%m%d-%H%M%S)
HOST=$(hostname 2>/dev/null || echo unknown)
REPORT_LINES=(); CODE_UPDATES=(); WARNINGS=()
LEARN_ROWS=()

RUN_LOG=$(mktemp /tmp/mysql-rescue.XXXXXX.log)
trap 'rm -f "$RUN_LOG"' EXIT   # replaced by the full cleanup once a run starts
log()   { echo "[$(date +%H:%M:%S)] $*" >> "$RUN_LOG"; }
say()   { log "$*"; [ "$VERBOSE" = 1 ] && echo "[$(date +%H:%M:%S)] $*"; }
warn()  { say "WARNING: $*"; WARNINGS+=("$*"); }
die()   { log "ERROR: $*"; [ -n "${STEP_OPEN:-}" ] && echo "FAILED"; STEP_OPEN=""; echo "ERROR: $*"; FINAL_STATUS="failed: $*"; exit 1; }
need_update() { say "CODE UPDATE: $*"; CODE_UPDATES+=("$*"); }
# On-screen steps (the only output in normal mode).
step()  { log "== $*"; if [ "$VERBOSE" = 1 ]; then echo "== $*"; else printf '%-32s' "$*"; STEP_OPEN=1; fi; }
done_() { log "   -> $*"; if [ "$VERBOSE" = 1 ]; then echo "   -> $*"; else echo "$*"; fi; STEP_OPEN=""; }
# ML start here (training data): every observation the script makes is logged
# as one row: time, host, family, category, key, value. Collect these files
# from all servers to learn new file rules, version quirks and failure fixes.
learn() { LEARN_ROWS+=("$(date +%FT%T)	$HOST	${BIN_FAMILY:--}	$1	$2	${3:-}"); }

FINAL_STATUS="not finished"
PIDS=()

cleanup() {
  local p
  [ -n "${STEP_OPEN:-}" ] && echo "stopped"
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  sleep 2
  for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
  write_report
  if [ "$DRY_RUN" = 0 ] && [ -n "${WORK_CREATED:-}" ]; then
    if [ "$KEEP" = 1 ] || [[ "$FINAL_STATUS" == failed* ]]; then
      say "Work folder kept: $WORK"
    else
      rm -rf "$WORK"
    fi
  fi
  rm -f "$RUN_LOG"
}

write_report() {
  [ -z "$OUTPUT" ] && return
  [ -d "$(dirname "$OUTPUT")" ] || return
  # A run refused before any work (bad input, file exists, version mismatch...) leaves no files.
  [[ "$FINAL_STATUS" == failed* ]] && [ -z "${WORK_CREATED:-}" ] && return
  local rep="${OUTPUT%.sql}.report.txt" lrn="${OUTPUT%.sql}.learn.tsv" l
  {
    echo "mysql-rescue $SCRIPT_VERSION report - $(date)"
    echo "host:            $HOST"
    echo "source:          $SRC"
    echo "database:        $DB"
    echo "mysqld:          ${MYSQLD:-?} (${BIN_VERSION:-?}, family ${BIN_FAMILY:-?})"
    echo "backup version:  ${BAK_VERSION:-unknown} (family ${BAK_FAMILY:-unknown})"
    echo "status:          $FINAL_STATUS"
    echo
    echo "== Results"; for l in "${REPORT_LINES[@]}"; do echo "$l"; done
    echo
    echo "== Warnings"; for l in "${WARNINGS[@]}"; do echo "- $l"; done
    echo
    echo "== CODE UPDATE needed (add these to the rules at the top of the script)"
    if [ ${#CODE_UPDATES[@]} -eq 0 ]; then echo "- none"; else for l in "${CODE_UPDATES[@]}"; do echo "- $l"; done; fi
    echo
    echo "== Full log"; cat "$RUN_LOG" 2>/dev/null
  } > "$rep" 2>/dev/null
  { printf 'time\thost\tfamily\tcategory\tkey\tvalue\n'; for l in "${LEARN_ROWS[@]}"; do echo "$l"; done; } > "$lrn" 2>/dev/null
  mkdir -p "$REG_DIR" 2>/dev/null && printf '%s\n%s\n' "$rep" "$lrn" >> "$REG"
}

matches_any() { # name, patterns...
  local n="$1"; shift; local p
  for p in "$@"; do [[ "$n" == $p ]] && return 0; done
  return 1
}

family_of() { # version string -> family (mysql-8.0, mariadb-10.6, ...)
  local v="$1" mm
  mm=$(echo "$v" | grep -oE '[0-9]+\.[0-9]+' | head -1)
  [ -z "$mm" ] && { echo unknown; return; }
  if echo "$v" | grep -qi mariadb; then echo "mariadb-$mm"; else echo "mysql-$mm"; fi
}

# =============================================================================
# 1. Preflight
# =============================================================================
if [ -z "$SRC" ]; then usage; exit 1; fi
[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
[[ "$LEVEL" =~ ^[0-6]$ ]] || { echo "--level must be 0-6"; exit 1; }
say "mysql-rescue $SCRIPT_VERSION on $HOST"
[ -d "$SRC" ] || die "source folder not found: $SRC"
SRC=$(readlink -f "$SRC")
# Given a mount point instead of the data folder? Find the folder that holds ibdata1.
if [ ! -e "$SRC/ibdata1" ]; then
  if [ -e "$SRC/var/lib/mysql/ibdata1" ]; then SRC="$SRC/var/lib/mysql"
  else
    found=$(find "$SRC" -maxdepth 6 -name ibdata1 -not -path '*/proc/*' 2>/dev/null | head -3)
    n=$(printf '%s\n' "$found" | sed '/^$/d' | wc -l)
    [ "$n" = 1 ] || die "could not find one MySQL data folder (ibdata1) under $SRC; pass the data folder itself"
    SRC=$(dirname "$found")
  fi
  say "data folder: $SRC"
fi

# No database given: list the ones in the backup and let the user pick.
if [ -z "$DB" ]; then
  DBS=()
  while IFS= read -r -d '' d; do
    n=$(basename "$d")
    matches_any "$n" "${COPY_PATTERNS[@]}" "${SKIP_PATTERNS[@]}" && continue
    DBS+=("$(printf '%s' "$n" | perl -pe 's/@([0-9a-f]{4})/chr(hex($1))/ge' 2>/dev/null || printf '%s' "$n")")
  done < <(find "$SRC" -mindepth 1 -maxdepth 1 -type d -print0 | sort -z)
  [ ${#DBS[@]} -gt 0 ] || die "no databases found in $SRC"
  [ -t 0 ] || die "no database given (pass it as the second argument)"
  echo "Databases in $SRC:"
  for k in "${!DBS[@]}"; do printf '  %3d) %s\n' $((k+1)) "${DBS[$k]}"; done
  read -r -p "Number or name to recover: " ans
  if [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -ge 1 ] && [ "$ans" -le ${#DBS[@]} ]; then DB="${DBS[$((ans-1))]}"; else DB="$ans"; fi
  [ -n "$DB" ] || die "no database chosen"
fi

[ -z "$OUTPUT" ] && OUTPUT="$PWD"
case "$OUTPUT" in /*) ;; *) OUTPUT="$PWD/$OUTPUT" ;; esac
# A folder: save inside it with a default name.
[ -d "$OUTPUT" ] && OUTPUT="${OUTPUT%/}/${DB}_recovered_${TS}.sql"
# Not a .sql name: almost always a command that got split when pasted. Refuse before doing anything.
case "$OUTPUT" in
  *.sql) ;;
  *) echo "ERROR: output must be a folder or end in .sql (got: $OUTPUT)"
     echo "       If you pasted a long command, it may have been split onto two lines."; exit 1 ;;
esac
trap cleanup EXIT
trap 'FINAL_STATUS="failed: interrupted"; exit 1' INT TERM
[ -e "$OUTPUT" ] && die "output file already exists: $OUTPUT
       use another name, e.g. ${OUTPUT%.sql}_${TS}.sql"
[ -d "$(dirname "$OUTPUT")" ] || die "output folder does not exist: $(dirname "$OUTPUT")"
id mysql >/dev/null 2>&1 || die "system user 'mysql' not found"


# -----------------------------------------------------------------------------
# Environment scan: every running MySQL/MariaDB, on the host or in a container.
# Paths can't be trusted across containers (a container reports its own view),
# so folders are compared by their real identity on disk (device:inode).
# -----------------------------------------------------------------------------
# ML start here (environment): each running instance is logged as a "live_instance"
# row; a learner can spot setups that often need special handling.
fid() { stat -Lc '%d:%i' "$1" 2>/dev/null; }          # real identity of a folder
under_or_same() { # folder-id-list(target) path -> 0 if path is that folder or inside it
  local target="$1" p="$2"
  while :; do [ "$(fid "$p")" = "$target" ] && return 0; [ "$p" = / ] && return 1; p=$(dirname "$p"); done
}
LIVE_N=0; LIVE_CT=0; ENV_LINES=()
for p in $(pgrep -x mysqld; pgrep -x mariadbd); do
  [ -d "/proc/$p" ] || continue
  cwd_id=$(fid "/proc/$p/cwd") || continue
  ns_path=$(readlink "/proc/$p/cwd" 2>/dev/null)
  cmd=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)
  sock=$(echo "$cmd" | grep -oE -- '--socket=[^ ]+' | cut -d= -f2); port=$(echo "$cmd" | grep -oE -- '--port=[^ ]+' | cut -d= -f2)
  where=host
  if grep -qE 'docker|containerd|kubepods|lxc|libpod' "/proc/$p/cgroup" 2>/dev/null || [ "$(fid "/proc/$p/root")" != "$(fid /)" ]; then
    where=container; LIVE_CT=$((LIVE_CT+1))
  fi
  LIVE_N=$((LIVE_N+1))
  ENV_LINES+=("live MySQL pid $p ($where): datadir $ns_path${sock:+, socket $sock}${port:+, port $port}")
  learn live_instance "$where" "pid=$p datadir=$ns_path socket=${sock:-?} port=${port:-?}"
  # The backup folder must not be (or be inside) a live data folder, and neither may the work folder.
  under_or_same "$cwd_id" "$SRC" && die "source is (inside) the data folder of a running MySQL (pid $p, $where). Use a backup copy."
  under_or_same "$cwd_id" "$(dirname "$WORK")" && die "work folder would be inside the data folder of a running MySQL (pid $p, $where)"
done
if command -v docker >/dev/null 2>&1; then
  while IFS= read -r line; do
    [ -n "$line" ] && ENV_LINES+=("docker container: $line") && learn docker_mysql container "$line"
  done < <(timeout 10 docker ps --format '{{.Names}} ({{.Image}})' 2>/dev/null | grep -iE 'mysql|mariadb|percona')
fi
APPARMOR=off
if grep -qE '(mysqld|mariadbd).*\(enforce\)' /sys/kernel/security/apparmor/profiles 2>/dev/null; then
  APPARMOR=enforcing
  warn "AppArmor confines mysqld; it may block the temporary MySQL from using $WORK. If it fails to start, run with -w under /var/lib/ (e.g. -w /var/lib/mysql_rescue) or check the profile"
fi
for l in "${ENV_LINES[@]}"; do say "$l"; done
ENV_SUMMARY="environment: $LIVE_N running MySQL ($LIVE_CT in containers), none use this backup; AppArmor $APPARMOR"
command -v getenforce >/dev/null && ENV_SUMMARY="$ENV_SUMMARY, SELinux $(getenforce 2>/dev/null)"
say "$ENV_SUMMARY"
case "$WORK/" in "$SRC"/*) die "work folder must not be inside the source";; esac
case "$SRC/" in "$WORK"/*) die "source must not be inside the work folder";; esac
case "$OUTPUT" in "$WORK"/*) die "output must not be inside the work folder (it gets deleted)";; esac
[ "$DRY_RUN" = 1 ] || { [ -e "$WORK" ] && die "work folder already exists: $WORK (remove it or pass --workdir)"; }

# Find the database folder (names with special characters are stored encoded, e.g. '-' = @002d).
DB_DIR="$DB"
if [ ! -d "$SRC/$DB_DIR" ]; then
  enc=$(printf '%s' "$DB" | perl -pe 's/([^A-Za-z0-9_\$])/sprintf("@%04x",ord($1))/ge' 2>/dev/null)
  [ -n "$enc" ] && [ -d "$SRC/$enc" ] && DB_DIR="$enc"
fi
[ -d "$SRC/$DB_DIR" ] || die "database folder '$DB' not found in $SRC"

# =============================================================================
# 2. Backup version vs mysqld version
# =============================================================================
# ML start here (version inference): reads the version the backup was written
# by. When none of these files exist, it guesses from the file layout.
BAK_VERSION=""; BAK_SOURCE=""
# a) MySQL 8.0+: the version stamp inside the data dictionary (most reliable).
IBD2SDI=$( { command -v ibd2sdi; ls -d /usr/local/mysql*/bin/ibd2sdi /opt/*/bin/ibd2sdi; } 2>/dev/null | head -1)
if [ -f "$SRC/mysql.ibd" ] && [ -n "$IBD2SDI" ]; then
  vid=$("$IBD2SDI" "$SRC/mysql.ibd" 2>/dev/null | head -5000 | grep -oE '"mysqld_version_id": [0-9]+' | grep -oE '[0-9]+' | sort -n | tail -1)
  [ -n "$vid" ] && { BAK_VERSION="$((vid/10000)).$(((vid/100)%100)).$((vid%100))"; BAK_SOURCE="mysql.ibd"; }
fi
# b) MySQL 8.4+ upgrade history file.
if [ -z "$BAK_VERSION" ] && [ -f "$SRC/mysql_upgrade_history" ]; then
  BAK_VERSION=$(grep -oE '"version" *: *"[^"]+"' "$SRC/mysql_upgrade_history" | tail -1 | grep -oE '"[^"]+"$' | tr -d '"')
  [ -n "$BAK_VERSION" ] && BAK_SOURCE="mysql_upgrade_history"
fi
# c) MariaDB / older MySQL: the version stamp in the system tables' .frm header.
if [ -z "$BAK_VERSION" ] && [ ! -f "$SRC/mysql.ibd" ] && ls "$SRC"/mysql/*.frm >/dev/null 2>&1; then
  vid=$(for f in "$SRC"/mysql/*.frm; do od -An -tu4 -j51 -N4 "$f" 2>/dev/null; done | tr -d ' ' | grep -E '^[0-9]{5,6}$' | sort -n | tail -1)
  if [ -n "$vid" ]; then
    BAK_VERSION="$((vid/10000)).$(((vid/100)%100)).$((vid%100))"
    [ -e "$SRC/aria_log_control" ] && BAK_VERSION="$BAK_VERSION-MariaDB"
    BAK_SOURCE="mysql/*.frm header"
  fi
fi
# d) Upgrade info files (may be older than the actual version).
for f in mariadb_upgrade_info mysql_upgrade_info; do
  if [ -z "$BAK_VERSION" ] && [ -f "$SRC/$f" ]; then
    BAK_VERSION=$(head -c 200 "$SRC/$f" | tr -d '\0\r\n'); BAK_SOURCE="$f"
  fi
done
if [ -n "$BAK_VERSION" ]; then
  BAK_FAMILY=$(family_of "$BAK_VERSION")
else
  if [ -e "$SRC/aria_log_control" ]; then BAK_FAMILY="mariadb-?"
  elif [ -e "$SRC/mysql.ibd" ]; then BAK_FAMILY="mysql-8.?"
  else BAK_FAMILY="unknown"; fi
  need_update "backup version could not be read; guessed '$BAK_FAMILY' from the file layout"
fi
learn version_backup "$BAK_FAMILY" "${BAK_VERSION:-?} (from ${BAK_SOURCE:-layout})"
say "backup written by: ${BAK_VERSION:-unknown} ($BAK_FAMILY, from ${BAK_SOURCE:-file layout})"

# Find mysqld and its client tools.
# No --mysqld given: look in the usual places and pick the one that matches the
# backup's version (a server can have several: Docker hosts, leftovers from upgrades).
if [ -z "$MYSQLD" ]; then
  CANDS=$( { command -v mariadbd; command -v mysqld
             ls -d /usr/sbin/mariadbd /usr/sbin/mysqld /usr/local/mysql/bin/mariadbd /usr/local/mysql/bin/mysqld \
                   /usr/local/mariadb*/bin/mariadbd /usr/local/mysql*/bin/mysqld /opt/*/bin/mariadbd /opt/*/bin/mysqld; } 2>/dev/null \
           | while read -r c; do readlink -f "$c"; done | awk '!seen[$0]++')
  FOUND=""; FIRST=""
  for c in $CANDS; do
    [ -x "$c" ] || continue
    v=$("$c" --no-defaults --version 2>/dev/null | grep -oE 'Ver [^ ]+' | cut -d' ' -f2); [ -z "$v" ] && continue
    f=$(family_of "$v"); FOUND="$FOUND $f($v)"; [ -z "$FIRST" ] && FIRST="$c"
    if [ "$f" = "$BAK_FAMILY" ] || { [[ "$BAK_FAMILY" == *\?* ]] && [ "${f%%-*}" = "${BAK_FAMILY%%-*}" ]; }; then MYSQLD="$c"; break; fi
  done
  [ -z "$MYSQLD" ] && MYSQLD="$FIRST"
  say "mysqld candidates:${FOUND:- none}"
fi
[ -n "$MYSQLD" ] && [ -x "$MYSQLD" ] || die "mysqld not found; pass --mysqld PATH"
BIN_DIR=$(dirname "$(readlink -f "$MYSQLD")"); BASE_DIR=$(dirname "$BIN_DIR")
BIN_VERSION=$("$MYSQLD" --no-defaults --version 2>/dev/null | grep -oE 'Ver [^ ]+' | cut -d' ' -f2)
BIN_FAMILY=$(family_of "$BIN_VERSION")
say "mysqld: $MYSQLD ($BIN_VERSION, $BIN_FAMILY)"
learn version_binary "$BIN_FAMILY" "$BIN_VERSION"
matches_any "$BIN_FAMILY" "${SUPPORTED_FAMILIES[@]}" || need_update "mysqld family '$BIN_FAMILY' ($BIN_VERSION) is not in SUPPORTED_FAMILIES; check family_server_opts() and the init step"

find_tool() { # names... -> first found next to mysqld, in BASE_DIR/bin, scripts or PATH
  local n d
  for n in "$@"; do
    for d in "$BIN_DIR" "$BASE_DIR/bin" "$BASE_DIR/scripts"; do [ -x "$d/$n" ] && { echo "$d/$n"; return; }; done
  done
  for n in "$@"; do command -v "$n" 2>/dev/null && return; done
}
if [[ "$BIN_FAMILY" == mariadb-* ]]; then
  CLIENT=$(find_tool mariadb mysql); DUMP=$(find_tool mariadb-dump mysqldump)
  ADMIN=$(find_tool mariadb-admin mysqladmin); INSTALL_DB=$(find_tool mariadb-install-db mysql_install_db)
  [ -z "$INSTALL_DB" ] && die "mariadb-install-db not found"
else
  CLIENT=$(find_tool mysql); DUMP=$(find_tool mysqldump); ADMIN=$(find_tool mysqladmin); INSTALL_DB=""
fi
[ -n "$CLIENT" ] && [ -n "$DUMP" ] && [ -n "$ADMIN" ] || die "client tools (mysql, mysqldump, mysqladmin) not found"
command -v timeout >/dev/null || die "'timeout' command not found (coreutils)"

if [[ "$BAK_FAMILY" == *\?* ]] || [ "$BAK_FAMILY" = unknown ]; then
  if [ "${BAK_FAMILY%%-*}" != "${BIN_FAMILY%%-*}" ] && [ "$BAK_FAMILY" != unknown ]; then
    [ "$IGNORE_VERSION" = 1 ] || die "backup looks like ${BAK_FAMILY%%-*} but mysqld is ${BIN_FAMILY%%-*} (use the matching server or --ignore-version)"
  fi
  warn "could not confirm the backup's exact version; make sure mysqld ($BIN_VERSION) matches"
elif [ "$BAK_FAMILY" != "$BIN_FAMILY" ]; then
  [ "$IGNORE_VERSION" = 1 ] || die "backup is $BAK_FAMILY ($BAK_VERSION) but mysqld is $BIN_FAMILY ($BIN_VERSION).${FOUND:+ Found on this server:$FOUND.} Run where the same version is installed, or pass -m PATH."
  warn "version mismatch ignored: backup $BAK_VERSION, mysqld $BIN_VERSION"
elif [ "${BAK_VERSION%%-*}" != "${BIN_VERSION%%-*}" ]; then
  warn "same family but different patch version (backup $BAK_VERSION, mysqld $BIN_VERSION); usually fine"
fi

shortv() { echo "$1" | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+(-MariaDB)?' || echo "$1"; }
echo "mysql-rescue: $DB   (backup $(shortv "${BAK_VERSION:-?}") -> mysqld $(shortv "$BIN_VERSION"))"
echo "$ENV_SUMMARY"
if command -v getenforce >/dev/null && [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
  warn "SELinux is Enforcing; if the temporary MySQL can't start, check audit.log"
fi

# =============================================================================
# 3. Classify every top-level entry and plan the copy
# =============================================================================
COPY_LIST=(); UNKNOWN_FILES=(); OTHER_DBS=0
while IFS= read -r -d '' path; do
  name=$(basename "$path")
  if matches_any "$name" "${COPY_PATTERNS[@]}" "${OPTIONAL_PATTERNS[@]}"; then
    COPY_LIST+=("$name")
  elif [ "$name" = "$DB_DIR" ]; then
    COPY_LIST+=("$name")
  elif matches_any "$name" "${SKIP_PATTERNS[@]}"; then
    :
  elif [ -d "$path" ] && ! [ -L "$path" ]; then
    OTHER_DBS=$((OTHER_DBS+1))      # another customer's database: not needed
  else
    UNKNOWN_FILES+=("$name")
  fi
done < <(find "$SRC" -mindepth 1 -maxdepth 1 -print0)

for name in "${UNKNOWN_FILES[@]}"; do
  sz=$(stat -c %s "$SRC/$name" 2>/dev/null || echo ?)
  need_update "unknown file in data folder: '$name' ($sz bytes) - not copied; add it to COPY_PATTERNS, OPTIONAL_PATTERNS or SKIP_PATTERNS"
  learn unknown_file "$name" "$sz"
done
# Basic sanity: a startable data folder needs at least these.
matches_any_list() { local p n; for p in "$@"; do for n in "${COPY_LIST[@]}"; do [[ "$n" == $p ]] && return 0; done; done; return 1; }
matches_any_list 'ibdata*' || need_update "no ibdata* file found - layout not recognised"
matches_any_list 'mysql' || need_update "no 'mysql' folder found - layout not recognised"
matches_any_list '#innodb_redo' 'ib_logfile*' || need_update "no redo logs (#innodb_redo or ib_logfile*) found - layout not recognised"

NEED_KB=$(cd "$SRC" && du -sck -- "${COPY_LIST[@]}" 2>/dev/null | tail -1 | cut -f1)
say "plan: copy ${#COPY_LIST[@]} items (~$((NEED_KB/1024)) MB), skip $OTHER_DBS other databases, ${#UNKNOWN_FILES[@]} unknown files"
for n in "${COPY_LIST[@]}"; do learn copy_item "$n" ""; done

if [ "$DRY_RUN" = 1 ]; then
  log "copy list: ${COPY_LIST[*]}"
  for l in "${ENV_LINES[@]}"; do echo "  $l"; done
  echo "dry run: would copy ${#COPY_LIST[@]} items (~$((NEED_KB/1024)) MB) from $SRC"
  [ ${#CODE_UPDATES[@]} -gt 0 ] && echo "notes:   ${#CODE_UPDATES[@]} (see ${OUTPUT%.sql}.report.txt)"
  FINAL_STATUS="dry run"; exit 0
fi

PARENT=$(dirname "$WORK"); mkdir -p "$PARENT"
AVAIL_KB=$(df -Pk "$PARENT" | awk 'NR==2{print $4}')
[ "$AVAIL_KB" -gt $((NEED_KB * 3 + 1048576)) ] || die "not enough space in $PARENT: need ~$((NEED_KB*3/1024)) MB, have $((AVAIL_KB/1024)) MB"

# =============================================================================
# 4. Copy
# =============================================================================
ACT="$WORK/active"; OUT="$WORK/out"; RUN="$WORK/run"; CLEAN="$WORK/clean"
mkdir -p "$ACT" "$OUT" "$RUN" "$CLEAN"; WORK_CREATED=1
chmod 755 "$WORK"
step "[1/4] copying ~$((NEED_KB/1024)) MB"
for n in "${COPY_LIST[@]}"; do
  cp -a -- "$SRC/$n" "$ACT/" || die "copy failed: $n"
done
chown -R mysql:mysql "$WORK"
done_ "done"

# =============================================================================
# 5. Temporary recovery server
# =============================================================================
REC_SOCK="$RUN/rec.sock"; CLEAN_SOCK="$RUN/clean.sock"; REC_PID=""; CLEAN_PID=""; RESTARTS=0
read -r -a FAMILY_OPTS <<< "$(family_server_opts "$BIN_FAMILY")"
# Point mysqld at its OWN message files and plugins. Matters for self-contained
# installs (DirectAdmin /usr/local/mariadb-*, /usr/local/mysql, /opt tarballs),
# where the system's copies may belong to a different version.
for d in "$BASE_DIR/share/english" "$BASE_DIR/share/mysql/english" "$BASE_DIR/share/mariadb/english"; do
  [ -f "$d/errmsg.sys" ] && { FAMILY_OPTS+=("--lc-messages-dir=$(dirname "$d")"); break; }
done
for d in "$BASE_DIR/lib/plugin" "$BASE_DIR/lib/mysql/plugin" "$BASE_DIR/lib64/mysql/plugin"; do
  [ -d "$d" ] && { FAMILY_OPTS+=("--plugin-dir=$d"); break; }
done
say "mysqld options: ${FAMILY_OPTS[*]}"

server_opts() { # role -> options
  local role="$1" sock datadir log
  if [ "$role" = rec ]; then sock="$REC_SOCK"; datadir="$ACT"; log="$RUN/rec.err"
  else sock="$CLEAN_SOCK"; datadir="$CLEAN/data"; log="$RUN/clean.err"; fi
  echo "--no-defaults --user=mysql --datadir=$datadir --socket=$sock --pid-file=$RUN/$role.pid --log-error=$log --skip-networking --skip-log-bin --secure-file-priv=$OUT ${FAMILY_OPTS[*]:-}"
  [ "$role" = rec ] && echo "--skip-grant-tables --innodb-force-recovery=$LEVEL --myisam-recover-options=FORCE"
}

diagnose_start() { # log file
  # ML start here (startup failure diagnosis): maps a startup error to a fix.
  local log="$1" line
  { echo "----- last lines of $log -----"; tail -15 "$log" 2>/dev/null; echo "------------------------------"; } >> "$RUN_LOG"
  while IFS= read -r line; do
    need_update "mysqld rejected an option: $line (adjust family_server_opts() for $BIN_FAMILY)"
    learn option_rejected "$BIN_FAMILY" "$line"
  done < <(grep -oiE "unknown (variable|option) '[^']+'" "$log" 2>/dev/null | sort -u)
  grep -qiE "upgrade|data dictionary.*version|cannot be opened by" "$log" 2>/dev/null && \
    warn "the log mentions an upgrade/dictionary version problem: the backup's version likely differs from mysqld"
  learn start_fail "$BIN_FAMILY" "$(grep -m1 -E '\[ERROR\]' "$log" 2>/dev/null | cut -c1-200)"
}

start_server() { # role
  local role="$1" sock pid t=0
  [ "$role" = rec ] && sock="$REC_SOCK" || sock="$CLEAN_SOCK"
  rm -f "$sock" "$sock.lock"
  # shellcheck disable=SC2046
  "$MYSQLD" $(server_opts "$role") </dev/null >/dev/null 2>&1 &
  pid=$!; PIDS+=("$pid")
  [ "$role" = rec ] && REC_PID=$pid || CLEAN_PID=$pid
  until "$ADMIN" --no-defaults -S "$sock" -uroot ping >/dev/null 2>&1; do
    if ! kill -0 "$pid" 2>/dev/null; then return 1; fi
    sleep 1; t=$((t+1)); [ $t -ge "$START_TIMEOUT" ] && { kill -9 "$pid"; return 1; }
  done
  return 0
}
stop_pid() { [ -n "$1" ] && { kill -9 "$1" 2>/dev/null; wait "$1" 2>/dev/null; }; }

rec_alive() { "$ADMIN" --no-defaults -S "$REC_SOCK" -uroot ping >/dev/null 2>&1; }
rec_restart() {
  stop_pid "$REC_PID"; RESTARTS=$((RESTARTS+1))
  [ $RESTARTS -gt 200 ] && die "temporary MySQL crashed more than 200 times; stopping"
  start_server rec || { diagnose_start "$RUN/rec.err"; die "temporary MySQL could not be restarted"; }
}
qr() { timeout 1800 "$CLIENT" --no-defaults -S "$REC_SOCK" -uroot "$@" </dev/null; }
qc() { "$CLIENT" --no-defaults -S "$CLEAN_SOCK" -uroot "$@"; }
sqlq() { printf '%s' "${1//\'/\'\'}"; }        # quote for '...'
idq()  { printf '%s' "${1//\`/\`\`}"; }        # quote for `...`

# ML start here (recovery level choice): currently a fixed --level (default 6).
# A learner could pick the lowest level that started cleanly on similar servers.
step "[2/4] starting temp MySQL"
start_server rec || { diagnose_start "$RUN/rec.err"; die "temporary MySQL did not start (details in the report)"; }
done_ "done"
learn start_ok "level" "$LEVEL"

# =============================================================================
# 6. Try a normal dump first
# =============================================================================
TMP_SQL="$WORK/direct.sql"
# MariaDB hides scheduled events while --skip-grant-tables is on, so a normal
# dump would silently drop them. Count them from mysql.event directly.
MARIA_EVENTS=0
if [[ "$BIN_FAMILY" == mariadb-* ]]; then
  MARIA_EVENTS=$(qr -N -B -e "SELECT COUNT(*) FROM mysql.event WHERE db='$(sqlq "$DB")'" 2>/dev/null || echo 0)
  [ "${MARIA_EVENTS:-0}" -gt 0 ] 2>/dev/null && [ "$PER_TABLE" = 0 ] && { say "MariaDB database has $MARIA_EVENTS scheduled event(s): using table by table so they are kept"; PER_TABLE=1; SKIP_REASON="skipped (MariaDB events)"; learn mariadb_events count "$MARIA_EVENTS"; }
fi
step "[3/4] normal dump"
if [ "$PER_TABLE" = 0 ]; then
  DIRECT_TRIED=1
  if timeout 3600 "$DUMP" --no-defaults -S "$REC_SOCK" -uroot --skip-lock-tables --routines --triggers --events \
       --databases "$DB" > "$TMP_SQL" 2> "$RUN/direct_dump.err" && tail -1 "$TMP_SQL" | grep -q "Dump completed"; then
    mv "$TMP_SQL" "$OUTPUT" || die "could not write $OUTPUT"
    REPORT_LINES+=("method: normal dump from recovery server (all tables, routines, triggers, events)")
    learn method direct ok
    FINAL_STATUS="ok"
    done_ "ok"
    echo "RESULT: OK  ->  $OUTPUT ($(du -h "$OUTPUT" | cut -f1))"
    [ ${#CODE_UPDATES[@]} -gt 0 ] && echo "notes:  ${#CODE_UPDATES[@]} code update(s) suggested, see ${OUTPUT%.sql}.report.txt"
    exit 0
  fi
  say "normal dump failed: $(head -c 200 "$RUN/direct_dump.err" | tr '\n' ' ')"
  done_ "crashed -> table by table"
  learn method direct "failed: $(head -c 120 "$RUN/direct_dump.err" | tr '\n\t' '  ')"
  rec_alive || rec_restart
fi

# =============================================================================
# 7. Table by table export
# =============================================================================
[ "$PER_TABLE" = 1 ] && [ -z "${DIRECT_TRIED:-}" ] && done_ "${SKIP_REASON:-skipped (--per-table)}"
say "exporting table by table..."
# Tables from the files on disk (does not touch the damaged dictionary).
decode() { if command -v perl >/dev/null; then perl -pe 's/@([0-9a-f]{4})/chr(hex($1))/ge'; else cat; fi; }
FILE_TABLES=$(
  cd "$ACT/$DB_DIR" && for f in *; do
    case "$f" in
      [Ff][Tt][Ss]_*.ibd) [[ "$f" =~ ^[Ff][Tt][Ss]_[0-9a-fA-F]{16}_ ]] && continue; echo "${f%.ibd}" ;;  # full-text helper files
      *.ibd) n="${f%.ibd}"; echo "${n%%#[pP]#*}" ;;
      *.frm) head -c 16 "$f" 2>/dev/null | grep -q '^TYPE=VIEW' || echo "${f%.frm}" ;;
      *.MYD|*.MAD|*.CSV|*.ARZ) echo "${f%.*}" ;;
    esac
  done | decode | grep -v '^#sql' | sort -u
)
# Tables and views from SQL (best effort: may crash on a damaged dictionary).
SQL_LIST=$(qr -N -B -e "SELECT TABLE_TYPE, TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='$(sqlq "$DB")'" 2>/dev/null) || { SQL_LIST=""; rec_alive || rec_restart; warn "could not list tables via SQL; using files on disk only (views/MEMORY tables may be missed)"; }
VIEWS=$(printf '%s\n' "$SQL_LIST" | awk -F'\t' '$1=="VIEW"{print $2}' | sed '/^$/d')
SQL_TABLES=$(printf '%s\n' "$SQL_LIST" | awk -F'\t' '$1!="VIEW"{print $2}' | sed '/^$/d')
TABLES=$(printf '%s\n%s\n' "$FILE_TABLES" "$SQL_TABLES" | sed '/^$/d' | sort -u | grep -vxF -f <(printf '%s\n' "$VIEWS" | sed '/^$/d'; echo '') )
NT=$(printf '%s\n' "$TABLES" | sed '/^$/d' | wc -l)
say "found $NT tables$( [ -n "$VIEWS" ] && echo ", $(printf '%s\n' "$VIEWS" | wc -l) views")"
[ "$NT" -gt 0 ] || die "no tables found in $DB"

: > "$OUT/map.tsv"; i=0; OK_T=0; FAIL_T=0; FAILED_LIST=()
export_table() { # index name
  local idx="$1" t="$2" tq
  tq=$(idq "$t")
  rm -f "$OUT/t$idx.create" "$OUT/t$idx.txt"
  qr -N -B -r "$DB" -e "SHOW CREATE TABLE \`$tq\`" > "$OUT/t$idx.create" 2>"$RUN/exp.err" || return 1
  qr "$DB" -e "SELECT * FROM \`$tq\` INTO OUTFILE '$(sqlq "$OUT/t$idx.txt")' CHARACTER SET binary" 2>>"$RUN/exp.err" || return 1
  return 0
}
while IFS= read -r t; do
  [ -z "$t" ] && continue
  i=$((i+1)); idx=$(printf '%04d' $i)
  ok=0
  # ML start here (per-table failure handling): one retry after a restart.
  # A learner could try other strategies here (another level, reading by key ranges).
  for attempt in 1 2; do
    if export_table "$idx" "$t"; then ok=1; break; fi
    if ! rec_alive; then rec_restart; else break; fi   # plain SQL error: retrying won't help
  done
  if [ $ok = 1 ]; then
    printf '%s\t%s\n' "$idx" "$t" >> "$OUT/map.tsv"; OK_T=$((OK_T+1))
    if grep -q ' INVISIBLE' "$OUT/t$idx.create"; then
      need_update "table '$t' has INVISIBLE columns; SELECT * skips them, so their values are not recovered"
      learn invisible_columns "$t" ""
    fi
    say "  OK    $t ($(du -h "$OUT/t$idx.txt" | cut -f1))"
    learn table_export ok "$t"
  else
    FAIL_T=$((FAIL_T+1)); rm -f "$OUT/t$idx.create" "$OUT/t$idx.txt"
    err=$(head -c 200 "$RUN/exp.err" | tr '\n\t' '  ')
    say "  FAIL  $t ${err:+($err)}"; FAILED_NAMES="${FAILED_NAMES:+$FAILED_NAMES, }$t"
    REPORT_LINES+=("FAIL  $t  $err"); FAILED_LIST+=("$t")
    learn table_export fail "$t: $err"
  fi
done <<< "$TABLES"

# Views, triggers, routines, events (best effort).
: > "$OUT/views.sql"; : > "$OUT/triggers.sql"; : > "$OUT/routines.sql"
while IFS= read -r v; do
  [ -z "$v" ] && continue
  def=$(qr -N -B -r -e "SELECT VIEW_DEFINITION FROM information_schema.VIEWS WHERE TABLE_SCHEMA='$(sqlq "$DB")' AND TABLE_NAME='$(sqlq "$v")'" 2>/dev/null)
  sec=$(qr -N -B -r -e "SELECT SECURITY_TYPE FROM information_schema.VIEWS WHERE TABLE_SCHEMA='$(sqlq "$DB")' AND TABLE_NAME='$(sqlq "$v")'" 2>/dev/null)
  if [ -n "$def" ]; then
    printf 'CREATE OR REPLACE SQL SECURITY %s VIEW `%s` AS %s;\n' "${sec:-DEFINER}" "$(idq "$v")" "$def" >> "$OUT/views.sql"
  else
    rec_alive || rec_restart; warn "view '$v' could not be read"; REPORT_LINES+=("MISSING view $v"); learn object_missing view "$v"
  fi
done <<< "$VIEWS"

TRIGS=$(qr -N -B -r -e "SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$(sqlq "$DB")' ORDER BY EVENT_OBJECT_TABLE, ACTION_ORDER" 2>/dev/null) || { TRIGS=""; rec_alive || rec_restart; warn "could not list triggers"; learn object_missing triggers "list failed"; }
while IFS= read -r tg; do
  [ -z "$tg" ] && continue
  w="WHERE TRIGGER_SCHEMA='$(sqlq "$DB")' AND TRIGGER_NAME='$(sqlq "$tg")'"
  tim=$(qr -N -B -r -e "SELECT ACTION_TIMING FROM information_schema.TRIGGERS $w" 2>/dev/null)
  evt=$(qr -N -B -r -e "SELECT EVENT_MANIPULATION FROM information_schema.TRIGGERS $w" 2>/dev/null)
  tbl=$(qr -N -B -r -e "SELECT EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS $w" 2>/dev/null)
  mode=$(qr -N -B -r -e "SELECT SQL_MODE FROM information_schema.TRIGGERS $w" 2>/dev/null)
  body=$(qr -N -B -r -e "SELECT ACTION_STATEMENT FROM information_schema.TRIGGERS $w" 2>/dev/null)
  if [ -n "$tim" ] && [ -n "$body" ]; then
    printf "SET SESSION sql_mode='%s';\nDELIMITER ;;\nCREATE TRIGGER \`%s\` %s %s ON \`%s\` FOR EACH ROW %s;;\nDELIMITER ;\n" \
      "$(sqlq "$mode")" "$(idq "$tg")" "$tim" "$evt" "$(idq "$tbl")" "$body" >> "$OUT/triggers.sql"
  else
    rec_alive || rec_restart; warn "trigger '$tg' could not be read"; REPORT_LINES+=("MISSING trigger $tg"); learn object_missing trigger "$tg"
  fi
done <<< "$TRIGS"

IGN=(); while IFS= read -r t; do [ -n "$t" ] && IGN+=("--ignore-table=$DB.$t"); done <<< "$(printf '%s\n%s\n' "$TABLES" "$VIEWS")"
if timeout 600 "$DUMP" --no-defaults -S "$REC_SOCK" -uroot --no-create-info --no-data --skip-triggers --routines --events \
     --skip-add-drop-table --databases "$DB" "${IGN[@]}" > "$OUT/routines.sql" 2>"$RUN/routines.err" && tail -1 "$OUT/routines.sql" | grep -q "Dump completed"; then
  :
else
  : > "$OUT/routines.sql"; rec_alive || rec_restart
  warn "stored procedures/functions/events could not be exported"
  REPORT_LINES+=("MISSING routines/events (export failed)"); learn object_missing routines "$(head -c 120 "$RUN/routines.err" | tr '\n\t' '  ')"
fi
if [ "${MARIA_EVENTS:-0}" -gt 0 ] 2>/dev/null; then
  qr -e "SELECT * FROM mysql.event WHERE db='$(sqlq "$DB")' INTO OUTFILE '$(sqlq "$OUT/events.txt")' CHARACTER SET binary" 2>"$RUN/ev.err" \
    || { rm -f "$OUT/events.txt"; warn "scheduled events could not be exported"; REPORT_LINES+=("MISSING events (export failed)"); }
fi
stop_pid "$REC_PID"; REC_PID=""

# Second chance for failed tables: a FRESH copy started at a lower recovery level.
# Level 6 skips the redo log, so a table that was being written while the backup
# ran can be half-updated. Level 0 replays the redo log and often repairs it.
# (It is not the first choice because on some backups level 0 itself crashes.)
# ML start here (recovery level choice for failed tables): the order 0, 3 is fixed;
# a learner could pick the level that most often rescued tables on similar backups.
if [ ${#FAILED_LIST[@]} -gt 0 ] && [ "$LEVEL" != 0 ]; then
  BEFORE=${#FAILED_LIST[@]}; SAVE_LEVEL=$LEVEL
  for lvl in 0 3; do
    [ ${#FAILED_LIST[@]} -eq 0 ] && break
    say "retrying ${#FAILED_LIST[@]} failed table(s) at recovery level $lvl on a fresh copy"
    rm -rf "$ACT"; mkdir -p "$ACT"
    for n in "${COPY_LIST[@]}"; do cp -a -- "$SRC/$n" "$ACT/" || die "copy failed: $n"; done
    chown -R mysql:mysql "$ACT"
    LEVEL=$lvl
    if ! start_server rec; then diagnose_start "$RUN/rec.err"; say "level $lvl did not start"; continue; fi
    STILL=()
    for t in "${FAILED_LIST[@]}"; do
      i=$((i+1)); idx=$(printf '%04d' $i); ok=0
      for attempt in 1 2; do
        if export_table "$idx" "$t"; then ok=1; break; fi
        if ! rec_alive; then start_server rec || break; else break; fi
      done
      if [ $ok = 1 ]; then
        printf '%s\t%s\n' "$idx" "$t" >> "$OUT/map.tsv"; OK_T=$((OK_T+1)); FAIL_T=$((FAIL_T-1))
        REPORT_LINES=("${REPORT_LINES[@]/#FAIL  $t  */RETRY $t  recovered at level $lvl (may include changes newer than the other tables)}")
        say "  OK    $t (level $lvl)"; learn table_retry "ok_level_$lvl" "$t"
      else
        STILL+=("$t"); learn table_retry "fail_level_$lvl" "$t"
      fi
    done
    FAILED_LIST=("${STILL[@]}")
    stop_pid "$REC_PID"; REC_PID=""
  done
  LEVEL=$SAVE_LEVEL
  FAILED_NAMES=$(IFS=,; echo "${FAILED_LIST[*]}" | sed 's/,/, /g')
  echo "      retry at a lower recovery level: $((BEFORE - ${#FAILED_LIST[@]}))/$BEFORE recovered"
fi
echo "      $OK_T/$NT tables exported${FAILED_NAMES:+, failed: $FAILED_NAMES}"
[ "$OK_T" -gt 0 ] || die "no table could be exported"

# =============================================================================
# 8. Rebuild in a fresh, empty server
# =============================================================================
step "[4/4] rebuild + final dump"
if [[ "$BIN_FAMILY" == mariadb-* ]]; then
  "$INSTALL_DB" --no-defaults --user=mysql --datadir="$CLEAN/data" --basedir="$BASE_DIR" \
     --auth-root-authentication-method=normal --skip-test-db > "$RUN/init.log" 2>&1 \
  || "$INSTALL_DB" --no-defaults --user=mysql --datadir="$CLEAN/data" \
     --auth-root-authentication-method=normal > "$RUN/init.log" 2>&1 \
  || { tail -15 "$RUN/init.log"; need_update "mariadb-install-db failed for $BIN_FAMILY (see init.log)"; die "could not create the fresh server"; }
else
  "$MYSQLD" --no-defaults --initialize-insecure --user=mysql --datadir="$CLEAN/data" > "$RUN/init.log" 2>&1 \
  || { tail -15 "$RUN/init.log"; die "could not create the fresh server"; }
fi
chown -R mysql:mysql "$CLEAN"
start_server clean || { diagnose_start "$RUN/clean.err"; die "fresh MySQL did not start"; }
qc -e "CREATE DATABASE \`$(idq "$DB")\`" || die "could not create database in the fresh server"

say "loading tables..."
LOAD_FAIL=0
while IFS=$'\t' read -r idx t; do
  [ -z "$idx" ] && continue
  tq=$(idq "$t")
  if ! { echo "SET SESSION sql_mode=''; SET FOREIGN_KEY_CHECKS=0;"; sed '1s/^[^\t]*\t//' "$OUT/t$idx.create"; echo ";"; } | qc "$DB" 2>"$RUN/load.err"; then
    LOAD_FAIL=$((LOAD_FAIL+1)); FAILED_NAMES="${FAILED_NAMES:+$FAILED_NAMES, }$t"; say "  FAIL  $t (create: $(head -c 150 "$RUN/load.err"))"
    REPORT_LINES+=("FAIL  $t  create: $(head -c 150 "$RUN/load.err" | tr '\n' ' ')"); learn table_load fail "$t: create"; continue
  fi
  # Generated columns can't be loaded directly: map them to dummy variables.
  cols=$(qc </dev/null -N -B -e "SELECT IF(EXTRA LIKE '%GENERATED%', CONCAT('@g', ORDINAL_POSITION), CONCAT('\`', REPLACE(COLUMN_NAME,'\`','\`\`'), '\`')) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='$(sqlq "$DB")' AND TABLE_NAME='$(sqlq "$t")' AND EXTRA NOT LIKE '%INVISIBLE%' ORDER BY ORDINAL_POSITION" | paste -sd, -)
  if out=$(qc </dev/null -N "$DB" -e "SET SESSION sql_mode=''; SET FOREIGN_KEY_CHECKS=0; SET UNIQUE_CHECKS=0; LOAD DATA INFILE '$(sqlq "$OUT/t$idx.txt")' INTO TABLE \`$tq\` CHARACTER SET binary ($cols); SELECT COUNT(*) FROM \`$tq\`;" 2>"$RUN/load.err"); then
    say "  OK    $t ($out rows)"; REPORT_LINES+=("OK    $t  $out rows"); learn table_load ok "$t: $out"
  else
    LOAD_FAIL=$((LOAD_FAIL+1)); FAILED_NAMES="${FAILED_NAMES:+$FAILED_NAMES, }$t"; say "  FAIL  $t (load: $(head -c 150 "$RUN/load.err"))"
    REPORT_LINES+=("FAIL  $t  load: $(head -c 150 "$RUN/load.err" | tr '\n' ' ')"); learn table_load fail "$t: $(head -c 120 "$RUN/load.err" | tr '\n\t' '  ')"
  fi
done < "$OUT/map.tsv"

# Views (a few passes, in case one view uses another), then routines, then triggers.
if [ -s "$OUT/views.sql" ]; then
  for pass in 1 2 3; do qc -f "$DB" < "$OUT/views.sql" 2>"$RUN/views.err"; [ -s "$RUN/views.err" ] || break; done
  [ -s "$RUN/views.err" ] && { warn "some views failed: $(head -c 200 "$RUN/views.err")"; learn object_missing views "$(head -c 120 "$RUN/views.err" | tr '\n\t' '  ')"; }
fi
if [ -s "$OUT/routines.sql" ]; then
  qc "$DB" < "$OUT/routines.sql" 2>"$RUN/rout.err" || { warn "routines/events failed to load: $(head -c 200 "$RUN/rout.err")"; REPORT_LINES+=("MISSING routines/events (load failed)"); }
fi
if [ -s "$OUT/events.txt" ]; then
  qc </dev/null -e "LOAD DATA INFILE '$(sqlq "$OUT/events.txt")' INTO TABLE mysql.event CHARACTER SET binary" 2>"$RUN/ev.err" \
    || { warn "scheduled events failed to load: $(head -c 150 "$RUN/ev.err")"; REPORT_LINES+=("MISSING events (load failed)"); }
fi
if [ -s "$OUT/triggers.sql" ]; then
  qc -f "$DB" < "$OUT/triggers.sql" 2>"$RUN/trig.err"
  [ -s "$RUN/trig.err" ] && { warn "some triggers failed: $(head -c 200 "$RUN/trig.err")"; REPORT_LINES+=("MISSING some triggers (load failed)"); }
fi

# =============================================================================
# 9. Final dump
# =============================================================================
say "writing the final dump..."
"$DUMP" --no-defaults -S "$CLEAN_SOCK" -uroot --routines --triggers --events --databases "$DB" > "$TMP_SQL" 2>"$RUN/final.err" \
  && tail -1 "$TMP_SQL" | grep -q "Dump completed" || die "final dump failed: $(head -c 200 "$RUN/final.err")"
mv "$TMP_SQL" "$OUTPUT" || die "could not write $OUTPUT"
stop_pid "$CLEAN_PID"; CLEAN_PID=""

REPORT_LINES=("method: table by table ($OK_T exported, $FAIL_T failed to export, $LOAD_FAIL failed to load, $RESTARTS restarts)" "${REPORT_LINES[@]}")
done_ "done"
SIZE=$(du -h "$OUTPUT" | cut -f1)
if [ $((FAIL_T + LOAD_FAIL)) -gt 0 ] || printf '%s\n' "${REPORT_LINES[@]}" | grep -q '^MISSING'; then
  FINAL_STATUS="partial"
  echo "RESULT: PARTIAL  ->  $OUTPUT ($SIZE)"
  echo "report: ${OUTPUT%.sql}.report.txt"
  exit 2
fi
FINAL_STATUS="ok"
echo "RESULT: OK  ->  $OUTPUT ($SIZE)"
n=$(printf '%s\n' "${REPORT_LINES[@]}" | grep -c '^RETRY'); [ "$n" -gt 0 ] && echo "note:   $n table(s) needed recovery level 0, see the report"
[ ${#CODE_UPDATES[@]} -gt 0 ] && echo "notes:  ${#CODE_UPDATES[@]} code update(s) suggested, see ${OUTPUT%.sql}.report.txt"
exit 0
