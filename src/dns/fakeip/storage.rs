use super::{Migration, bad, overlaps, sql};
use ipnet::Ipv4Net;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

const APP: i64 = 0x46504950;
const SCHEMA:&str="
CREATE TABLE pool(slot INTEGER PRIMARY KEY CHECK(slot=1), network TEXT NOT NULL);
INSERT INTO pool VALUES(1,'native-fakeip-v2');
CREATE TABLE native_pool(first INTEGER PRIMARY KEY,last INTEGER NOT NULL,next INTEGER NOT NULL CHECK(next BETWEEN first+2 AND last));
CREATE TABLE issue_chain(root INTEGER NOT NULL REFERENCES native_pool(first), ordinal INTEGER NOT NULL, pool INTEGER UNIQUE NOT NULL REFERENCES native_pool(first), PRIMARY KEY(root,ordinal));
CREATE TABLE bindings(address INTEGER PRIMARY KEY,pool INTEGER NOT NULL REFERENCES native_pool(first),name TEXT NOT NULL,UNIQUE(pool,name));
CREATE TABLE quarantine(first INTEGER NOT NULL,last INTEGER NOT NULL,PRIMARY KEY(first,last));
CREATE TABLE state(slot INTEGER PRIMARY KEY CHECK(slot=1),active INTEGER NOT NULL REFERENCES native_pool(first),owner TEXT NOT NULL,seq INTEGER NOT NULL,policy INTEGER NOT NULL);
PRAGMA application_id=1179666768;
PRAGMA user_version=2;";
fn sidecar(base: &Path, ext: &str) -> PathBuf {
    let mut p = base.as_os_str().to_owned();
    p.push(ext);
    p.into()
}

// A change of filename must not let a fresh allocator reissue earlier bindings.
// Never open or move a store found by discovery.
fn check_previous_store(base: &Path) -> io::Result<()> {
    let dir = base
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let prefix = format!(
        "{}.",
        base.file_name()
            .ok_or_else(|| bad("invalid FakeIP cache path"))?
            .to_string_lossy()
    );
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        let name = name.strip_suffix(".owner").unwrap_or(&name);
        if let Some(label) = name
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix("-fakeip.sqlite3"))
            && label != "hopium"
            && !label.contains('.')
        {
            return Err(bad(
                "previous FakeIP store found; migrate the database and its .owner file together before starting",
            ));
        }
    }
    Ok(())
}

fn regular(path: &Path) -> io::Result<Option<u64>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Some(m.len())),
        Ok(_) => Err(bad("FakeIP path must be a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(bad("cannot inspect FakeIP storage")),
    }
}
fn add_pool(tx: &Transaction<'_>, pool: Ipv4Net) -> io::Result<()> {
    let (a, b) = (u32::from(pool.network()), u32::from(pool.broadcast()));
    let overlap:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_pool WHERE first<=?2 AND last>=?1) OR EXISTS(SELECT 1 FROM quarantine WHERE first<=?2 AND last>=?1)",params![a,b],|r|r.get(0)).map_err(sql)?;
    if overlap {
        return Err(bad(
            "FakeIP range already issued or quarantined; choose a fresh disjoint range",
        ));
    }
    tx.execute(
        "INSERT INTO native_pool VALUES(?1,?2,?3)",
        params![a, b, a + 2],
    )
    .map_err(sql)?;
    Ok(())
}
#[derive(Clone)]
pub(super) struct Owner {
    id: String,
    seq: i64,
}
impl Owner {
    fn marker(&self) -> String {
        format!("native-fakeip-v2 {} {}\n", self.id, self.seq)
    }
}
fn state(tx: &Transaction<'_>) -> io::Result<(u32, i64, Owner)> {
    tx.query_row(
        "SELECT active,owner,seq,policy FROM state WHERE slot=1",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(3)?,
                Owner {
                    id: r.get(1)?,
                    seq: r.get(2)?,
                },
            ))
        },
    )
    .map_err(sql)
}
pub(super) fn checked_state(tx: &Transaction<'_>, marker: &Path) -> io::Result<(u32, i64, Owner)> {
    let (active, policy, owner) = state(tx)?;
    if regular(marker)?.is_none()
        || crate::config::read_regular_file(marker, 128)? != owner.marker().as_bytes()
    {
        return Err(bad(
            "FakeIP ownership checkpoint disagrees with database; quarantine this history",
        ));
    }
    Ok((active, policy, owner))
}
fn checkpoint(path: &Path, owner: &Owner) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(owner.marker().as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
/// Advance the independent watermark before returning a committed address.
/// A crash between stores makes a later opener reject the inconsistent pair.
fn token() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| bad("cannot create FakeIP ownership checkpoint"))?;
    Ok(uuid::Uuid::from_u128(u128::from_be_bytes(bytes)).to_string())
}
pub(super) fn commit(tx: Transaction<'_>, path: &Path, mut owner: Owner) -> io::Result<()> {
    let previous = regular(path)?.map(|_| owner.clone());
    owner.seq = owner
        .seq
        .checked_add(1)
        .ok_or_else(|| bad("FakeIP checkpoint exhausted"))?;
    owner.id = token()?;
    tx.execute(
        "UPDATE state SET seq=?1,owner=?2 WHERE slot=1",
        params![owner.seq, owner.id],
    )
    .map_err(sql)?;
    checkpoint(path, &owner)?;
    match tx.execute_batch("COMMIT") {
        Ok(()) => Ok(()),
        Err(err)
            if !tx.is_autocommit()
                && matches!(
                    err.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
        {
            // SQLITE_BUSY leaves the write transaction active. No commit was
            // made; put the previous checkpoint back before relinquishing its lock.
            if let Some(old) = previous {
                checkpoint(path, &old)?;
            } else {
                fs::remove_file(path)?;
            }
            tx.rollback().map_err(sql)?;
            Err(sql(err))
        }
        Err(err) => Err(sql(err)),
    }
}
fn old_bindings(tx: &Transaction<'_>, pool: Ipv4Net) -> io::Result<()> {
    let (first, last) = (u32::from(pool.network()), u32::from(pool.broadcast()));
    let invalid:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM mapping WHERE typeof(address)!='integer' OR address<?1 OR address>=?2 OR typeof(name)!='text' OR length(name) NOT BETWEEN 1 AND 253)",params![first+2,last],|r|r.get(0)).map_err(sql)?;
    if invalid {
        return Err(bad("invalid legacy native FakeIP binding"));
    }
    tx.execute(
        "INSERT INTO bindings(address,pool,name) SELECT address,?1,name FROM mapping",
        [first],
    )
    .map_err(sql)?;
    tx.execute("UPDATE native_pool SET next=coalesce((SELECT max(address)+1 FROM mapping),first+2) WHERE first=?1",[first]).map_err(sql)?;
    tx.execute_batch("DROP TABLE mapping; DROP TABLE old_pool;")
        .map_err(sql)
}
fn initialize(tx: &Transaction<'_>, original: Ipv4Net, v1: bool) -> io::Result<()> {
    if v1 {
        tx.execute_batch("ALTER TABLE pool RENAME TO old_pool;")
            .map_err(sql)?;
    }
    tx.execute_batch(SCHEMA).map_err(sql)?;
    add_pool(tx, original)?;
    if v1 {
        old_bindings(tx, original)?;
    }
    tx.execute(
        "INSERT INTO issue_chain VALUES(?1,0,?1)",
        [u32::from(original.network())],
    )
    .map_err(sql)?;
    let id = token()?;
    tx.execute(
        "INSERT INTO state VALUES(1,?1,?2,0,0)",
        params![u32::from(original.network()), id],
    )
    .map_err(sql)?;
    Ok(())
}
fn v1_pool(tx: &Transaction<'_>) -> io::Result<Option<Ipv4Net>> {
    let mut stmt = tx
        .prepare("SELECT name FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY name")
        .map_err(sql)?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    if names.is_empty() {
        return Ok(None);
    }
    if names != ["mapping", "pool"] {
        return Err(bad("unrecognized SQLite database in native FakeIP path"));
    }
    let normalized = |s: String| {
        s.split_ascii_whitespace()
            .collect::<String>()
            .to_ascii_lowercase()
    };
    for (name, expected) in [
        (
            "mapping",
            "CREATE TABLE mapping (address INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL)",
        ),
        (
            "pool",
            "CREATE TABLE pool (slot INTEGER PRIMARY KEY CHECK(slot=1), network TEXT NOT NULL)",
        ),
    ] {
        let ddl: String = tx
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name=?1 AND type='table'",
                [name],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if normalized(ddl) != normalized(expected.to_owned()) {
            return Err(bad("unexpected legacy native FakeIP table definition"));
        }
    }
    let prefix: String = tx
        .query_row("SELECT network FROM pool WHERE slot=1", [], |r| r.get(0))
        .map_err(sql)?;
    let pool: Ipv4Net = prefix
        .parse()
        .map_err(|_| bad("unrecognized native FakeIP pool"))?;
    if pool.addr() != pool.network() || !(8..=30).contains(&pool.prefix_len()) {
        return Err(bad("invalid previous native FakeIP pool"));
    }
    Ok(Some(pool))
}
pub(super) fn open(
    base: &Path,
    requested: Ipv4Net,
    migration: &Migration,
) -> io::Result<(Connection, PathBuf, i64)> {
    // The primary cache is opaque. The old allocator can wrap and discard
    // mappings, so the latest bbolt rows cannot prove historical ownership.
    let foreign = match fs::symlink_metadata(base) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => return Err(bad("cannot inspect legacy cache path")),
    };
    let path = sidecar(base, ".hopium-fakeip.sqlite3");
    let marker = sidecar(&path, ".owner");
    let db_size = regular(&path)?;
    let marked = regular(&marker)?.is_some();
    if db_size.is_none() && migration.rotate_from.is_some() {
        return Err(bad("previous store required for native FakeIP rotation"));
    }
    if db_size.is_none() && marked {
        return Err(bad(
            "FakeIP database missing or truncated; retain the checkpoint and quarantine its pools",
        ));
    }
    if foreign && migration.legacy_inet4_ranges.is_empty() && !marked {
        return Err(bad(
            "existing external cache requires declared historical FakeIP ranges and a disjoint issuing pool",
        ));
    }
    let mut create = OpenOptions::new();
    create.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.mode(0o600);
    }
    if db_size.is_none() {
        check_previous_store(base)?;
        match create.open(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(bad("cannot create FakeIP database")),
        }
    }
    let mut db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(sql)?;
    db.busy_timeout(Duration::from_secs(2)).map_err(sql)?;
    db.execute_batch("PRAGMA foreign_keys=ON;PRAGMA synchronous=FULL;")
        .map_err(sql)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql)?;
    let app: i64 = tx
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(sql)?;
    let version: i64 = tx
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(sql)?;
    let fresh = app == 0 && version == 0;
    if fresh {
        if regular(&marker)?.is_some() {
            return Err(bad("FakeIP store reverted behind its ownership checkpoint"));
        }
        let v1 = v1_pool(&tx)?;
        if v1.is_none() && db_size.is_some_and(|size| size > 0) {
            return Err(bad("unrecognized empty SQLite database"));
        }
        if v1.is_none() && migration.rotate_from.is_some() {
            return Err(bad("previous store required for native FakeIP rotation"));
        }
        initialize(&tx, v1.unwrap_or(requested), v1.is_some())?;
    } else if app != APP || version != 2 {
        return Err(bad("unsupported native FakeIP database version"));
    }
    let (active, _, owner) = if fresh {
        state(&tx)?
    } else {
        checked_state(&tx, &marker)?
    };
    let mut change = fresh;
    for &prefix in &migration.legacy_inet4_ranges {
        let (a, b) = (u32::from(prefix.network()), u32::from(prefix.broadcast()));
        change |= tx
            .execute(
                "INSERT OR IGNORE INTO quarantine VALUES(?1,?2)",
                params![a, b],
            )
            .map_err(sql)?
            > 0;
    }
    if foreign
        && !tx
            .query_row("SELECT EXISTS(SELECT 1 FROM quarantine)", [], |r| {
                r.get::<_, bool>(0)
            })
            .map_err(sql)?
    {
        return Err(bad(
            "legacy cache appeared; quarantine its ranges before startup",
        ));
    }
    let start = u32::from(requested.network());
    let end = u32::from(requested.broadcast());
    let blocked: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM quarantine WHERE first<=?2 AND last>=?1)",
            params![start, end],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if blocked {
        return Err(bad("requested FakeIP pool overlaps legacy quarantine"));
    }
    let existing: Option<u32> = tx
        .query_row(
            "SELECT last FROM native_pool WHERE first=?1",
            [start],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    if active != start || existing != Some(end) {
        let prev = migration.rotate_from.ok_or_else(|| {
            bad("FakeIP range changed: configure rotate_from and a fresh disjoint range")
        })?;
        let old_last: u32 = tx
            .query_row(
                "SELECT last FROM native_pool WHERE first=?1",
                [active],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if u32::from(prev.network()) != active
            || u32::from(prev.broadcast()) != old_last
            || overlaps(prev, requested)
        {
            return Err(bad("rotate_from does not match the previous issuing pool"));
        }
        add_pool(&tx, requested)?;
        tx.execute("INSERT INTO issue_chain VALUES(?1,0,?1)", [start])
            .map_err(sql)?;
        tx.execute("UPDATE state SET active=?1 WHERE slot=1", [start])
            .map_err(sql)?;
        change = true;
    }
    let registered = {
        let mut statement=tx.prepare("SELECT n.first,n.last FROM issue_chain c JOIN native_pool n ON n.first=c.pool WHERE c.root=?1 ORDER BY c.ordinal").map_err(sql)?;
        statement
            .query_map([start], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, u32>(1)?)))
            .map_err(sql)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sql)?
    };
    if registered.first() != Some(&(start, end))
        || registered.len() > 1 + migration.reserve_inet4_ranges.len()
    {
        return Err(bad(
            "keep previously registered native reserves in their original order",
        ));
    }
    for (i, reserve) in migration.reserve_inet4_ranges.iter().enumerate() {
        let range = (u32::from(reserve.network()), u32::from(reserve.broadcast()));
        if let Some(old) = registered.get(i + 1) {
            if *old != range {
                return Err(bad("cannot reorder or replace a registered FakeIP reserve"));
            }
        } else {
            add_pool(&tx, *reserve)?;
            tx.execute(
                "INSERT INTO issue_chain VALUES(?1,?2,?3)",
                params![start, i as u32 + 1, range.0],
            )
            .map_err(sql)?;
            change = true;
        }
    }
    if change {
        tx.execute("UPDATE state SET policy=policy+1 WHERE slot=1", [])
            .map_err(sql)?;
    }
    let policy = state(&tx)?.1;
    if change {
        commit(tx, &marker, owner)?;
    } else {
        tx.commit().map_err(sql)?;
    }
    Ok((db, marker, policy))
}
