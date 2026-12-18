use super::*;
use std::{
    collections::HashSet,
    fs,
    sync::{Arc, Barrier},
};

fn prefix(s: &str) -> Ipv4Net {
    s.parse().unwrap()
}
fn files(base: &Path) -> (PathBuf, PathBuf) {
    let mut db = base.as_os_str().to_owned();
    db.push(".hopium-fakeip.sqlite3");
    let mut mark = db.clone();
    mark.push(".owner");
    (db.into(), mark.into())
}
fn start(base: &Path, pool: &str) -> io::Result<FakeIp> {
    FakeIp::open(base, prefix(pool), &Migration::default())
}

#[test]
fn full_pool_remains_injective_across_concurrent_writers_and_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("cache.db");
    let original = "198.18.0.0/26";
    let gate = Arc::new(Barrier::new(4));
    let jobs = (0..4)
        .map(|worker| {
            let base = base.clone();
            let gate = gate.clone();
            std::thread::spawn(move || {
                let store = start(&base, original).unwrap();
                gate.wait();
                (0..24)
                    .filter_map(|n| {
                        let name = format!("client-{worker}-{n}.test");
                        store.allocate(&name).ok().map(|ip| (name, ip))
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();
    let issued = jobs
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(issued.len(), 61);
    assert_eq!(issued.iter().map(|v| v.1).collect::<HashSet<_>>().len(), 61);
    let previous = start(&base, original).unwrap();
    for (name, ip) in &issued {
        assert_eq!(previous.allocate(name).unwrap(), *ip);
    }
    assert!(previous.allocate("new.test").is_err());
    let successor = prefix("198.18.0.64/26");
    let rotation = Migration {
        rotate_from: Some(prefix(original)),
        ..Default::default()
    };
    let next = FakeIp::open(&base, successor, &rotation).unwrap();
    let (old_name, old_ip) = &issued[0];
    let new_ip = next.allocate(old_name).unwrap();
    assert_ne!(&new_ip, old_ip);
    assert_eq!(
        next.reverse((*old_ip).into()).unwrap().as_deref(),
        Some(old_name.as_str())
    );
    assert_eq!(
        previous.reverse(new_ip.into()).unwrap().as_deref(),
        Some(old_name.as_str())
    );
    assert!(previous.allocate("other.test").is_err());
    assert!(start(&base, original).is_err());
    let rollback_to_old = Migration {
        rotate_from: Some(successor),
        ..Default::default()
    };
    assert!(FakeIp::open(&base, prefix(original), &rollback_to_old).is_err());
}

#[test]
fn renamed_store_requires_both_files_before_reusing_the_cache_path() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("cache.db");
    let pool = "198.18.0.0/29";
    let ip = start(&base, pool).unwrap().allocate("keep.test").unwrap();
    let (db, marker) = files(&base);
    let previous = tmp.path().join("cache.db.previous-fakeip.sqlite3");
    let checkpoint = previous.with_extension("sqlite3.owner");
    fs::rename(&db, &previous).unwrap();
    fs::rename(&marker, &checkpoint).unwrap();
    assert!(start(&base, pool).is_err());
    assert!(!db.exists() && !marker.exists());
    fs::rename(&previous, &db).unwrap();
    assert!(start(&base, pool).is_err());
    fs::rename(&checkpoint, &marker).unwrap();
    assert_eq!(
        start(&base, pool).unwrap().allocate("keep.test").unwrap(),
        ip
    );
}

#[test]
fn missing_mismatched_truncated_or_foreign_store_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("cache.db");
    let (db, mark) = files(&base);
    let pool = "198.18.0.0/29";
    let db1 = start(&base, pool).unwrap();
    db1.allocate("a.test").unwrap();
    drop(db1);
    let earlier = fs::read(&db).unwrap();
    let db2 = start(&base, pool).unwrap();
    db2.allocate("b.test").unwrap();
    drop(db2);
    let latest = fs::read(&db).unwrap();
    let checkpoint = fs::read(&mark).unwrap();
    fs::write(&db, earlier).unwrap();
    assert!(start(&base, pool).is_err());
    assert_eq!(fs::read(&mark).unwrap(), checkpoint);
    fs::remove_file(&db).unwrap();
    assert!(start(&base, pool).is_err());
    assert!(!db.exists());
    fs::write(&db, []).unwrap();
    assert!(start(&base, pool).is_err());
    fs::write(&db, b"damaged SQLite page").unwrap();
    assert!(start(&base, pool).is_err());
    fs::write(&db, &latest).unwrap();
    fs::remove_file(&mark).unwrap();
    assert!(start(&base, pool).is_err());
    fs::write(&mark, checkpoint).unwrap();
    let restored = start(&base, pool).unwrap();
    assert_eq!(
        restored.allocate("c.test").unwrap(),
        Ipv4Addr::new(198, 18, 0, 4)
    );
    drop(restored);
    let other = tmp.path().join("unrelated");
    let (otherdb, _) = files(&other);
    let foreign = Connection::open(&otherdb).unwrap();
    foreign
        .execute_batch(
            "CREATE TABLE private_data(value TEXT);INSERT INTO private_data VALUES('preserve');",
        )
        .unwrap();
    drop(foreign);
    let before = fs::read(&otherdb).unwrap();
    assert!(start(&other, pool).is_err());
    assert_eq!(fs::read(otherdb).unwrap(), before);
}

#[test]
fn previous_native_schema_preserves_old_bindings_and_quarantine_has_priority() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("cache.db");
    let (db, _) = files(&base);
    let v1 = Connection::open(db).unwrap();
    v1.execute_batch("CREATE TABLE pool (slot INTEGER PRIMARY KEY CHECK(slot=1), network TEXT NOT NULL); CREATE TABLE mapping (address INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL); INSERT INTO pool VALUES(1,'198.18.0.0/29');").unwrap();
    let original = Ipv4Addr::new(198, 18, 0, 4);
    v1.execute(
        "INSERT INTO mapping VALUES(?1,'keep.test')",
        [u32::from(original)],
    )
    .unwrap();
    drop(v1);
    let upgraded = start(&base, "198.18.0.0/29").unwrap();
    assert_eq!(upgraded.allocate("keep.test").unwrap(), original);
    assert_eq!(
        upgraded.allocate("new.test").unwrap(),
        Ipv4Addr::new(198, 18, 0, 5)
    );
    let history = Migration {
        legacy_inet4_ranges: vec![prefix("198.18.0.0/28")],
        reserve_inet4_ranges: vec![],
        rotate_from: Some(prefix("198.18.0.0/29")),
    };
    let clean = FakeIp::open(&base, prefix("198.18.0.16/29"), &history).unwrap();
    for old in [IpAddr::V4(original), IpAddr::V6(original.to_ipv6_mapped())] {
        assert!(upgraded.reverse(old).is_err());
        assert!(clean.reverse(old).is_err());
    }
    assert!(upgraded.allocate("keep.test").is_err());
    assert!(start(&base, "198.18.0.8/29").is_err());
    let new = clean.allocate("keep.test").unwrap();
    assert_eq!(new, Ipv4Addr::new(198, 18, 0, 18));
}

#[test]
fn automatic_reserves_fill_in_order_without_rebinding_or_restarting() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("cache.db");
    let first = prefix("198.18.0.8/30");
    let policy = Migration {
        reserve_inet4_ranges: vec![prefix("198.18.0.0/30"), prefix("198.18.0.16/29")],
        ..Default::default()
    };
    let store = FakeIp::open(&base, first, &policy).unwrap();
    assert_eq!(
        store.allocate("primary.test").unwrap(),
        Ipv4Addr::new(198, 18, 0, 10)
    );
    assert_eq!(
        store.allocate("spare.test").unwrap(),
        Ipv4Addr::new(198, 18, 0, 2)
    );
    let handles = (0..4)
        .map(|id| {
            let db = FakeIp::open(&base, first, &policy).unwrap();
            std::thread::spawn(move || {
                let same = db.allocate("shared.test").unwrap();
                let own = db.allocate(&format!("user{id}.test")).unwrap();
                (same, own)
            })
        })
        .collect::<Vec<_>>();
    let mut shared = None;
    let mut unique = HashSet::new();
    for h in handles {
        let (s, own) = h.join().unwrap();
        if let Some(prev) = shared {
            assert_eq!(s, prev);
        }
        shared = Some(s);
        assert!(unique.insert(own));
    }
    let shared = shared.unwrap();
    assert!(!unique.contains(&shared));
    assert!(store.allocate("overflow.test").is_err());
    drop(store);
    let restarted = FakeIp::open(&base, first, &policy).unwrap();
    assert_eq!(
        restarted.allocate("spare.test").unwrap(),
        Ipv4Addr::new(198, 18, 0, 2)
    );
    assert_eq!(
        restarted.reverse(shared.into()).unwrap().as_deref(),
        Some("shared.test")
    );
    assert!(restarted.allocate("another.test").is_err());
    assert!(start(&base, "198.18.0.8/30").is_err());
    let mut extend = policy.clone();
    extend.reserve_inet4_ranges.push(prefix("198.18.0.32/30"));
    let extended = FakeIp::open(&base, first, &extend).unwrap();
    assert_eq!(
        extended.allocate("another.test").unwrap(),
        Ipv4Addr::new(198, 18, 0, 34)
    );
    assert!(restarted.allocate("stale-policy.test").is_err());
    let mut bad = extend;
    bad.reserve_inet4_ranges.swap(0, 1);
    assert!(FakeIp::open(&base, first, &bad).is_err());
}

#[test]
fn checkpoint_loss_blocks_existing_readers_and_busy_commit_is_recoverable() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("cache.db");
    let (db, mark) = files(&base);
    let store = start(&base, "198.18.0.0/29").unwrap();
    let ip = store.allocate("a.test").unwrap();
    let original = fs::read(&mark).unwrap();
    fs::remove_file(&mark).unwrap();
    assert!(store.reverse(ip.into()).is_err());
    assert!(store.reverse("192.0.2.9".parse().unwrap()).is_err());
    assert!(store.allocate("b.test").is_err());
    fs::write(&mark, &original).unwrap();
    assert_eq!(store.reverse(ip.into()).unwrap().as_deref(), Some("a.test"));
    store
        .db
        .lock()
        .unwrap()
        .busy_timeout(std::time::Duration::from_millis(25))
        .unwrap();
    let reader = Connection::open(db).unwrap();
    reader
        .execute_batch("BEGIN;SELECT seq FROM state;")
        .unwrap();
    assert!(store.allocate("b.test").is_err());
    assert_eq!(fs::read(&mark).unwrap(), original);
    reader.execute_batch("COMMIT;").unwrap();
    assert_eq!(
        store.allocate("b.test").unwrap(),
        Ipv4Addr::new(198, 18, 0, 3)
    );
}
