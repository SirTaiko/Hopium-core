//! IPv4 assignments are append-only. A pool is either a source of native
//! mappings or quarantined legacy space of uncertain history. Only one native
//! range issues new addresses at a time.
#[cfg(feature = "fakeip")]
mod storage;
use crate::config::ConfigError;
use ipnet::Ipv4Net;
#[cfg(feature = "fakeip")]
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
#[cfg(feature = "fakeip")]
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// Previously issued addresses and disjoint reserve ranges for a persistent pool.
#[derive(Clone, PartialEq, Default)]
pub struct Migration {
    pub legacy_inet4_ranges: Vec<Ipv4Net>,
    pub reserve_inet4_ranges: Vec<Ipv4Net>,
    pub rotate_from: Option<Ipv4Net>,
}
impl Migration {
    pub(crate) fn validate(&mut self, active: Ipv4Net, path: &str) -> Result<(), ConfigError> {
        crate::config::check_count(
            format!("{path}/migration/reserve_inet4_ranges"),
            self.reserve_inet4_ranges.len(),
            64,
        )?;
        crate::config::check_count(
            format!("{path}/migration/legacy_inet4_ranges"),
            self.legacy_inet4_ranges.len(),
            256,
        )?;
        let mut issuing = vec![active];
        for (i, pool) in self.reserve_inet4_ranges.iter().enumerate() {
            if pool.network() != pool.addr()
                || !(8..=30).contains(&pool.prefix_len())
                || issuing
                    .iter()
                    .chain(&self.legacy_inet4_ranges)
                    .any(|p| overlaps(*pool, *p))
                || self.rotate_from.is_some_and(|p| overlaps(p, *pool))
            {
                return Err(ConfigError {
                    path: format!("{path}/migration/reserve_inet4_ranges/{i}"),
                    message: "reserve must be an aligned /8 through /30 disjoint from all other pools",
                });
            }
            issuing.push(*pool);
        }
        for (i, prefix) in self.legacy_inet4_ranges.iter().enumerate() {
            if prefix.addr() != prefix.network() || overlaps(active, *prefix) {
                return Err(ConfigError {
                    path: format!("{path}/migration/legacy_inet4_ranges/{i}"),
                    message: "legacy range must be aligned and disjoint from the issuing pool",
                });
            }
        }
        if self
            .rotate_from
            .is_some_and(|p| p.addr() != p.network() || overlaps(p, active))
        {
            return Err(ConfigError {
                path: format!("{path}/migration/rotate_from"),
                message: "previous native pool must be aligned and disjoint from the issuing pool",
            });
        }
        self.legacy_inet4_ranges.sort_unstable();
        self.legacy_inet4_ranges.dedup();
        Ok(())
    }
}
fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}
#[cfg(feature = "fakeip")]
fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
#[cfg(feature = "fakeip")]
fn sql(_: rusqlite::Error) -> io::Error {
    io::Error::other("FakeIP database operation failed")
}

#[cfg(feature = "fakeip")]
pub(super) struct FakeIp {
    db: Mutex<Connection>,
    marker: PathBuf,
    pool: Ipv4Net,
    policy: i64,
    gate: Arc<tokio::sync::Semaphore>,
}
#[cfg(feature = "fakeip")]
impl FakeIp {
    pub fn open(path: &Path, pool: Ipv4Net, migration: &Migration) -> io::Result<Self> {
        let (db, marker, policy) = storage::open(path, pool, migration)?;
        Ok(Self {
            db: Mutex::new(db),
            marker,
            pool,
            policy,
            gate: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Queue callers on Tokio before entering blocking SQLite/filesystem I/O.
    /// A cancelled waiter never consumes a blocking thread.
    pub async fn on_worker<R: Send + 'static>(
        self: &Arc<Self>,
        op: impl FnOnce(&Self) -> io::Result<R> + Send + 'static,
    ) -> io::Result<R> {
        let slot = self
            .gate
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            op(&store)
        })
        .await
        .map_err(io::Error::other)?
    }
    pub fn allocate(&self, name: &str) -> io::Result<Ipv4Addr> {
        let mut db = self.db.lock().unwrap();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        let (active, policy, owner) = storage::checked_state(&tx, &self.marker)?;
        let first = u32::from(self.pool.network());
        if active != first || policy != self.policy {
            return Err(bad("this FakeIP generation is retired"));
        }
        let stored: Option<u32> = tx
            .query_row(
                "SELECT b.address FROM issue_chain c JOIN bindings b ON b.pool=c.pool WHERE c.root=?1 AND b.name=?2",
                params![first, name],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        if let Some(ip) = stored {
            return Ok(ip.into());
        }
        // A reserve becomes the issuing range exactly when all earlier ranges
        // are full. No address or existing domain is moved at that boundary.
        let capacity:Option<(u32,u32)>=tx.query_row(
            "SELECT n.first,n.next FROM issue_chain c JOIN native_pool n ON n.first=c.pool WHERE c.root=?1 AND n.next<n.last ORDER BY c.ordinal LIMIT 1",[first],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
        let (issuing, next) = capacity.ok_or_else(|| {
            io::Error::other(
                "all configured FakeIP ranges exhausted; reserve a fresh disjoint range",
            )
        })?;
        if next < issuing + 2 {
            return Err(bad("invalid FakeIP high-water mark"));
        }
        tx.execute(
            "INSERT INTO bindings(address,pool,name) VALUES(?1,?2,?3)",
            params![next, issuing, name],
        )
        .map_err(sql)?;
        tx.execute(
            "UPDATE native_pool SET next=?1 WHERE first=?2",
            params![next + 1, issuing],
        )
        .map_err(sql)?;
        storage::commit(tx, &self.marker, owner)?;
        Ok(next.into())
    }
    pub fn reverse(&self, ip: IpAddr) -> io::Result<Option<String>> {
        let IpAddr::V4(ip) = ip.to_canonical() else {
            return Ok(None);
        };
        let n = u32::from(ip);
        let mut db = self.db.lock().unwrap();
        let read = db.transaction().map_err(sql)?;
        let snapshot = if storage::checked_state(&read, &self.marker).is_ok() {
            read
        } else {
            // A concurrent writer publishes its checkpoint immediately before
            // SQLite commit. Retry under a writer reservation to distinguish this
            // short window from an actual rollback or missing checkpoint.
            drop(read);
            let stable = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql)?;
            storage::checked_state(&stable, &self.marker)?;
            stable
        };
        let (blocked, native, name): (bool, bool, Option<String>) = snapshot
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM quarantine WHERE first<=?1 AND last>=?1),
             EXISTS(SELECT 1 FROM native_pool WHERE first<=?1 AND last>=?1),
             (SELECT name FROM bindings WHERE address=?1)",
                [n],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(sql)?;
        if blocked {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "retired legacy FakeIP range",
            ));
        }
        if !native {
            return Ok(None);
        }
        name.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "unknown address in a native FakeIP pool",
            )
        })
        .map(Some)
    }
}

#[cfg(test)]
#[cfg(feature = "fakeip")]
mod tests;
