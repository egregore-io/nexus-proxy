//! The routes that survive a restart of the proxy, in the same
//! `control.sqlite3` the JavaScript version writes. Only digests of route
//! tokens are stored, never a token.

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
#[cfg(test)]
use std::fs;
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};

use crate::config::Upstream;
use crate::control_auth::random_id;
use crate::private_files::{
    check_optional_private_file, check_private_directory, check_private_file, file_identity, open, path_identity,
};
use crate::protocol::{is_digest, is_opaque_id, is_route_suffix, validate_request};
use crate::refusal::*;

const MAX_BINDINGS: i64 = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteTarget {
    pub route_suffix: String,
    pub upstream: Upstream,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub binding_id: String,
    pub token_digest: String,
    pub binding: Value,
    pub native_instance: Option<String>,
    pub ownership_revision: i64,
    pub first_witness: Option<String>,
    pub core_epoch: i64,
    pub retired: bool,
    pub target: Option<RouteTarget>,
}

impl Record {
    fn check(&self) -> Outcome<()> {
        // The digest stands where the token would be; both have the same shape.
        validate_request(
            "rebind",
            &json!({
                "binding": self.binding, "routeToken": self.token_digest,
                "nativeInstanceDigest": self.native_instance.clone().unwrap_or_else(|| "0".repeat(64)),
                "priorCoreEpoch": self.core_epoch, "ownershipRevision": self.ownership_revision,
                "leaseExpiresAtMs": 0, "firstRequestWitnessId": self.first_witness,
            }),
        )?;
        if let Some(target) = &self.target
            && (!is_route_suffix(&target.route_suffix)
                || Upstream::new(&target.upstream.origin, &target.upstream.base_path).is_none())
        {
            return Err(PROTOCOL_INVALID);
        }
        if self.binding["bindingId"] == self.binding_id.as_str() { Ok(()) } else { Err(PROTOCOL_INVALID) }
    }

    /// Sorted keys, so that the same binding is always the same text.
    fn binding_text(&self) -> String {
        let sorted: std::collections::BTreeMap<_, _> = self.binding.as_object().into_iter().flatten().collect();
        serde_json::to_string(&sorted).expect("a JSON object can be written")
    }
}

/// The folder and database this process opened, to notice when one is replaced.
struct Files {
    directory: PathBuf,
    database: PathBuf,
    directory_identity: (u64, u64),
    opened: File,
}

impl Files {
    fn check_directory(directory: &Path) -> Outcome<Metadata> {
        let stat = check_private_directory(directory)?;
        for suffix in ["-journal", "-wal", "-shm"] {
            check_optional_private_file(&directory.join(format!("control.sqlite3{suffix}")))?;
        }
        Ok(stat)
    }

    fn open(directory: &Path) -> Outcome<Self> {
        Self::check_directory(directory)?;
        let directory_identity = path_identity(directory)?;
        let database = directory.join("control.sqlite3");
        let opened = match open(&database, true, true) {
            Ok(file) => {
                file.sync_all().map_err(|_| UNAVAILABLE)?;
                #[cfg(unix)]
                File::open(directory).and_then(|d| d.sync_all()).map_err(|_| UNAVAILABLE)?;
                file
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                open(&database, true, false).map_err(|_| UNAVAILABLE)?
            }
            Err(_) => return Err(UNAVAILABLE),
        };
        let files = Self { directory: directory.into(), database, directory_identity, opened };
        files.check()?;
        Ok(files)
    }

    fn check(&self) -> Outcome<()> {
        Self::check_directory(&self.directory)?;
        let same = path_identity(&self.directory)? == self.directory_identity
            && check_private_file(&self.database)
            && path_identity(&self.database)? == file_identity(&self.opened)?;
        if same { Ok(()) } else { Err(UNAVAILABLE) }
    }
}

pub struct ControlStore {
    database: Connection,
    files: Files,
    grant_id: String,
    manifest_digest: String,
    instance_id: String,
    /// Proves that no other process has taken over the database.
    claim: String,
    broken: Option<Refusal>,
    maximum: i64,
}

impl From<rusqlite::Error> for Refusal {
    fn from(_: rusqlite::Error) -> Self {
        UNAVAILABLE
    }
}

const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS control_metadata (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      format INTEGER NOT NULL CHECK (format = 1),
      grant_id TEXT NOT NULL, manifest_digest TEXT NOT NULL,
      instance_id TEXT NOT NULL, owner_claim TEXT NOT NULL,
      highest_epoch INTEGER NOT NULL CHECK (highest_epoch >= 0)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS control_bindings (
      binding_id TEXT PRIMARY KEY, token_digest TEXT NOT NULL UNIQUE,
      binding_json TEXT NOT NULL, native_instance_digest TEXT,
      ownership_revision INTEGER NOT NULL CHECK (ownership_revision >= 1),
      first_request_witness_id TEXT,
      core_epoch INTEGER NOT NULL CHECK (core_epoch >= 1),
      retired INTEGER NOT NULL CHECK (retired IN (0, 1))
    ) STRICT;
    CREATE TABLE IF NOT EXISTS route_targets (
      binding_id TEXT PRIMARY KEY,
      route_suffix TEXT NOT NULL,
      upstream_origin TEXT NOT NULL,
      upstream_base_path TEXT NOT NULL
    ) STRICT;";

impl ControlStore {
    pub fn open(directory: &Path, grant_id: &str, manifest_digest: &str, instance_id: &str) -> Outcome<Self> {
        let files = Files::open(directory)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let database = Connection::open_with_flags(&files.database, flags)?;
        files.check()?;
        database.execute_batch(
            "PRAGMA busy_timeout = 0; PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;",
        )?;
        let journal: String = database.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        let synchronous: i64 = database.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
        if journal != "wal" || synchronous != 2 {
            return Err(UNAVAILABLE);
        }
        let mut store = Self {
            database,
            files,
            grant_id: grant_id.into(),
            manifest_digest: manifest_digest.into(),
            instance_id: instance_id.into(),
            claim: random_id() + &random_id(),
            broken: None,
            maximum: MAX_BINDINGS,
        };
        store.transaction(false, |store| store.take_ownership())?;
        Ok(store)
    }

    fn take_ownership(&mut self) -> Outcome<()> {
        let tables: i64 = self.database.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN ('control_metadata', 'control_bindings')",
            [],
            |row| row.get(0),
        )?;
        if tables == 1 {
            return Err(UNAVAILABLE);
        }
        self.database.execute_batch(TABLES)?;
        if tables == 0 {
            self.database.execute(
                "INSERT INTO control_metadata VALUES (1, 1, ?, ?, ?, ?, 0)",
                params![self.grant_id, self.manifest_digest, self.instance_id, self.claim],
            )?;
            return Ok(());
        }
        let (grant, manifest): (String, String) = self.database.query_row(
            "SELECT grant_id, manifest_digest FROM control_metadata WHERE singleton = 1 AND format = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if grant != self.grant_id {
            return Err(GRANT_UNKNOWN);
        }
        if manifest != self.manifest_digest {
            return Err(MANIFEST_CHANGED);
        }
        self.database.execute(
            "UPDATE control_metadata SET instance_id = ?, owner_claim = ? WHERE singleton = 1",
            params![self.instance_id, self.claim],
        )?;
        Ok(())
    }

    /// The highest epoch, if this process still owns the database.
    fn current_epoch(&self) -> Outcome<i64> {
        self.files.check()?;
        let (grant, manifest, instance, claim, epoch): (String, String, String, String, i64) = self.database.query_row(
            "SELECT grant_id, manifest_digest, instance_id, owner_claim, highest_epoch
             FROM control_metadata WHERE singleton = 1 AND format = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )?;
        if grant != self.grant_id || manifest != self.manifest_digest || epoch < 0 {
            return Err(UNAVAILABLE);
        }
        if instance != self.instance_id || claim != self.claim { Err(INSTANCE_CHANGED) } else { Ok(epoch) }
    }

    fn transaction<T>(&mut self, owned: bool, work: impl FnOnce(&mut Self) -> Outcome<T>) -> Outcome<T> {
        if let Some(broken) = self.broken {
            return Err(broken);
        }
        let result = (|| {
            self.files.check()?;
            self.database.execute_batch("BEGIN IMMEDIATE")?;
            if owned {
                self.current_epoch()?;
            }
            let result = work(self)?;
            if owned {
                self.current_epoch()?;
            }
            self.database.execute_batch("COMMIT")?;
            self.files.check()?;
            Ok(result)
        })();
        result.map_err(|mut refusal| {
            if !self.database.is_autocommit() && self.database.execute_batch("ROLLBACK").is_err() {
                refusal = UNAVAILABLE;
            }
            // A replaced file or a lost database does not heal by itself.
            if refusal == UNAVAILABLE || refusal == INSTANCE_CHANGED {
                self.broken = Some(refusal);
            }
            refusal
        })
    }

    pub fn read_epoch(&mut self) -> Outcome<i64> {
        self.transaction(true, |store| store.current_epoch())
    }

    /// Run `work` for a proven epoch. The epoch is recorded first, so that an
    /// older Nexus stays locked out even when `work` refuses.
    ///
    /// A refusal of `work` itself is returned inside, one of the database outside.
    pub fn run<T>(&mut self, epoch: i64, work: impl FnOnce(&mut Records) -> Outcome<T>) -> Outcome<T> {
        if epoch < 1 {
            return Err(PROTOCOL_INVALID);
        }
        self.transaction(true, |store| {
            let highest = store.current_epoch()?;
            if epoch < highest {
                return Err(EPOCH_STALE);
            }
            if epoch > highest {
                store
                    .database
                    .execute("UPDATE control_metadata SET highest_epoch = ? WHERE singleton = 1", params![epoch])?;
            }
            Ok(())
        })?;
        let mut business = None;
        let result = self.transaction(true, |store| {
            let mut records = Records { database: &store.database, epoch, failed: None, maximum: store.maximum };
            let result = work(&mut records);
            match (records.failed, result) {
                (Some(failed), _) => Err(failed),
                (None, Ok(value)) => Ok(value),
                (None, Err(refusal)) => {
                    business = Some(refusal);
                    // Any code that does not mark the database as broken.
                    Err(BINDING_CONFLICT)
                }
            }
        });
        match business {
            Some(refusal) if self.broken.is_none() => Err(refusal),
            _ => result,
        }
    }
}

/// The routes inside one transaction. After a failed call nothing is written.
pub struct Records<'a> {
    database: &'a Connection,
    epoch: i64,
    failed: Option<Refusal>,
    maximum: i64,
}

impl Records<'_> {
    fn step<T>(&mut self, step: impl FnOnce(&Self) -> Outcome<T>) -> Outcome<T> {
        if let Some(failed) = self.failed {
            return Err(failed);
        }
        step(self).inspect_err(|refusal| self.failed = Some(*refusal))
    }

    pub fn get(&mut self, binding_id: &str) -> Outcome<Option<Record>> {
        self.step(|records| records.read(binding_id))
    }

    fn read(&self, binding_id: &str) -> Outcome<Option<Record>> {
        if !is_opaque_id(binding_id) {
            return Err(PROTOCOL_INVALID);
        }
        let row = self
            .database
            .query_row(
                "SELECT b.binding_id, b.token_digest, b.binding_json, b.native_instance_digest,
                        b.ownership_revision, b.first_request_witness_id, b.core_epoch, b.retired,
                        t.route_suffix, t.upstream_origin, t.upstream_base_path
                 FROM control_bindings b
                 LEFT JOIN route_targets t ON t.binding_id = b.binding_id
                 WHERE b.binding_id = ?",
                params![binding_id],
                |row| {
                    let suffix: Option<String> = row.get(8)?;
                    let origin: Option<String> = row.get(9)?;
                    let base_path: Option<String> = row.get(10)?;
                    let target = match (suffix, origin, base_path) {
                        (Some(route_suffix), Some(origin), Some(base_path)) => {
                            Some(RouteTarget { route_suffix, upstream: Upstream { origin, base_path } })
                        }
                        _ => None,
                    };
                    Ok(Record {
                        binding_id: row.get(0)?,
                        token_digest: row.get(1)?,
                        binding: serde_json::from_str(&row.get::<_, String>(2)?).unwrap_or(Value::Null),
                        native_instance: row.get(3)?,
                        ownership_revision: row.get(4)?,
                        first_witness: row.get(5)?,
                        core_epoch: row.get(6)?,
                        retired: row.get(7)?,
                        target,
                    })
                },
            )
            .optional()?;
        match row {
            Some(record) if record.check().is_err() => Err(UNAVAILABLE),
            row => Ok(row),
        }
    }

    pub fn put(&mut self, next: &Record) -> Outcome<()> {
        self.step(|records| records.write(next))
    }

    fn write(&self, next: &Record) -> Outcome<()> {
        next.check()?;
        if !is_digest(&next.token_digest) {
            return Err(PROTOCOL_INVALID);
        }
        if next.core_epoch != self.epoch {
            return Err(BINDING_CONFLICT);
        }
        let prior = self.read(&next.binding_id)?;
        let binding = next.binding_text();
        if let Some(prior) = &prior
            && (prior.token_digest != next.token_digest
                || prior.binding_text() != binding
                || prior.retired && !next.retired
                || prior.native_instance.is_some() && prior.native_instance != next.native_instance
                || prior.first_witness.is_some() && prior.first_witness != next.first_witness
                || next.ownership_revision < prior.ownership_revision
                || next.core_epoch < prior.core_epoch)
        {
            return Err(BINDING_CONFLICT);
        }
        let token_owner: Option<String> = self
            .database
            .query_row(
                "SELECT binding_id FROM control_bindings WHERE token_digest = ?",
                params![next.token_digest],
                |row| row.get(0),
            )
            .optional()?;
        if token_owner.is_some_and(|owner| owner != next.binding_id) {
            return Err(BINDING_CONFLICT);
        }
        if prior.is_none() {
            let count: i64 =
                self.database.query_row("SELECT count(*) FROM control_bindings", [], |row| row.get(0))?;
            if count >= self.maximum {
                return Err(CAPACITY);
            }
        }
        self.database.execute(
            "INSERT INTO control_bindings
               (binding_id, token_digest, binding_json, native_instance_digest, ownership_revision,
                first_request_witness_id, core_epoch, retired)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(binding_id) DO UPDATE SET
               native_instance_digest = excluded.native_instance_digest,
               ownership_revision = excluded.ownership_revision,
               first_request_witness_id = excluded.first_request_witness_id,
               core_epoch = excluded.core_epoch, retired = excluded.retired",
            params![
                next.binding_id,
                next.token_digest,
                binding,
                next.native_instance,
                next.ownership_revision,
                next.first_witness,
                next.core_epoch,
                next.retired,
            ],
        )?;
        if let Some(target) = &next.target {
            self.database.execute(
                "INSERT INTO route_targets (binding_id, route_suffix, upstream_origin, upstream_base_path)
                 VALUES (?, ?, ?, ?)
                 ON CONFLICT(binding_id) DO UPDATE SET
                   route_suffix = excluded.route_suffix,
                   upstream_origin = excluded.upstream_origin,
                   upstream_base_path = excluded.upstream_base_path",
                params![
                    next.binding_id,
                    target.route_suffix,
                    target.upstream.origin,
                    target.upstream.base_path,
                ],
            )?;
        }
        if next.retired {
            self.database.execute("DELETE FROM route_targets WHERE binding_id = ?", params![next.binding_id])?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub mod tests;
