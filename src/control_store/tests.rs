//! The cases of `test/control-store.test.mjs`. Left to the compiler: callbacks
//! that wait, records changed after the call, getters, and odd arguments.

use super::*;
use std::fs;
use crate::control_auth::digest;

pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new() -> Self {
        // Another place may lie below a folder that others can change.
        let parent = if cfg!(unix) { PathBuf::from("/tmp") } else { std::env::temp_dir() };
        Self::below(&fs::canonicalize(parent).unwrap())
    }

    fn below(parent: &Path) -> Self {
        let path = parent.join(format!("nexus-store-{}", random_id()));
        make(&path);
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // The system clears what is left in its folder for temporary files.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make(path: &Path) {
    fs::create_dir(path).unwrap();
    mode(path, 0o700);
}

fn mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    #[cfg(not(unix))]
    let _unused = (path, mode);
}

const INSTANCE: &str = "33333333333333333333333333333333";

fn id(of: &str) -> String {
    of.repeat(32)
}

fn open_as(folder: &Path, instance: &str) -> Outcome<ControlStore> {
    ControlStore::open(folder, &id("1"), &"2".repeat(64), instance)
}

fn open_in(folder: &Path) -> Outcome<ControlStore> {
    open_as(folder, INSTANCE)
}

fn record() -> Record {
    Record {
        binding_id: id("4"),
        token_digest: digest("6".repeat(64).as_bytes()),
        binding: json!({"bindingId": id("4"), "agentId": "agent:one", "sessionId": "session:one", "runtimeId": "runtime:one",
                        "incarnation": 1, "launchGeneration": 1, "harness": "beta"}),
        native_instance: None,
        ownership_revision: 1,
        first_witness: None,
        core_epoch: 1,
        retired: false,
        target: Some(RouteTarget {
            route_suffix: "beta/v1".into(),
            upstream: Upstream::new("https://beta.example.test", "/v1").unwrap(),
        }),
    }
}

fn other() -> Record {
    let mut other = Record { binding_id: id("a"), token_digest: "b".repeat(64), ..record() };
    other.binding["bindingId"] = id("a").into();
    other
}

impl ControlStore {
    pub fn read_binding(&mut self, binding_id: &str) -> Outcome<Option<Record>> {
        self.transaction(true, |store| {
            Records { database: &store.database, epoch: 1, failed: None, maximum: 1 }.read(binding_id)
        })
    }

    fn put(&mut self, epoch: i64, record: &Record) -> Outcome<()> {
        self.run(epoch, |records| records.put(record))
    }
}

/// SQLite persists epoch, native proof and terminal tombstones across reopen
#[test]
fn routes_and_the_end_of_routes_survive() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    assert_eq!((store.read_epoch(), store.read_binding(&id("4"))), (Ok(0), Ok(None)));
    assert_eq!(store.run(1, |records| records.put(&record()).map(|()| "committed")), Ok("committed"));
    let retired = Record {
        native_instance: Some("5".repeat(64)),
        first_witness: Some(id("7")),
        ownership_revision: 2,
        core_epoch: 9,
        retired: true,
        target: None,
        ..record()
    };
    store.put(9, &retired).unwrap();
    drop(store);
    let mut store = open_as(&folder.0, &id("8")).unwrap();
    assert_eq!((store.read_epoch(), store.read_binding(&id("4"))), (Ok(9), Ok(Some(retired.clone()))));
    assert_eq!(store.run(8, |_| -> Outcome<()> { panic!("a stale epoch did something") }), Err(EPOCH_STALE));
    assert_eq!(store.put(9, &Record { retired: false, ..retired }), Err(BINDING_CONFLICT));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::symlink_metadata(folder.0.join("control.sqlite3")).unwrap().mode() & 0o777, 0o600);
    }
}

/// higher epochs remain durable after business refusal; no callback replay
#[test]
fn a_refused_operation_still_locks_out_the_older_nexus() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let mut calls = 0;
    let refused = store.run(12, |records| {
        calls += 1;
        records.put(&Record { core_epoch: 12, ..record() })?;
        Err::<(), _>(BINDING_CONFLICT)
    });
    assert_eq!((refused, calls), (Err(BINDING_CONFLICT), 1));
    assert_eq!((store.read_epoch(), store.read_binding(&id("4"))), (Ok(12), Ok(None)));
    assert_eq!(store.run(11, |_| Ok(())), Err(EPOCH_STALE));
    drop(store);
    let mut store = open_in(&folder.0).unwrap();
    assert_eq!((store.read_epoch(), store.read_binding(&id("4"))), (Ok(12), Ok(None)));
}

/// callback exceptions roll back all writes and expose only closed refusal codes
#[test]
fn a_failed_operation_leaves_nothing_and_the_next_works() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let record = Record { core_epoch: 2, ..record() };
    let refused = store.run(2, |records| records.put(&record).and(Err::<(), _>(UNAVAILABLE)));
    assert_eq!(refused, Err(UNAVAILABLE));
    assert_eq!((store.read_epoch(), store.read_binding(&id("4"))), (Ok(2), Ok(None)));
    assert_eq!(store.run(2, |records| records.put(&record).map(|()| 42)), Ok(42));
}

/// a caught tx refusal still aborts all writes
#[test]
fn a_refused_write_cannot_be_ignored() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    store.maximum = 1;
    let refused = store.run(1, |records| {
        records.put(&record())?;
        assert_eq!(records.put(&other()), Err(CAPACITY));
        Ok(())
    });
    assert_eq!(refused, Err(CAPACITY));
    assert_eq!(store.read_binding(&id("4")), Ok(None));
}

/// every new open fences old owners, including a repeated public instance ID;
/// a separate process does the same, as it opens the same file the same way
#[test]
fn the_last_one_to_open_owns_the_database() {
    let folder = Folder::new();
    let mut first = open_in(&folder.0).unwrap();
    first.put(3, &Record { core_epoch: 3, ..record() }).unwrap();
    let mut second = open_in(&folder.0).unwrap();
    assert_eq!(second.read_epoch(), Ok(3));
    assert_eq!(first.read_epoch(), Err(INSTANCE_CHANGED));
    assert_eq!(first.read_binding(&id("4")), Err(INSTANCE_CHANGED));
    assert_eq!(first.run(4, |_| -> Outcome<()> { panic!("a former owner did something") }), Err(INSTANCE_CHANGED));
    second.put(4, &Record { core_epoch: 4, ownership_revision: 2, ..record() }).unwrap();
    drop(first);
    assert_eq!(second.read_epoch(), Ok(4));
}

/// an open under a different grant or manifest refuses without stealing ownership
#[test]
fn another_grant_does_not_take_over() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let grant = ControlStore::open(&folder.0, &id("a"), &"2".repeat(64), INSTANCE);
    assert_eq!(grant.err(), Some(GRANT_UNKNOWN));
    assert!(store.read_epoch().is_ok());
    let manifest = ControlStore::open(&folder.0, &id("1"), &"b".repeat(64), INSTANCE);
    assert_eq!(manifest.err(), Some(MANIFEST_CHANGED));
    assert!(store.read_epoch().is_ok());
}

/// capacity includes retired authority and never evicts tombstones
#[test]
fn ended_routes_count_and_are_never_forgotten() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    store.maximum = 1;
    store.put(1, &Record { retired: true, ..record() }).unwrap();
    let another = Record { core_epoch: 2, ..other() };
    assert_eq!(store.put(2, &another), Err(CAPACITY));
    assert_eq!((store.read_epoch(), store.read_binding(&id("a"))), (Ok(2), Ok(None)));
    assert!(store.read_binding(&id("4")).unwrap().unwrap().retired);
    drop(store);
    let mut store = open_in(&folder.0).unwrap();
    store.maximum = 1;
    assert_eq!(store.put(2, &another), Err(CAPACITY));
    store.put(2, &Record { retired: true, core_epoch: 2, ownership_revision: 2, ..record() }).unwrap();
}

/// token digest and stable binding cannot change, and tokens cannot be reused
#[test]
fn a_route_keeps_its_token_and_its_owner() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    store.put(1, &record()).unwrap();
    let mut changed = vec![Record { token_digest: "a".repeat(64), ..record() }];
    for (name, value) in [
        ("agentId", json!("other")), ("sessionId", json!("other")), ("runtimeId", json!("other")),
        ("incarnation", json!(2)), ("launchGeneration", json!(2)), ("harness", json!("alpha")),
    ] {
        let mut record = record();
        record.binding[name] = value;
        changed.push(record);
    }
    changed.push(Record { token_digest: record().token_digest, ..other() });
    for record in changed {
        assert_eq!(store.put(1, &record), Err(BINDING_CONFLICT), "{record:?}");
    }
    assert_eq!(store.read_binding(&id("4")), Ok(Some(record())));
}

/// native identity and ownership counters cannot regress
#[test]
fn proven_facts_do_not_go_back() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let original = Record { native_instance: Some("5".repeat(64)), ownership_revision: 5, core_epoch: 3, ..record() };
    store.put(3, &original).unwrap();
    for changed in [
        Record { native_instance: None, ..original.clone() },
        Record { native_instance: Some("a".repeat(64)), ..original.clone() },
        Record { ownership_revision: 4, ..original.clone() },
        Record { core_epoch: 2, ..original.clone() },
        Record { core_epoch: 4, ..original.clone() },
    ] {
        assert_eq!(store.put(3, &changed), Err(BINDING_CONFLICT));
    }
    assert_eq!(store.read_binding(&id("4")), Ok(Some(original)));
}

/// the first acknowledged witness is permanent through rebind and retirement
#[test]
fn the_first_confirmation_stays() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let native = Record { native_instance: Some("5".repeat(64)), ..record() };
    store.put(1, &native).unwrap();
    let confirmed = Record { first_witness: Some(id("7")), ..native };
    store.put(1, &confirmed).unwrap();
    let later = Record { core_epoch: 2, ownership_revision: 2, ..confirmed };
    for witness in [None, Some(id("a"))] {
        assert_eq!(store.put(2, &Record { first_witness: witness, ..later.clone() }), Err(BINDING_CONFLICT));
    }
    store.put(2, &Record { retired: true, ..later }).unwrap();
    drop(store);
    let kept = open_in(&folder.0).unwrap().read_binding(&id("4")).unwrap().unwrap();
    assert_eq!(kept.first_witness, Some(id("7")));
}

/// record validation uses the exact binding schema and rejects extra secrets.
/// Extra fields beside the binding cannot exist here at all.
#[test]
fn only_exact_bindings_are_stored() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let mut bad = vec![
        Record { token_digest: record().token_digest.to_uppercase(), ..record() },
        Record { binding_id: id("a"), ..record() },
        Record { ownership_revision: 0, ..record() },
        Record { ownership_revision: 9_007_199_254_740_992, ..record() },
        Record { native_instance: Some("a".into()), ..record() },
        Record { first_witness: Some("a".into()), ..record() },
        Record { core_epoch: 0, ..record() },
    ];
    for (name, value) in [
        ("agentId", json!("has spaces")), ("providerCredentials", json!("no")), ("incarnation", json!(0)),
        ("launchGeneration", json!(1.1)), ("harness", json!("has spaces")),
    ] {
        let mut record = record();
        record.binding[name] = value;
        bad.push(record);
    }
    for record in bad {
        assert_eq!(store.put(1, &record), Err(PROTOCOL_INVALID), "{record:?}");
    }
    assert_eq!(store.read_binding(&id("4")), Ok(None));
}

/// canonical binding JSON, copied records, and only digests reach durable storage
#[test]
fn the_file_holds_sorted_bindings_and_no_token() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let mut original = record();
    let reversed: Vec<_> = original.binding.as_object().unwrap().clone().into_iter().collect();
    original.binding = Value::Object(reversed.into_iter().rev().collect());
    store.put(1, &original).unwrap();
    drop(store);
    let database = Connection::open(folder.0.join("control.sqlite3")).unwrap();
    let (binding, token): (String, String) = database
        .query_row("SELECT binding_json, token_digest FROM control_bindings", [], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap();
    let keys: Vec<String> = serde_json::from_str::<Value>(&binding).unwrap().as_object().unwrap().keys().cloned().collect();
    assert!(keys.is_sorted(), "{keys:?}");
    assert_eq!(token, record().token_digest);
    assert!(!binding.contains(&"6".repeat(64)));
}

/// busy SQLite refuses immediately and never executes or retries the callback
#[test]
fn a_locked_database_is_not_waited_for() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    let locker = Connection::open(folder.0.join("control.sqlite3")).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(store.run(7, |_| -> Outcome<()> { panic!("ran without the lock") }), Err(UNAVAILABLE));
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    assert_eq!(store.read_epoch(), Err(UNAVAILABLE));
    assert_eq!(open_in(&folder.0).unwrap().read_epoch(), Ok(0));
}

/// invalid public arguments and use after close yield only protocol refusals
#[test]
fn impossible_epochs_and_ids_are_refused() {
    let folder = Folder::new();
    let mut store = open_in(&folder.0).unwrap();
    for epoch in [0, -1] {
        assert_eq!(store.run(epoch, |_| -> Outcome<()> { panic!("ran") }), Err(PROTOCOL_INVALID));
    }
    assert_eq!(store.read_binding("not-an-id"), Err(PROTOCOL_INVALID));
    assert!(open_in(Path::new(".")).is_err());
}

#[cfg(unix)]
mod files {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    fn refused(folder: &Path) {
        assert_eq!(open_in(folder).err(), Some(UNAVAILABLE), "{}", folder.display());
    }

    fn must_not_run(store: &mut ControlStore) {
        assert_eq!(store.run(1, |_| -> Outcome<()> { panic!("ran on unsafe files") }), Err(UNAVAILABLE));
    }

    /// a symlink database or sidecar refuses before touching its target
    #[test]
    fn links_in_place_of_the_database_are_not_followed() {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let folder = Folder::new();
            let target = folder.0.join("target");
            fs::write(&target, "target must remain unchanged").unwrap();
            mode(&target, 0o600);
            symlink(&target, folder.0.join(format!("control.sqlite3{suffix}"))).unwrap();
            refused(&folder.0);
            assert_eq!(fs::read_to_string(&target).unwrap(), "target must remain unchanged");
        }
    }

    /// symlink directory roots and ancestors refuse
    #[test]
    fn links_on_the_way_are_not_followed() {
        let folder = Folder::new();
        let (actual, link) = (folder.0.join("actual"), folder.0.join("link"));
        make(&actual);
        make(&actual.join("child"));
        symlink(&actual, &link).unwrap();
        refused(&link);
        refused(&link.join("child"));
    }

    /// a non-sticky writable ancestor refuses without touching its database
    /// target; one that is changed after the open fences the live handle
    #[test]
    fn a_folder_others_can_change_is_not_trusted() {
        let folder = Folder::new();
        let shared = folder.0.join("parent");
        let directory = shared.join("root");
        make(&shared);
        make(&directory);
        let target = directory.join("control.sqlite3");
        fs::write(&target, "existing target must remain unchanged").unwrap();
        mode(&target, 0o600);
        for bits in [0o777, 0o770] {
            mode(&shared, bits);
            refused(&directory);
            assert_eq!(fs::read_to_string(&target).unwrap(), "existing target must remain unchanged");
        }
        mode(&shared, 0o700);
        fs::remove_file(&target).unwrap();
        let mut store = open_in(&directory).unwrap();
        mode(&shared, 0o777);
        must_not_run(&mut store);
        mode(&shared, 0o700);
        assert_eq!(store.read_epoch(), Err(UNAVAILABLE));
    }

    /// owned private descendants under a shared sticky ancestor work normally;
    /// a private root directly under the real sticky /tmp qualifies
    #[test]
    fn a_shared_folder_for_temporary_files_is_fine() {
        let folder = Folder::new();
        let shared = folder.0.join("sticky");
        make(&shared);
        mode(&shared, 0o1777);
        let directory = shared.join("root");
        make(&directory);
        let mut store = open_in(&directory).unwrap();
        store.put(1, &record()).unwrap();
        assert_eq!(store.read_binding(&id("4")), Ok(Some(record())));
        drop(store);
        assert_eq!(open_in(&directory).unwrap().read_epoch(), Ok(1));
        if fs::symlink_metadata("/tmp").is_ok_and(|stat| stat.is_dir() && stat.mode() & 0o1777 == 0o1777) {
            let folder = Folder::below(Path::new("/tmp"));
            open_in(&folder.0).unwrap().put(1, &record()).unwrap();
        }
    }

    /// nonregular, hardlinked and nonprivate database paths refuse; public
    /// directory permissions refuse before database creation
    #[test]
    fn only_a_private_plain_file_is_a_database() {
        for kind in ["directory", "hardlink", "permissions"] {
            let folder = Folder::new();
            let file = folder.0.join("control.sqlite3");
            if kind == "directory" {
                make(&file);
            } else {
                fs::write(&file, "").unwrap();
                mode(&file, if kind == "permissions" { 0o640 } else { 0o600 });
                if kind == "hardlink" {
                    fs::hard_link(&file, folder.0.join("other")).unwrap();
                }
            }
            refused(&folder.0);
        }
        let folder = Folder::new();
        mode(&folder.0, 0o750);
        refused(&folder.0);
        assert!(!folder.0.join("control.sqlite3").exists());
    }

    /// database inode replacement permanently fences an open handle; directory
    /// identity replacement refuses even with private replacement files
    #[test]
    fn a_replaced_file_or_folder_ends_the_store_for_good() {
        let folder = Folder::new();
        let (file, old) = (folder.0.join("control.sqlite3"), folder.0.join("control.sqlite3.old"));
        let mut store = open_in(&folder.0).unwrap();
        store.put(2, &Record { core_epoch: 2, ..record() }).unwrap();
        fs::rename(&file, &old).unwrap();
        fs::copy(&old, &file).unwrap();
        mode(&file, 0o600);
        assert_eq!(store.read_epoch(), Err(UNAVAILABLE));
        fs::remove_file(&file).unwrap();
        fs::rename(&old, &file).unwrap();
        must_not_run(&mut store);

        let folder = Folder::new();
        let mut store = open_in(&folder.0).unwrap();
        let moved = Folder(folder.0.with_extension("old"));
        fs::rename(&folder.0, &moved.0).unwrap();
        make(&folder.0);
        fs::copy(moved.0.join("control.sqlite3"), folder.0.join("control.sqlite3")).unwrap();
        mode(&folder.0.join("control.sqlite3"), 0o600);
        assert_eq!(store.read_epoch(), Err(UNAVAILABLE));
    }

    /// permission changes and newly unsafe sidecars refuse before callbacks
    #[test]
    fn changed_rights_end_the_store() {
        for target in ["", "control.sqlite3", "control.sqlite3-journal"] {
            let folder = Folder::new();
            let mut store = open_in(&folder.0).unwrap();
            let path = folder.0.join(target);
            if !path.exists() {
                fs::write(&path, "").unwrap();
            }
            mode(&path, if target.is_empty() { 0o755 } else { 0o644 });
            must_not_run(&mut store);
            assert_eq!(store.read_epoch(), Err(UNAVAILABLE));
            mode(&folder.0, 0o700);
        }
    }

    /// identity is rechecked before commit and callback writes roll back
    #[test]
    fn rights_that_change_during_a_write_undo_it() {
        let folder = Folder::new();
        let file = folder.0.join("control.sqlite3");
        let mut store = open_in(&folder.0).unwrap();
        let refused = store.run(4, |records| {
            records.put(&Record { core_epoch: 4, ..record() })?;
            mode(&file, 0o640);
            Ok(())
        });
        assert_eq!(refused, Err(UNAVAILABLE));
        mode(&file, 0o600);
        drop(store);
        let mut store = open_in(&folder.0).unwrap();
        assert_eq!((store.read_epoch(), store.read_binding(&id("4"))), (Ok(4), Ok(None)));
    }
}
