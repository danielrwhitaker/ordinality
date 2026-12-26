use std::sync::Arc;

use pqvcs_server_foundation::storage::{PublishMode, StorageFs, StoragePath};
use pqvcs_server_hosted::physical_disposal::PhysicalDisposalFs;
use pqvcs_server_sim::SimFs;

fn test_path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

#[test]
fn captured_enumeration_clones_clear_recording_buffers_and_share_bytes() {
    let dir = test_path("objects");
    let file = test_path("objects/shared");
    let mut seed = SimFs::new();
    seed.create_exclusive(&file, b"shared-payload")
        .expect("create");
    seed.sync_dir(&dir).expect("sync");

    let seed_bytes = seed.test_durable_bytes_arc(&file).expect("durable");
    let seed_ptr = Arc::as_ptr(&seed_bytes);

    let runs = SimFs::enumerate_crash_plans(&seed, |fs| {
        let mut buf = [0u8; 6];
        let _ = fs.read_at(&file, 0, &mut buf).expect("read");
        fs.sync_dir(&dir).expect("resync unchanged");
    })
    .expect("enumerate");

    assert_eq!(runs.len(), 4);
    for run in &runs {
        assert!(run.fs().test_recording_buffers_cleared());
        let run_durable = run
            .fs()
            .test_durable_bytes_arc(&file)
            .expect("durable in run");
        let run_volatile = run
            .fs()
            .test_volatile_bytes_arc(&file)
            .expect("volatile in run");
        assert_eq!(Arc::as_ptr(&run_durable), seed_ptr);
        assert!(Arc::ptr_eq(&run_durable, &run_volatile));
    }
}

#[test]
fn dirty_tracking_covers_create_publish_replace_unlink_and_override() {
    let dir = test_path("objects");
    let a = test_path("objects/a");
    let b = test_path("objects/b");
    let mut fs = SimFs::new();
    fs.create_exclusive(&a, b"v0").expect("create a");
    assert!(fs.test_is_dirty(&dir, &a));
    fs.sync_dir(&dir).expect("sync create");
    assert!(!fs.test_has_dirty_dir(&dir));
    let epoch_after_sync = fs.test_post_crash_state_epoch();
    fs.sync_dir(&dir).expect("redundant sync");
    assert_eq!(fs.test_post_crash_state_epoch(), epoch_after_sync);
    let r0 = fs.publish(&b, b"b0", PublishMode::NoReplace).expect("pub");
    let r1 = fs
        .publish(
            &b,
            b"b1",
            PublishMode::ReplaceExpected {
                generation: r0.generation,
                fence: r0.fence,
            },
        )
        .expect("replace b");
    assert!(fs.test_is_dirty(&dir, &b));
    assert!(fs.override_data_durable(&b, false));
    fs.sync_dir(&dir).expect("sync b unsynced");
    assert_eq!(fs.durable_file(&b).map(|f| f.data_durable), Some(false));
    assert!(fs.override_data_durable(&b, true));
    assert!(fs.test_is_dirty(&dir, &b));
    fs.sync_dir(&dir).expect("promote b data_durable");
    assert_eq!(fs.durable_file(&b).map(|f| f.data_durable), Some(true));
    let epoch_before_noop = fs.test_post_crash_state_epoch();
    assert!(fs.override_data_durable(&b, false));
    fs.sync_dir(&dir).expect("resync after false override");
    assert_eq!(fs.test_post_crash_state_epoch(), epoch_before_noop);
    fs.unlink_expected(&b, r1.generation, r1.fence)
        .expect("unlink b");
    assert!(fs.test_is_dirty(&dir, &b));
    fs.sync_dir(&dir).expect("sync unlink");
    assert!(fs.durable_file(&b).is_none());
    assert!(!fs.test_has_dirty_dir(&dir));
}

#[test]
fn dirty_tracking_crash_clears_and_clone_isolates() {
    let dir = test_path("objects");
    let a = test_path("objects/a");
    let b = test_path("objects/b");
    let mut fs = SimFs::new();
    fs.create_exclusive(&a, b"alpha").expect("create a");
    let mut cloned = fs.test_clone_without_crash_recording();
    assert!(cloned.test_is_dirty(&dir, &a));
    cloned.create_exclusive(&b, b"beta").expect("create b");
    assert!(!fs.test_is_dirty(&dir, &b));
    cloned.sync_dir(&dir).expect("sync clone");
    assert_eq!(cloned.durable_bytes(&a), Some(b"alpha".to_vec()));
    assert_eq!(cloned.durable_bytes(&b), Some(b"beta".to_vec()));
    assert!(fs.durable_file(&a).is_none());
    fs.crash();
    assert!(fs.test_dirty_is_empty());
    assert!(fs.volatile_file(&a).is_none());
}
