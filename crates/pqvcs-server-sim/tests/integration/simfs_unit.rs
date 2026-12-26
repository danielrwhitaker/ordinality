use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_sim::simfs::SimFs;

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

    let seed_ptr = seed.durable_bytes_ptr(&file).expect("durable");

    let runs = SimFs::enumerate_crash_plans(&seed, |fs| {
        let mut buf = [0u8; 6];
        let _ = fs.read_at(&file, 0, &mut buf).expect("read");
        fs.sync_dir(&dir).expect("resync unchanged");
    })
    .expect("enumerate");

    assert_eq!(runs.len(), 4);
    for run in &runs {
        assert!(!run.fs().has_crash_recording_buffers());
        assert_eq!(
            run.fs().durable_bytes_ptr(&file).expect("durable in run"),
            seed_ptr
        );
        assert!(run.fs().volatile_and_durable_share_bytes(&file));
    }
}
