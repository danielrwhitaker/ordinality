use super::*;

#[test]
fn repeating_a_rescue_for_the_same_tree_reuses_its_operation() {
    let mut f = setup();
    write(&f, "a.txt", b"tracked");
    assert!(snap(&mut f));
    let state = WcState::load(&f.repo).unwrap();
    let from = current_tree(&f);
    let parent = rescue_parent(&f.repo, &f.idx).unwrap();
    let entry = file(&f, b"local bytes");
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        state,
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        true,
        None,
    )
    .unwrap();
    let items = vec![(b"a.txt".to_vec(), entry)];

    ctx.rescue(items.clone()).unwrap();
    ctx.rescue(items).unwrap();
    let report = ctx.report.clone();
    drop(ctx);

    let rescues: Vec<_> = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .collect();
    assert_eq!(rescues.len(), 1, "duplicate rescue operation appended");
    assert_eq!(report.rescues.len(), 2);
    assert_eq!(report.rescues[0].op, report.rescues[1].op);
    assert_eq!(report.rescues[0].revision, report.rescues[1].revision);
}

#[test]
fn resumed_checkout_flushes_directories_of_already_visible_writes_and_removals() {
    let mut f = setup();
    write(&f, "keep_dir/old.txt", b"old");
    write(&f, "gone/sub/removed.txt", b"bye");
    assert!(snap(&mut f));
    // An untracked sibling keeps `keep_dir` present while `gone/sub` and
    // `gone` will be pruned as empty directories.
    write(&f, "keep_dir/.keep", b"keep");

    let mut map = current_flat(&f);
    map.remove(b"keep_dir/old.txt".as_slice());
    map.remove(b"gone/sub/removed.txt".as_slice());
    let map = with(map, "docs/nested/new.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    // Stop right after the last planned path finishes, before Step 5's
    // directory flush, WC_State save, and marker removal.
    fault::set(|p| *p == Point::PathDone(3));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert!(root(&f).join("docs/nested/new.txt").exists());
    assert!(!root(&f).join("keep_dir/old.txt").exists());
    assert!(!root(&f).join("gone").exists());

    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let marker_flush = ord_flushes[0];
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [
        root(&f),
        root(&f).join("keep_dir"),
        root(&f).join("docs"),
        root(&f).join("docs/nested"),
    ] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| marker_flush < position && position < state_flush),
            "{expected:?} was not flushed between marker barrier and WC_State on resume: {flushed:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn resumed_checkout_succeeds_beneath_unchanged_search_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), NameFolding::default());
    write(&f, "private/docs/notes.txt", b"old");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/docs/notes.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    let docs = private.join("docs");
    fs::set_permissions(&docs, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o100)).unwrap();
    if File::open(&private).is_ok() {
        // Running as root: permissions don't block opening `private`.
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    // Stop right after replacing `private/docs/notes.txt`, before Step 5's
    // directory flush, WC_State save, and marker removal.
    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/docs/notes.txt").unwrap(),
        b"new",
        "{crashed:?}"
    );

    pqvcs_cli_core::repo::dir_flush_log::take();
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    let report = resumed.unwrap().unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    let docs_flush = flushed.iter().position(|dir| dir == &docs);
    assert!(
        docs_flush.is_some_and(|position| position < state_flush),
        "{docs:?} was not flushed before WC_State on resume: {flushed:?}"
    );
    assert!(
        !flushed.contains(&private),
        "unchanged search-only ancestor {private:?} should not be flushed: {flushed:?}"
    );
}

#[cfg(unix)]
#[test]
fn resumed_checkout_fails_closed_when_changed_parent_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), NameFolding::default());
    write(&f, "private/keep.txt", b"keep");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/sub/new.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    // Write+execute without read: creating `private/sub` mutates `private`,
    // so `flush_dir(&private)` must fail closed until read access returns.
    fs::set_permissions(&private, fs::Permissions::from_mode(0o300)).unwrap();
    if File::open(&private).is_ok() {
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/sub/new.txt").as_deref(),
        Some(b"new".as_slice()),
        "{crashed:?}"
    );

    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    let still_marked = marker_path(&f.repo).exists();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(
            blocked,
            Err(CliError::Io { ref path, ref source })
                if path == &private && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "expected PermissionDenied flushing changed parent {private:?}, got {blocked:?}"
    );
    assert!(still_marked, "marker must remain when barrier fails");

    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(!marker_path(&f.repo).exists());
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [private.clone(), private.join("sub")] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on retry: {flushed:?}"
        );
    }
}

#[test]
fn resumed_checkout_flushes_parent_of_directory_recreated_after_plan() {
    let mut f = setup();
    write(&f, "first.txt", b"old");
    write(&f, "dir/keep.txt", b"keep");
    assert!(snap(&mut f));
    // `dir/sub` already exists when `planned_dirty_dirs` runs, so `dir` is
    // not initially planned as dirty.
    let dir = root(&f).join("dir");
    let sub = dir.join("sub");
    fs::create_dir(&sub).unwrap();

    let map = with(current_flat(&f), "first.txt", None);
    let map = with(map, "dir/sub/new.txt", Some(file(&f, b"child")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    // After the first mutation finishes (so `planned_dirty_dirs` already ran
    // and before the cross-depth write wave stages `dir/sub/new.txt`), remove
    // the empty `dir/sub` so `make_parents` must recreate it, then stop after
    // `dir/sub/new.txt` is written and before Step 5 flushes.
    let sub_for_hook = sub.clone();
    fault::set(move |p| match p {
        Point::PathDone(1) => {
            fs::remove_dir(&sub_for_hook).unwrap();
            false
        }
        Point::PathDone(2) => true,
        _ => false,
    });
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(read(&f, "dir/sub/new.txt").unwrap(), b"child");

    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| (d == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [root(&f), dir, sub] {
        let position = flushed.iter().position(|d| *d == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on resume: {flushed:?}"
        );
    }
}

#[test]
fn resume_finishes_a_checkout_a_crash_stopped() {
    let mut f = setup();
    write(&f, "a", b"1");
    write(&f, "b", b"2");
    write(&f, "c", b"3");
    assert!(snap(&mut f));
    let map = with(current_flat(&f), "a", Some(file(&f, b"10")));
    let map = with(map, "b", Some(file(&f, b"20")));
    let map = with(map, "c", None);
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::PathDone(2));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    // A path the user changed meanwhile is left for the Snapshot.
    write(&f, "b", b"the user's");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.left, vec![b"b".to_vec()]);
    assert!(r.rescues.is_empty());
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "a").unwrap(), b"10");
    assert!(read(&f, "c").is_none());
    assert_eq!(read(&f, "b").unwrap(), b"the user's");
    assert!(snap(&mut f));
    assert_eq!(
        content_in(
            &f,
            &View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
                .unwrap()
                .working_copy,
            "b"
        )
        .unwrap(),
        b"the user's"
    );
}

#[test]
fn fault_points_fire_in_order() {
    let mut f = setup();
    write(&f, "a", b"1");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a", Some(file(&f, b"2"))));
    let seen = Rc::new(Cell::new(0u32));
    let s = Rc::clone(&seen);
    fault::set(move |p| {
        let bit = match p {
            Point::MarkerWritten => 1,
            Point::Started => 2,
            Point::BeforeReplace(_) => 4,
            Point::PathDone(_) => 8,
            Point::RescueRecorded => 16,
            Point::TempCreated(_) => 32,
            Point::RetryWait(_) => 0,
        };
        s.set(s.get() | bit);
        false
    });
    go(&mut f, &to);
    fault::clear();
    assert_eq!(seen.get(), 1 | 2 | 4 | 8 | 32);
}

#[cfg(unix)]
#[test]
fn a_symlinked_parent_is_replaced_never_written_through() {
    let mut f = setup();
    let outside = root(&f).with_extension("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root(&f).join("link")).unwrap();
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "link/x", Some(file(&f, b"inside"))),
    );
    let r = go(&mut f, &to);
    assert!(!outside.join("x").exists(), "wrote through a link");
    let meta = fs::symlink_metadata(root(&f).join("link")).unwrap();
    assert!(is_real_dir(&meta));
    assert_eq!(read(&f, "link/x").unwrap(), b"inside");
    assert!(r.rescues.is_empty(), "the link was recorded: {r:?}");
    fs::remove_dir_all(&outside).unwrap();
}

#[test]
fn marker_text_round_trips() {
    let a = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"a");
    let b = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"b");
    let text = format!("from = {}\nto = {}\n", a.render(), b.render());
    assert_eq!(
        parse_marker(text.as_bytes()),
        Some(Marker {
            from: a.clone(),
            to: b.clone(),
            nonce: None,
            dirty: MarkerDirty::Legacy,
        })
    );
    let with_nonce = format!(
        "from = {}\nto = {}\nnonce = 0123456789abcdef\n",
        a.render(),
        b.render()
    );
    assert_eq!(
        parse_marker(with_nonce.as_bytes()),
        Some(Marker {
            from: a.clone(),
            to: b.clone(),
            nonce: Some("0123456789abcdef".to_string()),
            dirty: MarkerDirty::Legacy,
        })
    );
    let pending = Marker {
        from: a.clone(),
        to: b.clone(),
        nonce: Some("0123456789abcdef".to_string()),
        dirty: MarkerDirty::Pending,
    };
    assert_eq!(
        parse_marker(format_marker(&pending).as_bytes()),
        Some(pending)
    );
    let planned = Marker {
        from: a.clone(),
        to: b.clone(),
        nonce: Some("0123456789abcdef".to_string()),
        dirty: MarkerDirty::Planned(BTreeSet::from([
            Vec::new(),
            b"private/docs".to_vec(),
            b"nonutf8/\xff/dir".to_vec(),
        ])),
    };
    assert_eq!(
        parse_marker(format_marker(&planned).as_bytes()),
        Some(planned)
    );
    let escape_dir = format!(
        "from = {}\nto = {}\ndirty = planned\ndir = {}\n",
        a.render(),
        b.render(),
        hex::encode(b"../escape")
    );
    assert_eq!(parse_marker(escape_dir.as_bytes()), None);
    assert_eq!(parse_marker(b"from = x\nto = y\n"), None);
    let no_newline = format!("from = {}\nto = {}", a.render(), b.render());
    assert_eq!(parse_marker(no_newline.as_bytes()), None);
}

#[test]
fn link_targets_naming_tree_directories() {
    let mut f = setup();
    let map = with(BTreeMap::new(), "d/e/f", Some(file(&f, b"x")));
    let to = tree_of(&f, &map);
    let from = current_tree(&f);
    let old = WcState::default();
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        parent,
        &from,
        &to,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    assert!(ctx.link_names_dir(b"x/l", b"../d"));
    assert!(ctx.link_names_dir(b"l", b"d/e"));
    assert!(ctx.link_names_dir(b"d/l", b"e\\"));
    assert!(!ctx.link_names_dir(b"l", b"../d"));
    assert!(!ctx.link_names_dir(b"l", b"/d"));
    assert!(!ctx.link_names_dir(b"l", b"d/e/f"));
    assert!(!ctx.link_names_dir(b"l", b"C:\\d"));
    assert!(ctx.link_names_dir(b"l", b"."));
    assert!(ctx.link_names_dir(b"d/l", b".."));
    assert_eq!(
        ctx.link_names_dir(b"l", b"D/E"),
        f.repo.config().case_insensitive
    );
}

#[test]
fn temp_names_bound_multibyte_names_by_bytes() {
    let name = "\u{1F600}".repeat(62);
    assert_eq!(name.len(), 248);
    let temp = temp_path(&Path::new("dir").join(&name)).unwrap();
    let temp = temp.file_name().unwrap().to_str().unwrap();
    let prefix = temp
        .strip_prefix('.')
        .unwrap()
        .split(".ord-tmp-")
        .next()
        .unwrap();
    assert!(prefix.len() <= 64);
    assert_eq!(prefix, "\u{1F600}".repeat(16));
}

#[cfg(windows)]
#[test]
fn retry_rescues_edits_saved_while_file_was_held_open() {
    use std::cell::RefCell;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2), without FILE_SHARE_DELETE (4).
    const SHARE_RW: u32 = 1 | 2;

    let mut f = setup();
    write(&f, "a.txt", b"draft 1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "a.txt", Some(file(&f, b"target"))),
    );

    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(SHARE_RW)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let held = RefCell::new(Some(handle));
    fault::set(move |p| {
        if matches!(p, Point::RetryWait(path) if path == b"a.txt")
            && let Some(mut file) = held.borrow_mut().take()
        {
            file.seek(SeekFrom::Start(0)).unwrap();
            file.set_len(0).unwrap();
            file.write_all(b"draft 2").unwrap();
            file.sync_all().unwrap();
            // Handle drops here, releasing the lock before the next retry attempt.
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();

    assert!(r.pending.is_empty(), "expected retry to succeed: {r:?}");
    assert_eq!(r.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"target");
    assert_eq!(r.rescues.len(), 1, "draft 2 must be rescued: {r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"draft 2"
    );
    assert!(!snap(&mut f));
}

#[cfg(windows)]
#[test]
fn retry_remove_rescues_edits_saved_while_file_was_held_open() {
    use std::cell::RefCell;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_RW: u32 = 1 | 2;

    let mut f = setup();
    write(&f, "a.txt", b"draft 1");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", None));

    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(SHARE_RW)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let held = RefCell::new(Some(handle));
    fault::set(move |p| {
        if matches!(p, Point::RetryWait(path) if path == b"a.txt")
            && let Some(mut file) = held.borrow_mut().take()
        {
            file.seek(SeekFrom::Start(0)).unwrap();
            file.set_len(0).unwrap();
            file.write_all(b"draft 2").unwrap();
            file.sync_all().unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();

    assert!(r.pending.is_empty(), "expected retry to succeed: {r:?}");
    assert_eq!(r.removed, vec![b"a.txt".to_vec()]);
    assert!(read(&f, "a.txt").is_none());
    assert_eq!(r.rescues.len(), 1, "draft 2 must be rescued: {r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"draft 2"
    );
    assert!(!snap(&mut f));
}

#[test]
fn case_only_rename_survives_crash_and_resume() {
    // Crash before removal, unedited -> resume completes the rename.
    let mut f = setup();
    write(&f, "readme.txt", b"hello");
    assert!(snap(&mut f));
    let upper = tree_of(
        &f,
        &with(BTreeMap::new(), "README.txt", Some(file(&f, b"hello"))),
    );
    let from = record_restore(&mut f, &upper);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &upper).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["README.txt"]);
    assert_eq!(read(&f, "README.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));

    // Crash after removal (PathDone(1)) -> resume writes the new spelling.
    let lower = tree_of(
        &f,
        &with(BTreeMap::new(), "readme.txt", Some(file(&f, b"hello"))),
    );
    let from = record_restore(&mut f, &lower);
    fault::set(|p| *p == Point::PathDone(1));
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &lower).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    assert_eq!(read(&f, "readme.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));

    // Crash before removal, user edits source spelling -> resume leaves edit intact.
    let from = record_restore(&mut f, &upper);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &upper).is_err());
    fault::clear();
    write(&f, "readme.txt", b"edited");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.contains(&b"readme.txt".to_vec()));
    if f.repo.config().case_insensitive {
        assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    }
    assert_eq!(read(&f, "readme.txt").unwrap(), b"edited");
}

#[test]
fn resume_leaves_edited_parent_file_blocking_target_directory() {
    let mut f = setup();
    write(&f, "config", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());

    // User edits the blocking parent file while checkout is interrupted.
    write(&f, "config", b"user edit");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(
        r.rescues.is_empty(),
        "edited parent must not be rescued: {r:?}"
    );
    assert!(r.left.contains(&b"config".to_vec()));
    assert!(r.left.contains(&b"config/defaults".to_vec()));
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "config").unwrap(), b"user edit");
    assert!(snap(&mut f));
    assert_eq!(
        content_in(
            &f,
            &View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
                .unwrap()
                .working_copy,
            "config"
        )
        .unwrap(),
        b"user edit"
    );
}

#[test]
fn resume_cleans_abandoned_temp_file_without_touching_unrelated_files() {
    let mut f = setup();
    write(&f, "config.toml", b"old");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "config.toml", Some(file(&f, b"new"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"config.toml"));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());

    let temps_before: Vec<String> = dir_entries(root(&f))
        .into_iter()
        .filter(|n| n.contains(".ord-tmp-"))
        .collect();
    assert_eq!(
        temps_before.len(),
        1,
        "expected abandoned temp file: {temps_before:?}"
    );

    // An unrelated file with a different nonce and a user backup that adds
    // a suffix to our own temp name must both be preserved by recovery.
    write(&f, ".other.ord-tmp-0000000000000000-1", b"keep");
    let backup = format!("{}.bak", temps_before[0]);
    write(&f, &backup, b"user backup");

    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"config.toml".to_vec()]);
    assert_eq!(read(&f, "config.toml").unwrap(), b"new");
    assert_eq!(
        read(&f, ".other.ord-tmp-0000000000000000-1").unwrap(),
        b"keep"
    );
    assert_eq!(read(&f, &backup).unwrap(), b"user backup");
    assert!(
        !root(&f).join(&temps_before[0]).exists(),
        "abandoned temp file {} was not cleaned up",
        temps_before[0]
    );
    fs::remove_file(root(&f).join(".other.ord-tmp-0000000000000000-1")).unwrap();
    fs::remove_file(root(&f).join(&backup)).unwrap();
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Nested file-to-directory replacement must not fail temp cleanup when
    // the source file still blocks the nested target directory.
    write(&f, "nest", b"file");
    assert!(snap(&mut f));
    let nested = tree_of(
        &f,
        &with(BTreeMap::new(), "nest/sub/leaf.txt", Some(file(&f, b"ok"))),
    );
    let from = record_restore(&mut f, &nested);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &nested).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"nest/sub/leaf.txt".to_vec()]);
    assert_eq!(read(&f, "nest/sub/leaf.txt").unwrap(), b"ok");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), nested);
}

#[test]
fn resume_skips_an_unlistable_directory_it_never_stages_into() {
    let mut f = setup();
    write(&f, "private/a", b"a");
    write(&f, "notes.txt", b"old");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "notes.txt", Some(file(&f, b"new"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"notes.txt"));
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &to).is_err());
    fault::clear();
    let private = root(&f).join("private");
    set_listable(&private, false);
    if fs::read_dir(&private).is_ok() {
        // Running as root: permissions don't stop listing, nothing to test.
        set_listable(&private, true);
        return;
    }
    let r = resume_report(&f.repo, &mut f.idx, &f.device);
    set_listable(&private, true);
    let r = r.unwrap().unwrap();
    assert_eq!(r.written, vec![b"notes.txt".to_vec()]);
    assert!(r.left.is_empty(), "{r:?}");
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "notes.txt").unwrap(), b"new");
    assert_eq!(read(&f, "private/a").unwrap(), b"a");
    assert_no_temp_files(&root(&f));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // A directory the write plan stages into must be listed: recovery
    // stops until it can check it for abandoned temp files.
    let to = tree_of(
        &f,
        &with(current_flat(&f), "private/a", Some(file(&f, b"a2"))),
    );
    crash_before_changes(&mut f, &to);
    set_listable(&private, false);
    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    set_listable(&private, true);
    assert!(blocked.is_err(), "{blocked:?}");
    assert!(marker_path(&f.repo).exists());
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"private/a".to_vec()]);
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "private/a").unwrap(), b"a2");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}
