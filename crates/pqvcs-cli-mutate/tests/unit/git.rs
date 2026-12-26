use pqvcs_cli_engine::commands::git_remotes::is_excluded_trunk;
use pqvcs_cli_git::git::import::ImportSummary;
use pqvcs_cli_git::git::sync::{ExportRefChange, ExportSummary, RefChangeKind};
use pqvcs_cli_mutate::commands::git::{format_push_dry_run, format_sync_summary};
use pqvcs_kernel::git::HeadState;

#[test]
fn format_sync_summary_reports_nothing_changed_when_empty() {
    let out = format_sync_summary(&ImportSummary::default(), &ExportSummary::default());
    assert_eq!(out, "Git sync: nothing changed.\n");
}

#[test]
fn format_sync_summary_reports_degraded_when_git_unavailable() {
    let out = format_sync_summary(
        &ImportSummary {
            unavailable: true,
            ..ImportSummary::default()
        },
        &ExportSummary {
            unavailable: true,
            ..ExportSummary::default()
        },
    );
    assert!(out.contains("degraded"), "{out}");
    assert!(!out.contains("nothing changed"), "{out}");

    let export_only = format_sync_summary(
        &ImportSummary::default(),
        &ExportSummary {
            unavailable: true,
            ..ExportSummary::default()
        },
    );
    assert!(export_only.contains("degraded"), "{export_only}");
    assert!(!export_only.contains("nothing changed"), "{export_only}");
}

#[test]
fn format_sync_summary_reports_imports_exports_refs_head_and_warnings() {
    let import = ImportSummary {
        commits: 2,
        parked_refs: vec![b"refs/ord/parked/main/1".to_vec()],
        unavailable: false,
    };
    let export = ExportSummary {
        commits: 1,
        updates: vec![
            ExportRefChange {
                name: b"refs/heads/main".to_vec(),
                kind: RefChangeKind::Updated,
            },
            ExportRefChange {
                name: b"refs/heads/old".to_vec(),
                kind: RefChangeKind::Deleted,
            },
        ],
        head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
        warnings: vec!["could not export parent".to_owned()],
        reimported: ImportSummary {
            commits: 1,
            parked_refs: Vec::new(),
            unavailable: false,
        },
        unavailable: false,
    };
    let out = format_sync_summary(&import, &export);
    assert_eq!(
        out,
        concat!(
            "Imported 3 commits from Git.\n",
            "Parked refs:\n",
            "  refs/ord/parked/main/1\n",
            "Exported 1 commit to Git.\n",
            "Updated refs:\n",
            "  updated refs/heads/main\n",
            "  deleted refs/heads/old\n",
            "Updated HEAD: refs/heads/main\n",
            "Warnings (1):\n",
            "  could not export parent\n",
        )
    );
}

#[test]
fn is_excluded_trunk_uses_remote_head_or_falls_back_to_main_and_master() {
    assert!(is_excluded_trunk("main", None));
    assert!(is_excluded_trunk("master", None));
    assert!(!is_excluded_trunk("develop", None));
    assert!(!is_excluded_trunk("feat-1", None));

    assert!(is_excluded_trunk("develop", Some("develop")));
    assert!(!is_excluded_trunk("main", Some("develop")));
    assert!(!is_excluded_trunk("master", Some("develop")));
}

#[test]
fn format_push_dry_run_includes_remote_branches_and_force_mode() {
    let specs = vec!["feat-1".to_owned(), "feat-2".to_owned()];
    let out = format_push_dry_run("origin", &specs, true);
    assert_eq!(
        out,
        "Would push feat-1, feat-2 to origin (--force-with-lease).\n"
    );
    assert!(!out.contains("Exported "));

    let plain = format_push_dry_run("upstream", &["feat-1".to_owned()], false);
    assert_eq!(plain, "Would push feat-1 to upstream.\n");
    assert!(!plain.contains("Exported "));
}
