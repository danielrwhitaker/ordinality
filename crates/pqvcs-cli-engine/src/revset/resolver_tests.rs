use std::collections::HashSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{NoAuthorContext, RevsetResolver};
use crate::ops::record;
use crate::ops::test_support::{fixture, init, revision, view};

#[test]
fn lazy_revset_resolver_skips_prefs_and_mapping_for_builtins_and_shares_loads() {
    let mut f = fixture();
    init(&mut f);

    let r0_change = ChangeId::random().unwrap();
    let r0 = revision(&f.repo, r0_change, None, b"r0");
    let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
    let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"wc");

    for rev in [&r0, &r1] {
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(rev, None),
            std::slice::from_ref(rev),
            None,
        )
        .unwrap();
    }
    let v = View::new_with_tags(
        wc.clone(),
        vec![(b"main".to_vec(), r1.clone())],
        vec![(b"v1".to_vec(), r0.clone())],
    )
    .unwrap();

    let body_r0 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
        author Test <test@example.invalid> 0 +0000\n\
        committer Test <test@example.invalid> 0 +0000\n\n\
        r0\n"
        .to_vec();
    let git_r0 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_r0);
    let rec_r0 = f
        .repo
        .store()
        .put(
            &GitCommitRecord::new(
                git_r0.clone(),
                body_r0,
                r0.clone(),
                Origin::Observed,
                Vec::new(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let sync = f
        .repo
        .store()
        .put(
            &GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                vec![
                    (b"refs/heads/main".to_vec(), git_r0.clone()),
                    (b"refs/remotes/origin/main".to_vec(), git_r0),
                ],
                vec![rec_r0],
                vec![r0.clone()],
            )
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&wc),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &v,
        std::slice::from_ref(&sync),
        None,
    )
    .unwrap();

    let mut env = crate::test_env::EnvGuard::new();
    env.set(
        crate::prefs::CONFIG_HOME_ENV,
        f.repo.root().join("isolated-config-home"),
    );
    std::fs::write(
        f.repo.dir().join("preferences"),
        "revset-alias.prev = @-\nrevset-alias.tip_range = @-..@\n",
    )
    .unwrap();

    let r0_hex_prefix: String = hex::encode(r0.digest()).chars().take(10).collect();
    let r0_change_prefix: String = r0_change.render().chars().take(6).collect();
    let mut ctx = NoAuthorContext;

    // 1. Built-in literals, local branches, tags, and unambiguous prefixes must
    //    never load preferences or decode mapping-cache.
    let mut resolver = RevsetResolver::new(&f.repo, &f.idx);
    assert_eq!(resolver.resolve("@").unwrap(), wc);
    assert_eq!(resolver.resolve("@-").unwrap(), r1);
    assert_eq!(resolver.resolve("@--").unwrap(), r0);
    assert_eq!(resolver.resolve("@~2").unwrap(), r0);
    assert_eq!(resolver.resolve("@^").unwrap(), r1);
    assert_eq!(resolver.resolve("main").unwrap(), r1);
    assert_eq!(resolver.resolve("main-").unwrap(), r0);
    assert_eq!(resolver.resolve("v1").unwrap(), r0);
    assert_eq!(resolver.resolve("tag:v1").unwrap(), r0);
    assert_eq!(resolver.resolve(&r0_hex_prefix).unwrap(), r0);
    assert_eq!(resolver.resolve(&r0_change_prefix).unwrap(), r0);
    assert_eq!(
        resolver.resolve_set("@-..@", &mut ctx).unwrap(),
        HashSet::from([wc.clone()])
    );
    assert_eq!(
        resolver.resolve_set(&r0_hex_prefix, &mut ctx).unwrap(),
        HashSet::from([r0.clone()])
    );
    assert_eq!(
        resolver.resolve_log_set("@", &mut ctx).unwrap(),
        HashSet::from([r0.clone(), r1.clone(), wc.clone()])
    );
    assert_eq!(resolver.prefs_loads(), 0);
    assert_eq!(resolver.mapping_loads(), 0);

    // 2. Resolving aliases loads preferences once and never loads mapping-cache.
    assert_eq!(resolver.resolve("prev").unwrap(), r1);
    assert_eq!(resolver.resolve("prev-").unwrap(), r0);
    assert_eq!(
        resolver.resolve_set("tip_range", &mut ctx).unwrap(),
        HashSet::from([wc.clone()])
    );
    assert_eq!(resolver.prefs_loads(), 1);
    assert_eq!(resolver.mapping_loads(), 0);

    // 3. Resolving remote refs on a fresh resolver loads mapping-cache once and
    //    never loads preferences.
    let mut remote_resolver = RevsetResolver::new(&f.repo, &f.idx);
    assert_eq!(remote_resolver.resolve("origin/main").unwrap(), r0);
    assert_eq!(remote_resolver.resolve("remote:origin/main").unwrap(), r0);
    assert_eq!(
        remote_resolver.resolve("refs/remotes/origin/main").unwrap(),
        r0
    );
    assert_eq!(
        remote_resolver
            .resolve_set("origin/main..@", &mut ctx)
            .unwrap(),
        HashSet::from([r1.clone(), wc.clone()])
    );
    assert_eq!(
        remote_resolver
            .resolve_set("origin/main..@-", &mut ctx)
            .unwrap(),
        HashSet::from([r1.clone()])
    );
    assert_eq!(remote_resolver.mapping_loads(), 1);
    assert_eq!(remote_resolver.prefs_loads(), 0);

    // 4. Shared log --all -r @ loads mapping-cache once and shares remote
    //    branches across all_reachable() and resolve_log_set().
    let mut log_resolver = RevsetResolver::new(&f.repo, &f.idx);
    let all = log_resolver.all_reachable().unwrap();
    assert!(all.contains(&wc));
    let log_set = log_resolver.resolve_log_set("@", &mut ctx).unwrap();
    assert!(log_set.contains(&wc));
    assert_eq!(log_resolver.mapping_loads(), 1);
    assert_eq!(log_resolver.prefs_loads(), 0);

    // 5. Typo recovery loads remotes and aliases on the error path only and
    //    produces the same closest-match suggestion.
    let mut typo_resolver = RevsetResolver::new(&f.repo, &f.idx);
    let err = typo_resolver.resolve("orgin/main").unwrap_err();
    assert_eq!(err.stable_kind(), "unknown_revision");
    assert!(
        err.to_string().contains("did you mean 'origin/main'?"),
        "{err}"
    );
    assert_eq!(typo_resolver.mapping_loads(), 1);
    assert_eq!(typo_resolver.prefs_loads(), 1);
}
