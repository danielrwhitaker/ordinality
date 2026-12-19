// Feature: m3-colocated-git, Property 9: Drift never loses a commit
//! Requirements 8.3, 10.1-10.4, 10.6 and 10.7. A wrapper around real Git
//! injects one generated Git-side mutation immediately before the bridge's
//! compare-and-swap ref transaction; the pure reference model in
//! `tests/reference/drift_model.rs` decides the winner, parking and deletion
//! oracle. Real Git supplies the object store and refs, and the signed
//! Operation_Log supplies the Mapping checks.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqvcs_cli::git::mapping;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use proptest::prelude::*;

use crate::cli_verify::fixture::copy_dir;
use crate::common::{checked, Sor};
use crate::git_common::{git, init_git, isolate_git};
use crate::reference::drift_model::{
    self, branch_for_ref, Commit, CommitGraph, Head, Input, State,
};

const CASES: u32 = 100;
const BASE: Commit = 1;
const PARKED: Commit = 2;
const REPOSITORY: Commit = 3;
const INJECT_MAIN: Commit = 4;
const INJECT_TOPIC: Commit = 5;
const INJECT_PARKED: Commit = 6;
const INJECT_UNMANAGED: Commit = 7;
const INJECT_HEAD: Commit = 8;
const MAIN_REF: &str = "refs/heads/main";
const TOPIC_REF: &str = "refs/heads/topic";
const PARKED_REF: &str = "refs/sor/parked/main/1";
const UNMANAGED_REF: &str = "refs/sor/other";
const MAIN_BRANCH: &[u8] = b"main";
const TOPIC_BRANCH: &[u8] = b"topic";
const PARKED_BRANCH: &[u8] = b"parked:main:1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefAction {
    None,
    Injected,
    Delete,
}

impl RefAction {
    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Injected => "injected",
            Self::Delete => "delete",
        }
    }

    fn value_or(self, unchanged: Commit, injected: Commit) -> Option<Commit> {
        match self {
            Self::None => Some(unchanged),
            Self::Delete => None,
            Self::Injected => Some(injected),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadAction {
    None,
    DetachInjected,
    DetachParked,
    DetachBase,
    AttachTopic,
}

impl HeadAction {
    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::DetachInjected => "detach-injected",
            Self::DetachParked => "detach-parked",
            Self::DetachBase => "detach-base",
            Self::AttachTopic => "attach-topic",
        }
    }
}

#[derive(Debug, Clone)]
struct CaseInput {
    seed: u64,
    main: RefAction,
    topic: RefAction,
    parked: RefAction,
    unmanaged: RefAction,
    head: HeadAction,
    injected_parent_parked: bool,
}

fn ref_action() -> impl Strategy<Value = RefAction> {
    prop_oneof![
        4 => Just(RefAction::None),
        4 => Just(RefAction::Injected),
        2 => Just(RefAction::Delete),
    ]
}

fn case_input() -> impl Strategy<Value = CaseInput> {
    (
        any::<u64>(),
        ref_action(),
        ref_action(),
        prop_oneof![
            5 => Just(RefAction::None),
            3 => Just(RefAction::Injected),
            2 => Just(RefAction::Delete),
        ],
        prop_oneof![
            5 => Just(RefAction::None),
            3 => Just(RefAction::Injected),
            2 => Just(RefAction::Delete),
        ],
        prop_oneof![
            5 => Just(HeadAction::None),
            2 => Just(HeadAction::DetachInjected),
            1 => Just(HeadAction::DetachParked),
            1 => Just(HeadAction::DetachBase),
            1 => Just(HeadAction::AttachTopic),
        ],
        any::<bool>(),
    )
        .prop_map(
            |(seed, main, topic, parked, unmanaged, head, injected_parent_parked)| CaseInput {
                seed,
                main,
                topic,
                parked,
                unmanaged,
                head,
                injected_parent_parked,
            },
        )
}

fn git_ok(sor: &Sor, args: &[&str]) -> Vec<u8> {
    checked(git(sor, args), "git", args)
}

fn text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).unwrap().trim().to_owned()
}

fn sor_command(sor: &Sor, args: &[&str]) -> Command {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    command
}

fn sor_ok(sor: &Sor, args: &[&str]) {
    checked(sor_command(sor, args).output().unwrap(), "ord", args);
}

fn write(sor: &Sor, path: &str, bytes: &[u8]) {
    let absolute = sor.work().join(path);
    fs::create_dir_all(absolute.parent().unwrap()).unwrap();
    fs::write(absolute, bytes).unwrap();
}

fn commit_tree(sor: &Sor, parent: Option<&str>, message: &str) -> String {
    let base = parent.unwrap_or(MAIN_REF);
    let tree = text(&git_ok(sor, &["rev-parse", &format!("{base}^{{tree}}")]));
    let mut args = vec!["commit-tree", &tree];
    if let Some(parent) = parent {
        args.extend(["-p", parent]);
    }
    args.extend(["-m", message]);
    text(&git_ok(sor, &args))
}

/// Builds one synchronized repository with a head branch, a second branch,
/// a historical parked branch, and an unmanaged `refs/sor/` ref. Cases copy
/// this template so a hundred signed setups do not cost a hundred key and
/// object-store initializations.
struct Template {
    sor: Sor,
    race_git: PathBuf,
}

fn template() -> Template {
    let sor = Sor::new("git-drift-template");
    sor_ok(&sor, &["init"]);
    write(&sor, "story.txt", b"base\n");
    sor_ok(&sor, &["save", "-m", "base"]);
    let base = text(&git_ok(&sor, &["rev-parse", "--verify", MAIN_REF]));
    git_ok(&sor, &["branch", "topic", &base]);
    let parked = commit_tree(&sor, None, "historical parked commit");
    git_ok(&sor, &["update-ref", PARKED_REF, &parked]);
    let unmanaged = commit_tree(&sor, None, "unmanaged ord ref");
    git_ok(&sor, &["update-ref", UNMANAGED_REF, &unmanaged]);
    sor_ok(&sor, &["git", "sync"]);
    assert_eq!(
        text(&git_ok(&sor, &["rev-parse", "--verify", MAIN_REF])),
        base
    );
    assert_eq!(
        text(&git_ok(&sor, &["rev-parse", "--verify", PARKED_REF])),
        parked
    );
    let race_git = race_git();
    Template { sor, race_git }
}

fn copy_template(template: &Template, seed: u64) -> Sor {
    let sor = Sor::new(&format!("git-drift-case-{seed:016x}"));
    copy_dir(&template.sor.work(), &sor.work());
    copy_dir(&template.sor.key_dir(), &sor.key_dir());
    copy_dir(&template.sor.sign_key_dir(), &sor.sign_key_dir());
    sor
}

fn race_git() -> PathBuf {
    env::var_os("NEXTEST_BIN_EXE_race_git")
        .or_else(|| env::var_os("CARGO_BIN_EXE_race_git"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_race_git")))
}

fn real_git() -> PathBuf {
    #[cfg(windows)]
    let name = "git.exe";
    #[cfg(not(windows))]
    let name = "git";
    let path = env::split_paths(&env::var_os("PATH").unwrap())
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
        .expect("Git on PATH");
    std::path::absolute(path).unwrap()
}

struct RaceGit {
    exe: PathBuf,
    real: PathBuf,
    trace: PathBuf,
    done: PathBuf,
}

#[derive(Clone, Copy)]
struct RaceEnv<'a> {
    sor: &'a Sor,
    hashes: &'a Hashes,
    case: &'a CaseInput,
}

struct RaceCommand<'a> {
    env: RaceEnv<'a>,
    args: &'a [&'a str],
}

impl RaceGit {
    fn new(sor: &Sor, shim: &Path) -> Self {
        let trace = sor.dir().join("race-git-trace");
        fs::write(&trace, "").unwrap();
        Self {
            exe: shim.to_path_buf(),
            real: real_git(),
            trace,
            done: sor.dir().join("race-git-injected"),
        }
    }

    fn configure(&self, command: &mut Command, input: RaceEnv<'_>) {
        let hashes = input.hashes;
        let case = input.case;
        command
            .env("ORD_GIT", &self.exe)
            .env("TEST_REAL_GIT", &self.real)
            .env("TEST_GIT_DIR", input.sor.work().join(".git"))
            .env("TEST_WORK_TREE", input.sor.work())
            .env("TEST_TRACE", &self.trace)
            .env("TEST_DONE", &self.done)
            .env(
                "TEST_INJECT_MAIN_COMMIT",
                injected_hash(hashes, INJECT_MAIN),
            )
            .env(
                "TEST_INJECT_TOPIC_COMMIT",
                injected_hash(hashes, INJECT_TOPIC),
            )
            .env(
                "TEST_INJECT_PARKED_COMMIT",
                injected_hash(hashes, INJECT_PARKED),
            )
            .env(
                "TEST_INJECT_UNMANAGED_COMMIT",
                injected_hash(hashes, INJECT_UNMANAGED),
            )
            .env(
                "TEST_INJECT_HEAD_COMMIT",
                injected_hash(hashes, INJECT_HEAD),
            )
            .env("TEST_BASE", &hashes.base)
            .env("TEST_PARKED", &hashes.parked)
            .env("TEST_INJECT_MAIN", case.main.name())
            .env("TEST_INJECT_TOPIC", case.topic.name())
            .env("TEST_INJECT_PARKED", case.parked.name())
            .env("TEST_INJECT_UNMANAGED", case.unmanaged.name())
            .env("TEST_INJECT_HEAD", case.head.name());
    }

    fn command(&self, input: RaceCommand<'_>) -> Command {
        let mut command = sor_command(input.env.sor, input.args);
        self.configure(&mut command, input.env);
        command
    }

    fn trace(&self) -> String {
        fs::read_to_string(&self.trace).unwrap()
    }
}

#[derive(Debug)]
struct Hashes {
    base: String,
    parked: String,
    unmanaged: String,
    injected: BTreeMap<Commit, String>,
}

fn injected_hash(hashes: &Hashes, label: Commit) -> &String {
    hashes.injected.get(&label).unwrap_or(&hashes.base)
}

fn refs(sor: &Sor) -> BTreeMap<String, String> {
    let out = git_ok(
        sor,
        &["for-each-ref", "--format=%(refname) %(objectname)", "refs/"],
    );
    String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|line| {
            let (name, hash) = line.split_once(' ')?;
            Some((name.to_owned(), hash.to_owned()))
        })
        .collect()
}

fn hash_with_subject(sor: &Sor, subject: &str) -> Option<String> {
    let out = git_ok(sor, &["log", "--all", "--format=%H%x09%s"]);
    String::from_utf8_lossy(&out).lines().find_map(|line| {
        let (hash, found) = line.split_once('\t')?;
        (found == subject).then(|| hash.to_owned())
    })
}

fn git_id(hex: &str) -> GitId {
    let bytes = hex::decode(hex).unwrap();
    let format = match bytes.len() {
        20 => pqvcs_kernel::git::ObjectFormat::Sha1,
        32 => pqvcs_kernel::git::ObjectFormat::Sha256,
        len => panic!("unexpected Git id length {len}"),
    };
    GitId::new(format, &bytes).unwrap()
}

fn load_view(repo: &Repo, idx: &OpIndex) -> View {
    View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap()
}

fn head_disk(sor: &Sor) -> String {
    fs::read_to_string(sor.work().join(".git/HEAD"))
        .unwrap()
        .trim()
        .to_owned()
}

fn injected_labels(case: &CaseInput) -> Vec<Commit> {
    let mut labels = Vec::new();
    if case.main == RefAction::Injected {
        labels.push(INJECT_MAIN);
    }
    if case.topic == RefAction::Injected {
        labels.push(INJECT_TOPIC);
    }
    if case.parked == RefAction::Injected {
        labels.push(INJECT_PARKED);
    }
    if case.unmanaged == RefAction::Injected {
        labels.push(INJECT_UNMANAGED);
    }
    if case.head == HeadAction::DetachInjected {
        labels.push(INJECT_HEAD);
    }
    labels
}

fn model_for(case: &CaseInput) -> drift_model::Output {
    let mut sync_refs = BTreeMap::new();
    sync_refs.insert(MAIN_REF.as_bytes().to_vec(), BASE);
    sync_refs.insert(TOPIC_REF.as_bytes().to_vec(), BASE);
    sync_refs.insert(PARKED_REF.as_bytes().to_vec(), PARKED);

    let mut repository_branches = BTreeMap::new();
    repository_branches.insert(MAIN_BRANCH.to_vec(), REPOSITORY);
    repository_branches.insert(TOPIC_BRANCH.to_vec(), BASE);
    repository_branches.insert(PARKED_BRANCH.to_vec(), PARKED);

    let mut git_refs = BTreeMap::new();
    if let Some(commit) = case.main.value_or(BASE, INJECT_MAIN) {
        git_refs.insert(MAIN_REF.as_bytes().to_vec(), commit);
    }
    if let Some(commit) = case.topic.value_or(BASE, INJECT_TOPIC) {
        git_refs.insert(TOPIC_REF.as_bytes().to_vec(), commit);
    }
    if let Some(commit) = case.parked.value_or(PARKED, INJECT_PARKED) {
        git_refs.insert(PARKED_REF.as_bytes().to_vec(), commit);
    }

    let head = match case.head {
        HeadAction::None => Head::Attached(MAIN_REF.as_bytes().to_vec()),
        HeadAction::DetachInjected => Head::Detached(INJECT_HEAD),
        HeadAction::DetachParked => Head::Detached(PARKED),
        HeadAction::DetachBase => Head::Detached(BASE),
        HeadAction::AttachTopic => Head::Attached(TOPIC_REF.as_bytes().to_vec()),
    };
    let parent = if case.injected_parent_parked {
        PARKED
    } else {
        BASE
    };
    let mut parents = BTreeMap::new();
    parents.insert(REPOSITORY, vec![BASE]);
    for commit in [
        INJECT_MAIN,
        INJECT_TOPIC,
        INJECT_PARKED,
        INJECT_UNMANAGED,
        INJECT_HEAD,
    ] {
        parents.insert(commit, vec![parent]);
    }
    let input = Input {
        sync: State {
            refs: sync_refs,
            head: Head::Attached(MAIN_REF.as_bytes().to_vec()),
        },
        repository_branches,
        repository_head: Some(REPOSITORY),
        git: State {
            refs: git_refs,
            head,
        },
        graph: CommitGraph::new(parents),
        highest_parked: BTreeMap::from([(MAIN_BRANCH.to_vec(), 1)]),
    };
    drift_model::reconcile(&input)
}

fn label_for(hash: &str, hashes: &Hashes, repository: &str) -> Option<Commit> {
    if hash == hashes.base {
        return Some(BASE);
    }
    if hash == hashes.parked {
        return Some(PARKED);
    }
    if hash == repository {
        return Some(REPOSITORY);
    }
    hashes
        .injected
        .iter()
        .find_map(|(label, injected)| (hash == injected).then_some(*label))
}

fn hash_for_label<'a>(hashes: &'a Hashes, repository: &'a str, commit: Commit) -> &'a str {
    match commit {
        BASE => &hashes.base,
        PARKED => &hashes.parked,
        REPOSITORY => repository,
        injected => hashes
            .injected
            .get(&injected)
            .map(String::as_str)
            .unwrap_or(&hashes.base),
    }
}

struct PreparedCase {
    sor: Sor,
    hashes: Hashes,
    expected: drift_model::Output,
    subject: String,
}

struct ObservedCase {
    repository: String,
    refs: BTreeMap<String, String>,
}

struct CheckContext<'a> {
    sor: &'a Sor,
    case: &'a CaseInput,
    hashes: &'a Hashes,
    expected: &'a drift_model::Output,
    observed: &'a ObservedCase,
}

struct RepositoryState {
    idx: OpIndex,
    mapping: mapping::Mapping,
    view: View,
}

fn prepare_case(template: &Template, case: &CaseInput) -> PreparedCase {
    let sor = copy_template(template, case.seed);
    let before = refs(&sor);
    let mut hashes = Hashes {
        base: before[MAIN_REF].clone(),
        parked: before[PARKED_REF].clone(),
        unmanaged: before[UNMANAGED_REF].clone(),
        injected: BTreeMap::new(),
    };
    let parent = if case.injected_parent_parked {
        hashes.parked.clone()
    } else {
        hashes.base.clone()
    };
    for label in injected_labels(case) {
        let hash = commit_tree(
            &sor,
            Some(&parent),
            &format!("injected {label} race commit {:016x}", case.seed),
        );
        hashes.injected.insert(label, hash);
    }
    let expected = model_for(case);
    let subject = format!("drift case {:016x}", case.seed);
    write(
        &sor,
        "story.txt",
        format!("repository edit {:016x}\n", case.seed).as_bytes(),
    );
    PreparedCase {
        sor,
        hashes,
        expected,
        subject,
    }
}

fn converge(sor: &Sor, case: &CaseInput) -> Result<(), TestCaseError> {
    let sync = sor_command(sor, &["git", "sync"]).output().unwrap();
    prop_assert!(
        sync.status.success(),
        "converging ord git sync failed for {case:?}: stdout {}; stderr {}",
        String::from_utf8_lossy(&sync.stdout),
        String::from_utf8_lossy(&sync.stderr)
    );
    Ok(())
}

fn run_race(
    prepared: &PreparedCase,
    template: &Template,
    case: &CaseInput,
) -> Result<(), TestCaseError> {
    let race = RaceGit::new(&prepared.sor, &template.race_git);
    let save_args = ["save", "-m", prepared.subject.as_str()];
    let mut command = race.command(RaceCommand {
        env: RaceEnv {
            sor: &prepared.sor,
            hashes: &prepared.hashes,
            case,
        },
        args: &save_args,
    });
    let output = command.output().unwrap();
    prop_assert!(
        output.status.success(),
        "ord save failed for {case:?}: stdout {}; stderr {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    prop_assert!(
        race.trace().contains("done"),
        "the Git command was not injected before update-ref: {case:?}; trace {:?}",
        race.trace()
    );

    // Interference that does not make the compare-and-swap transaction fail is
    // imported after that export; the following export is the one that writes
    // its parked refs and winning HEAD. Finish that bounded convergence before
    // comparing with the model.
    converge(&prepared.sor, case)
}

fn observe_after(prepared: &PreparedCase, case: &CaseInput) -> Result<ObservedCase, TestCaseError> {
    let repository = hash_with_subject(&prepared.sor, &prepared.subject)
        .ok_or_else(|| TestCaseError::fail(format!("exported commit missing: {case:?}")))?;
    let refs = refs(&prepared.sor);
    Ok(ObservedCase { repository, refs })
}

fn managed_name(name: &str) -> bool {
    if name == UNMANAGED_REF {
        return false;
    }
    branch_for_ref(name.as_bytes()).is_some()
}

fn managed_ref_names(
    after: &BTreeMap<String, String>,
    expected: &BTreeMap<drift_model::Name, Commit>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    names.extend(after.keys().cloned());
    names.extend(
        expected
            .keys()
            .map(|name| String::from_utf8_lossy(name).into_owned()),
    );
    names.retain(|name| managed_name(name));
    names
}

fn verify_managed_ref(ctx: &CheckContext<'_>, name: &str) -> Result<(), TestCaseError> {
    let actual = ctx
        .observed
        .refs
        .get(name)
        .and_then(|hash| label_for(hash, ctx.hashes, &ctx.observed.repository));
    let expected_value = ctx.expected.refs.get(name.as_bytes()).copied();
    prop_assert_eq!(
        actual,
        expected_value,
        "managed ref {} differed from the drift model in {:?}; refs {:?}",
        name,
        ctx.case,
        ctx.observed.refs
    );
    Ok(())
}

fn unmanaged_expected<'a>(ctx: &CheckContext<'a>) -> Option<&'a str> {
    match ctx.case.unmanaged {
        RefAction::None => Some(ctx.hashes.unmanaged.as_str()),
        RefAction::Injected => Some(injected_hash(ctx.hashes, INJECT_UNMANAGED).as_str()),
        RefAction::Delete => None,
    }
}

fn verify_unmanaged_ref(ctx: &CheckContext<'_>) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        ctx.observed.refs.get(UNMANAGED_REF).map(String::as_str),
        unmanaged_expected(ctx),
        "unmanaged refs/ord ref changed in {:?}",
        ctx.case
    );
    Ok(())
}

fn verify_refs(ctx: &CheckContext<'_>) -> Result<(), TestCaseError> {
    for name in managed_ref_names(&ctx.observed.refs, &ctx.expected.refs) {
        verify_managed_ref(ctx, &name)?;
    }
    verify_unmanaged_ref(ctx)
}

fn verify_detached_head(ctx: &CheckContext<'_>, commit: Commit) -> Result<(), TestCaseError> {
    let wanted = hash_for_label(ctx.hashes, &ctx.observed.repository, commit);
    prop_assert_eq!(
        head_disk(ctx.sor),
        wanted,
        "detached HEAD in {:?}",
        ctx.case
    );
    Ok(())
}

fn verify_head(ctx: &CheckContext<'_>) -> Result<(), TestCaseError> {
    match &ctx.expected.head {
        Head::Attached(name) | Head::Unborn(name) => {
            prop_assert_eq!(
                head_disk(ctx.sor),
                format!("ref: {}", String::from_utf8_lossy(name)),
                "HEAD link in {:?}",
                ctx.case
            );
            Ok(())
        }
        Head::Detached(commit) => verify_detached_head(ctx, *commit),
    }
}

fn load_repository_state(sor: &Sor, case: &CaseInput) -> Result<RepositoryState, TestCaseError> {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    prop_assert_eq!(
        report.unrecovered_tail_bytes,
        0,
        "torn operation log in {:?}",
        case
    );
    let mapping = mapping::load(&repo, &idx).unwrap();
    let view = load_view(&repo, &idx);
    Ok(RepositoryState { idx, mapping, view })
}

fn branch_label(ctx: &CheckContext<'_>, state: &RepositoryState, branch: &[u8]) -> Option<Commit> {
    state
        .view
        .branch(branch)
        .and_then(|revision| state.mapping.git_for_revision(revision))
        .map(|id| hex::encode(id.bytes()))
        .and_then(|hash| label_for(&hash, ctx.hashes, &ctx.observed.repository))
}

fn verify_view_branch(
    ctx: &CheckContext<'_>,
    state: &RepositoryState,
    branch: &[u8],
) -> Result<(), TestCaseError> {
    let actual = branch_label(ctx, state, branch);
    let expected_branch = ctx.expected.branches.get(branch).copied();
    prop_assert_eq!(
        actual,
        expected_branch,
        "View branch {} differed in {:?}",
        String::from_utf8_lossy(branch),
        ctx.case
    );
    Ok(())
}

fn view_branch_names(
    ctx: &CheckContext<'_>,
    state: &RepositoryState,
) -> BTreeSet<drift_model::Name> {
    let mut branches = BTreeSet::new();
    branches.extend(state.view.branches().iter().map(|(name, _)| name.clone()));
    branches.extend(ctx.expected.branches.keys().cloned());
    branches
}

fn verify_view_branches(
    ctx: &CheckContext<'_>,
    state: &RepositoryState,
) -> Result<(), TestCaseError> {
    for branch in view_branch_names(ctx, state) {
        verify_view_branch(ctx, state, &branch)?;
    }
    Ok(())
}

fn verify_deleted_parked(
    ctx: &CheckContext<'_>,
    state: &RepositoryState,
) -> Result<(), TestCaseError> {
    if ctx.case.parked != RefAction::Delete {
        return Ok(());
    }
    prop_assert!(
        state.view.branch(PARKED_BRANCH).is_none(),
        "deleting the parked ref did not remove only its Parked_Branch in {:?}",
        ctx.case
    );
    prop_assert!(
        !ctx.observed.refs.contains_key(PARKED_REF),
        "the deleted parked ref returned in {:?}",
        ctx.case
    );
    Ok(())
}

fn verify_parked_ref(
    ctx: &CheckContext<'_>,
    parked: &drift_model::Parked,
) -> Result<(), TestCaseError> {
    let name = String::from_utf8_lossy(&parked.git_ref).into_owned();
    let actual = ctx
        .observed
        .refs
        .get(&name)
        .and_then(|hash| label_for(hash, ctx.hashes, &ctx.observed.repository));
    prop_assert_eq!(
        actual,
        Some(parked.commit),
        "losing drift commit is not reachable from {} in {:?}",
        name,
        ctx.case
    );
    Ok(())
}

fn verify_parked_refs(ctx: &CheckContext<'_>) -> Result<(), TestCaseError> {
    for parked in &ctx.expected.parked {
        verify_parked_ref(ctx, parked)?;
    }
    Ok(())
}

fn pre_sync_commits(ctx: &CheckContext<'_>) -> Vec<String> {
    let mut commits = vec![
        ctx.hashes.base.clone(),
        ctx.hashes.parked.clone(),
        ctx.observed.repository.clone(),
    ];
    for label in injected_labels(ctx.case) {
        if label != INJECT_UNMANAGED {
            commits.push(injected_hash(ctx.hashes, label).clone());
        }
    }
    commits
}

fn verify_mapping_commit(
    ctx: &CheckContext<'_>,
    state: &RepositoryState,
    hash: &str,
) -> Result<(), TestCaseError> {
    let id = git_id(hash);
    let revision = state.mapping.revision_for_git(&id).cloned();
    prop_assert!(
        revision.is_some(),
        "commit {hash} from a pre-sync value is absent from the Mapping in {:?}",
        ctx.case
    );
    if let Some(revision) = revision {
        prop_assert!(
            state.idx.creator(&revision).is_some(),
            "the Revision for commit {hash} is named by no Operation in {:?}",
            ctx.case
        );
    }
    Ok(())
}

fn verify_mapping_commits(
    ctx: &CheckContext<'_>,
    state: &RepositoryState,
) -> Result<(), TestCaseError> {
    for hash in pre_sync_commits(ctx) {
        verify_mapping_commit(ctx, state, &hash)?;
    }
    Ok(())
}

fn verify_repository(ctx: &CheckContext<'_>, state: &RepositoryState) -> Result<(), TestCaseError> {
    verify_view_branches(ctx, state)?;
    verify_deleted_parked(ctx, state)?;
    verify_parked_refs(ctx)?;
    verify_mapping_commits(ctx, state)
}

fn run_case(template: &Template, case: &CaseInput) -> Result<(), TestCaseError> {
    let prepared = prepare_case(template, case);
    run_race(&prepared, template, case)?;
    let observed = observe_after(&prepared, case)?;
    let ctx = CheckContext {
        sor: &prepared.sor,
        case,
        hashes: &prepared.hashes,
        expected: &prepared.expected,
        observed: &observed,
    };
    verify_refs(&ctx)?;
    verify_head(&ctx)?;
    let state = load_repository_state(&prepared.sor, case)?;
    verify_repository(&ctx, &state)
}

const DRIFT_SHARD_SEEDS: [u64; 8] = [
    0x6d29_7a41_c85e_1307,
    0xa153_88d2_4f6b_9c01,
    0x33c7_e5a9_02bd_481f,
    0xd842_6f17_bba5_39e0,
    0x4f8e_12b5_7a30_c6d9,
    0x92c1_d407_e83a_5f14,
    0x1b65_83f0_9c4d_2e78,
    0xe730_4a9c_15b2_8d63,
];

fn drift_never_loses_a_commit_shard(shard: usize) {
    let count = u32::try_from(
        crate::common::shard_indices(crate::common::cases(CASES), shard, DRIFT_SHARD_SEEDS.len())
            .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let template = template();
    crate::common::run_property_shard(count, DRIFT_SHARD_SEEDS[shard], case_input, |case| {
        run_case(&template, case)
    })
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m3-colocated-git, Property 9: Drift never loses a commit
#[test]
fn drift_never_loses_a_commit_shard_0() {
    drift_never_loses_a_commit_shard(0);
}

#[test]
fn drift_never_loses_a_commit_shard_1() {
    drift_never_loses_a_commit_shard(1);
}

#[test]
fn drift_never_loses_a_commit_shard_2() {
    drift_never_loses_a_commit_shard(2);
}

#[test]
fn drift_never_loses_a_commit_shard_3() {
    drift_never_loses_a_commit_shard(3);
}

#[test]
fn drift_never_loses_a_commit_shard_4() {
    drift_never_loses_a_commit_shard(4);
}

#[test]
fn drift_never_loses_a_commit_shard_5() {
    drift_never_loses_a_commit_shard(5);
}

#[test]
fn drift_never_loses_a_commit_shard_6() {
    drift_never_loses_a_commit_shard(6);
}

#[test]
fn drift_never_loses_a_commit_shard_7() {
    drift_never_loses_a_commit_shard(7);
}

fn run_shim_update(race: &RaceGit, input: RaceEnv<'_>) -> Output {
    let mut command = Command::new(&race.exe);
    command.current_dir(input.sor.work()).args([
        "update-ref",
        "refs/heads/test",
        input.hashes.base.as_str(),
    ]);
    race.configure(&mut command, input);
    isolate_git(&mut command, input.sor);
    command.output().unwrap()
}

#[test]
fn race_git_injects_once_across_update_ref_retries() {
    let sor = Sor::new("race-git-injects-once");
    init_git(&sor, "false");
    write(&sor, "story.txt", b"base\n");
    git_ok(&sor, &["add", "story.txt"]);
    git_ok(&sor, &["commit", "-m", "base"]);
    let base = text(&git_ok(&sor, &["rev-parse", "--verify", "HEAD"]));
    let shim = race_git();
    let injected = [
        INJECT_MAIN,
        INJECT_TOPIC,
        INJECT_PARKED,
        INJECT_UNMANAGED,
        INJECT_HEAD,
    ]
    .into_iter()
    .map(|label| (label, base.clone()))
    .collect();
    let hashes = Hashes {
        base: base.clone(),
        parked: base.clone(),
        unmanaged: base,
        injected,
    };
    let case = CaseInput {
        seed: 0,
        main: RefAction::Injected,
        topic: RefAction::None,
        parked: RefAction::None,
        unmanaged: RefAction::None,
        head: HeadAction::None,
        injected_parent_parked: false,
    };
    let race = RaceGit::new(&sor, &shim);
    let input = RaceEnv {
        sor: &sor,
        hashes: &hashes,
        case: &case,
    };
    for _ in 0..2 {
        let output = run_shim_update(&race, input);
        assert!(
            output.status.success(),
            "shim update-ref failed: stdout {}; stderr {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let trace = race.trace();
    assert_eq!(
        trace.lines().filter(|line| *line == "done").count(),
        1,
        "the shim injected more than once: {trace:?}"
    );
}

// Feature: m3-colocated-git, Property 9: Drift never loses a commit
#[test]
fn drift_regression_detached_head_interference_seed_0() {
    let template = template();
    let case = CaseInput {
        seed: 0,
        main: RefAction::None,
        topic: RefAction::None,
        parked: RefAction::None,
        unmanaged: RefAction::None,
        head: HeadAction::DetachInjected,
        injected_parent_parked: false,
    };
    run_case(&template, &case).unwrap();
}
