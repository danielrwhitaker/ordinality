//! A pure reference model for Git/ord ref drift (design.md, "CLI: import and
//! drift" and Property 9).
//!
//! The model knows nothing about production types. Commits are small integer
//! labels chosen by the test, refs and branches are byte strings, and the
//! commit graph is the parent relation those labels have in the generated
//! input. `reconcile` applies the Sync_Point/Git/Repository comparison without
//! calling the bridge.

use std::collections::{BTreeMap, BTreeSet, HashSet};

/// A commit label in one generated input.
pub type Commit = u8;
/// A Git ref or View branch name.
pub type Name = Vec<u8>;

/// Git's HEAD in the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Head {
    /// `HEAD` is attached to this full ref name.
    Attached(Name),
    /// `HEAD` is detached at this commit.
    Detached(Commit),
    /// `HEAD` names this unborn full ref.
    Unborn(Name),
}

/// The refs and HEAD visible on one side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// Managed refs present on this side. Absence from the map means deletion.
    pub refs: BTreeMap<Name, Commit>,
    /// HEAD as a link or detached value.
    pub head: Head,
}

/// Parent links for the generated commit labels.
#[derive(Debug, Clone, Default)]
pub struct CommitGraph {
    parents: BTreeMap<Commit, Vec<Commit>>,
}

impl CommitGraph {
    /// A graph from parent lists. Missing labels are roots.
    pub fn new(parents: BTreeMap<Commit, Vec<Commit>>) -> Self {
        Self { parents }
    }

    /// Whether `target` is `start` itself or one of its ancestors.
    pub fn reaches(&self, start: Commit, target: Commit) -> bool {
        let mut seen = HashSet::new();
        let mut work = vec![start];
        while let Some(commit) = work.pop() {
            if commit == target {
                return true;
            }
            if !seen.insert(commit) {
                continue;
            }
            if let Some(parents) = self.parents.get(&commit) {
                work.extend(parents.iter().copied());
            }
        }
        false
    }
}

/// The input to one drift reconciliation.
#[derive(Debug, Clone)]
pub struct Input {
    /// The last completed Sync_Point.
    pub sync: State,
    /// The Repository's View branches before export, using the same commit
    /// labels as the Git commits they map to.
    pub repository_branches: BTreeMap<Name, Commit>,
    /// The commit the Repository side wants HEAD to resolve to: the
    /// Working_Copy_Change's first parent.
    pub repository_head: Option<Commit>,
    /// Git's state after the generated Git-side command.
    pub git: State,
    /// Commit ancestry for reachability decisions.
    pub graph: CommitGraph,
    /// Highest parked number ever used for each base branch. `HEAD` is one
    /// such base even though it is not a key in the ref map.
    pub highest_parked: BTreeMap<Name, u64>,
}

/// One parked losing commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parked {
    /// The new View branch `parked:<branch>:<n>`.
    pub branch: Name,
    /// The Git ref `refs/ord/parked/<branch>/<n>`.
    pub git_ref: Name,
    /// The losing commit it names.
    pub commit: Commit,
    /// Its number.
    pub number: u64,
}

/// The model's post-sync state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Managed refs after reconciliation. Absence means deleted.
    pub refs: BTreeMap<Name, Commit>,
    /// HEAD after reconciliation.
    pub head: Head,
    /// View branches after reconciliation.
    pub branches: BTreeMap<Name, Commit>,
    /// Newly parked commits.
    pub parked: Vec<Parked>,
}

enum RefParts<'a> {
    Branch(&'a [u8]),
    Parked { base: &'a [u8], number: &'a [u8] },
}

impl RefParts<'_> {
    fn map(self, parked: impl FnOnce(&[u8], &[u8]) -> Name) -> Name {
        match self {
            Self::Branch(branch) => branch.to_vec(),
            Self::Parked { base, number } => parked(base, number),
        }
    }

    fn branch(self) -> Name {
        self.map(|base, number| [b"parked:", base, b":", number].concat())
    }

    fn base(self) -> Name {
        self.map(|base, _| base.to_vec())
    }
}

fn split_last(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let slash = bytes.iter().rposition(|&byte| byte == separator)?;
    let first = bytes.get(..slash)?;
    let second = bytes.get(slash.saturating_add(1)..)?;
    Some((first, second))
}

fn valid_parked_parts(base: &[u8], number: &[u8], allow_empty_number: bool) -> bool {
    if base.is_empty() {
        return false;
    }
    if number.is_empty() {
        return allow_empty_number;
    }
    number.iter().all(u8::is_ascii_digit)
}

fn checked_parts<'a>(
    bytes: &'a [u8],
    prefix: &[u8],
    separator: u8,
    allow_empty_number: bool,
) -> Option<(&'a [u8], &'a [u8])> {
    let packed = bytes.strip_prefix(prefix)?;
    let (base, number) = split_last(packed, separator)?;
    valid_parked_parts(base, number, allow_empty_number).then_some((base, number))
}

fn parked_ref_parts(name: &[u8]) -> Option<(&[u8], &[u8])> {
    checked_parts(name, b"refs/ord/parked/", b'/', false)
}

fn parked_branch_parts(branch: &[u8]) -> Option<(&[u8], &[u8])> {
    checked_parts(branch, b"parked:", b':', true)
}

fn ref_parts(name: &[u8]) -> Option<RefParts<'_>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then_some(RefParts::Branch(branch));
    }
    let (base, number) = parked_ref_parts(name)?;
    Some(RefParts::Parked { base, number })
}

/// The View branch for a Managed_Ref, or `None` for every other ref.
pub fn branch_for_ref(name: &[u8]) -> Option<Name> {
    Some(ref_parts(name)?.branch())
}

/// The Managed_Ref for a View branch.
fn ref_for_branch(branch: &[u8]) -> Name {
    if let Some((base, number)) = parked_branch_parts(branch) {
        return [b"refs/ord/parked/", base, b"/", number].concat();
    }
    [b"refs/heads/", branch].concat()
}

fn parked_base(branch: &[u8]) -> Option<&[u8]> {
    let (base, _) = parked_branch_parts(branch)?;
    Some(base)
}

fn base_for_ref(name: &[u8]) -> Option<Name> {
    Some(ref_parts(name)?.base())
}

fn head_commit(head: &Head, refs: &BTreeMap<Name, Commit>) -> Option<Commit> {
    match head {
        Head::Attached(name) => refs.get(name).copied(),
        Head::Unborn(name) => refs.get(name).copied(),
        Head::Detached(commit) => Some(*commit),
    }
}

fn allocate(highest: &mut BTreeMap<Name, u64>, base: &[u8], commit: Commit) -> Parked {
    let number = highest.get(base).map_or(1, |n| n.saturating_add(1));
    highest.insert(base.to_vec(), number);
    let digits = number.to_string().into_bytes();
    Parked {
        branch: [b"parked:", base, b":", &digits].concat(),
        git_ref: [b"refs/ord/parked/", base, b"/", &digits].concat(),
        commit,
        number,
    }
}

fn sync_head_link(sync: &State) -> Option<&Name> {
    match &sync.head {
        Head::Attached(name) => Some(name),
        Head::Unborn(name) => Some(name),
        Head::Detached(_) => None,
    }
}

fn branch_has_commit(branches: &BTreeMap<Name, Commit>, ref_name: &[u8], commit: Commit) -> bool {
    let Some(branch) = branch_for_ref(ref_name) else {
        return false;
    };
    branches.get(&branch) == Some(&commit)
}

fn repository_head(
    sync: &State,
    branches: &BTreeMap<Name, Commit>,
    wanted: Option<Commit>,
) -> Head {
    let Some(commit) = wanted else {
        return Head::Unborn(b"refs/heads/main".to_vec());
    };
    if let Some(name) = sync_head_link(sync)
        && branch_has_commit(branches, name, commit)
    {
        return Head::Attached(name.clone());
    }
    if branches.get(b"main".as_slice()) == Some(&commit) {
        return Head::Attached(b"refs/heads/main".to_vec());
    }
    Head::Detached(commit)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefPass {
    GitOnly,
    Drift,
}

struct LosingRef {
    base: Name,
    commit: Commit,
}

#[derive(Clone, Copy)]
struct HeadChanges {
    git: bool,
    repository: bool,
}

enum RefMove {
    Skip,
    GitOnly(Option<Commit>),
    Drift {
        winner: Option<Commit>,
        losing: LosingRef,
    },
}

struct Reconciliation<'a> {
    input: &'a Input,
    branches: BTreeMap<Name, Commit>,
    parked: Vec<Parked>,
    highest: BTreeMap<Name, u64>,
}

impl<'a> Reconciliation<'a> {
    fn new(input: &'a Input) -> Self {
        Self {
            input,
            branches: input.repository_branches.clone(),
            parked: Vec::new(),
            highest: input.highest_parked.clone(),
        }
    }

    fn ref_names(&self) -> BTreeSet<Name> {
        let mut names = BTreeSet::new();
        names.extend(self.input.sync.refs.keys().cloned());
        names.extend(self.input.git.refs.keys().cloned());
        names.extend(
            self.input
                .repository_branches
                .keys()
                .map(|branch| ref_for_branch(branch)),
        );
        names
    }

    fn move_for(&self, name: &Name, branch: &[u8], pass: RefPass) -> RefMove {
        let git = self.input.git.refs.get(name).copied();
        let sync = self.input.sync.refs.get(name).copied();
        if git == sync {
            return RefMove::Skip;
        }
        let repository = self.branches.get(branch).copied();
        let git_only = repository == sync;
        let change = if git_only {
            RefPass::GitOnly
        } else {
            RefPass::Drift
        };
        if change != pass {
            return RefMove::Skip;
        }
        if git_only {
            return RefMove::GitOnly(git);
        }
        let Some(losing) = git else {
            return RefMove::Skip;
        };
        let Some(base) = base_for_ref(name) else {
            return RefMove::Skip;
        };
        RefMove::Drift {
            winner: repository,
            losing: LosingRef {
                base,
                commit: losing,
            },
        }
    }

    fn apply_git_only(&mut self, branch: Name, value: Option<Commit>) {
        match value {
            Some(commit) => {
                self.branches.insert(branch, commit);
            }
            None => {
                self.branches.remove(&branch);
            }
        }
    }

    fn existing_parked_reaches(
        &self,
        existing: &Name,
        revision: Commit,
        losing: &LosingRef,
    ) -> bool {
        if parked_base(existing) != Some(losing.base.as_slice()) {
            return false;
        }
        self.input.graph.reaches(revision, losing.commit)
    }

    fn already_parked(&self, losing: &LosingRef) -> bool {
        self.branches
            .iter()
            .any(|(existing, revision)| self.existing_parked_reaches(existing, *revision, losing))
    }

    fn park_losing(&mut self, winner: Option<Commit>, losing: &LosingRef) {
        if winner.is_some_and(|winner| self.input.graph.reaches(winner, losing.commit)) {
            return;
        }
        if self.already_parked(losing) {
            return;
        }
        let new = allocate(&mut self.highest, &losing.base, losing.commit);
        self.branches.insert(new.branch.clone(), losing.commit);
        self.parked.push(new);
    }

    fn apply_move(&mut self, branch: Name, decision: RefMove) {
        match decision {
            RefMove::Skip => {}
            RefMove::GitOnly(value) => self.apply_git_only(branch, value),
            RefMove::Drift { winner, losing } => self.park_losing(winner, &losing),
        }
    }

    fn reconcile_ref(&mut self, name: &Name, pass: RefPass) {
        let Some(branch) = branch_for_ref(name) else {
            return;
        };
        let decision = self.move_for(name, &branch, pass);
        self.apply_move(branch, decision);
    }

    fn reconcile_refs(&mut self) {
        let names = self.ref_names();
        for pass in [RefPass::GitOnly, RefPass::Drift] {
            for name in &names {
                self.reconcile_ref(name, pass);
            }
        }
    }

    fn choose_head(&self, changes: HeadChanges) -> Head {
        if !changes.git {
            return repository_head(&self.input.sync, &self.branches, self.input.repository_head);
        }
        if changes.repository {
            return repository_head(&self.input.sync, &self.branches, self.input.repository_head);
        }
        self.input.git.head.clone()
    }

    fn reaches_any_branch(&self, losing: Commit) -> bool {
        self.branches
            .values()
            .any(|revision| self.input.graph.reaches(*revision, losing))
    }

    fn park_head_losing(&mut self, changes: HeadChanges, git_head: Option<Commit>) {
        if !changes.git {
            return;
        }
        if !changes.repository {
            return;
        }
        let Some(losing) = git_head else {
            return;
        };
        if self.reaches_any_branch(losing) {
            return;
        }
        let new = allocate(&mut self.highest, b"HEAD", losing);
        self.branches.insert(new.branch.clone(), losing);
        self.parked.push(new);
    }

    fn reconcile_head(&mut self) -> Head {
        let sync_head = head_commit(&self.input.sync.head, &self.input.sync.refs);
        let git_head = head_commit(&self.input.git.head, &self.input.git.refs);
        let changes = HeadChanges {
            git: git_head_changed(self.input, sync_head, git_head),
            repository: self.input.repository_head != sync_head,
        };
        let head = self.choose_head(changes);
        self.park_head_losing(changes, git_head);
        head
    }

    fn finish(self, head: Head) -> Output {
        let refs = self
            .branches
            .iter()
            .map(|(branch, commit)| (ref_for_branch(branch), *commit))
            .collect();
        Output {
            refs,
            head,
            branches: self.branches,
            parked: self.parked,
        }
    }

    fn run(mut self) -> Output {
        self.reconcile_refs();
        let head = self.reconcile_head();
        self.finish(head)
    }
}

fn git_head_changed(input: &Input, sync_head: Option<Commit>, git_head: Option<Commit>) -> bool {
    if input.git.head != input.sync.head {
        return true;
    }
    git_head != sync_head
}

/// Applies the drift rule. A value only Git changed replaces the View branch;
/// a value both sides changed keeps the Repository value and parks the losing
/// commit when that commit is not already reachable. Unmanaged refs are not
/// inputs here at all: the model's ref maps cover Managed_Refs only.
pub fn reconcile(input: &Input) -> Output {
    Reconciliation::new(input).run()
}
