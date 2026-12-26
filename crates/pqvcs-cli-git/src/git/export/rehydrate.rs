use std::collections::{HashMap, HashSet};

use super::{
    convert, git_hex, git_object_id, load, parse_commit_body, AttributeScratch, AttributesLoader,
    BuildError, Change, CliError, FilterReusePolicy, ForeignEntry, Git, GitCommitRecord, GitConfig,
    GitId, GitObjectType, KernelError, LooseWriter, Mapping, ObjectId, Objects, ParentDir, Repo,
    TreeBuilder,
};

/// Rehydrates missing Git commits named in `commit_records` (parents first)
/// from their stored `GitCommitRecord`s and Ordinality `Change`s, verifying each
/// rebuilt tree and commit ID against the record. Returns warnings for any
/// commit that could not be rebuilt because an external dependency is missing.
#[doc(hidden)]
pub fn rehydrate_commits(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    mapping: &Mapping,
    commit_records: &[ObjectId],
) -> Result<Vec<String>, CliError> {
    let mut warnings = Vec::new();
    if commit_records.is_empty() {
        return Ok(warnings);
    }
    let mut objects = Objects {
        repo,
        store: repo.store(),
        git,
        cfg,
        writer: LooseWriter::new(git.common_dir().join("objects"), cfg.object_format),
        reader: None,
        checker: None,
    };
    let mut attrs_loader = AttributesLoader::new(repo, cfg);
    let mut scratch = AttributeScratch::new(repo, cfg);
    let mut known_records: HashMap<GitId, GitCommitRecord> = HashMap::new();
    let mut written_commits: HashSet<GitId> = HashSet::new();
    for record_id in commit_records {
        let record: GitCommitRecord = load(repo, record_id)?;
        if written_commits.contains(&record.id)
            || objects.exists(&record.id, GitObjectType::Commit)?
        {
            known_records.insert(record.id.clone(), record);
            continue;
        }
        let parsed =
            parse_commit_body(record.id.format(), &record.body).map_err(KernelError::from)?;
        let expected_id = git_object_id(cfg.object_format, GitObjectType::Commit, &record.body);
        if expected_id != record.id {
            return Err(CliError::GitData(
                "planned Git commit record ID does not match its body",
            ));
        }
        let mut missing_parent = None;
        for parent in &parsed.parents {
            if !written_commits.contains(parent)
                && !objects.exists(parent, GitObjectType::Commit)?
            {
                missing_parent = Some(parent.clone());
                break;
            }
        }
        if let Some(parent) = missing_parent {
            warnings.push(format!(
                "could not rebuild pruned Git commit {}: parent commit {} is missing from Git",
                git_hex(&record.id),
                git_hex(&parent)
            ));
            continue;
        }
        let change: Change = match load(repo, &record.revision) {
            Ok(change) => change,
            Err(CliError::Kernel(KernelError::NotFound(id))) => {
                warnings.push(format!(
                    "could not rebuild pruned Git commit {}: ord object {} is missing",
                    git_hex(&record.id),
                    hex::encode(id.digest())
                ));
                continue;
            }
            Err(err) => return Err(err),
        };
        let first_parent_record = match parsed.parents.first() {
            Some(parent_git) => {
                if let Some(parent_rec) = known_records.get(parent_git) {
                    Some(parent_rec.clone())
                } else if let Some(parent_rec_id) = mapping.commit_record(parent_git) {
                    match load::<GitCommitRecord>(repo, parent_rec_id) {
                        Ok(parent_rec) => {
                            known_records.insert(parent_git.clone(), parent_rec.clone());
                            Some(parent_rec)
                        }
                        Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                        Err(err) => return Err(err),
                    }
                } else {
                    None
                }
            }
            None => None,
        };
        let parent_dir = match first_parent_record.as_ref() {
            Some(parent_rec) => {
                let parent_parsed = parse_commit_body(parent_rec.id.format(), &parent_rec.body)
                    .map_err(KernelError::from)?;
                let ord = match load::<Change>(repo, &parent_rec.revision) {
                    Ok(parent_change) => Some(parent_change.tree),
                    Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                    Err(err) => return Err(err),
                };
                Some(ParentDir {
                    ord,
                    git: parent_parsed.tree,
                })
            }
            None => match parsed.parents.first() {
                Some(parent_git) => {
                    let first_parent_git_tree = objects
                        .read(parent_git, GitObjectType::Commit)?
                        .map(|body| {
                            parse_commit_body(parent_git.format(), &body)
                                .map(|parsed_parent| parsed_parent.tree)
                                .map_err(KernelError::from)
                        })
                        .transpose()?;
                    let parent_ord = match change.parents.first() {
                        Some(id) => match load::<Change>(repo, id) {
                            Ok(parent_change) => Some(parent_change.tree),
                            Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                            Err(err) => return Err(err),
                        },
                        None => None,
                    };
                    first_parent_git_tree.map(|git| ParentDir {
                        ord: parent_ord,
                        git,
                    })
                }
                None => None,
            },
        };
        let inherited: &[ForeignEntry] = first_parent_record
            .as_ref()
            .filter(|_| parent_dir.is_some())
            .map_or(&[], GitCommitRecord::foreign_entries);
        let attrs = attrs_loader.load(repo, &change.tree)?;
        let parent_attrs = match parent_dir.as_ref().and_then(|parent| parent.ord.as_ref()) {
            Some(tree) => match attrs_loader.load(repo, tree) {
                Ok(parent_attrs) => Some(parent_attrs),
                Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        let built = {
            let driver_fingerprints = convert::compute_driver_fingerprints(repo.root(), cfg);
            let current_snapshot = convert::snapshot_for_attrs(&attrs, &driver_fingerprints);
            let filter_policy = FilterReusePolicy::new(cfg, &current_snapshot, None);
            let mut trees = TreeBuilder::new(
                &mut objects,
                &mut attrs_loader,
                &attrs,
                parent_attrs.as_deref(),
                &filter_policy,
                &mut scratch,
                inherited,
            );
            trees.directory(
                b"",
                Some(&change.tree),
                parent_dir,
                record.foreign_entries(),
            )
        };
        match built {
            Ok(rebuilt_tree) => {
                if rebuilt_tree != parsed.tree {
                    warnings.push(format!(
                        "could not rebuild pruned Git commit {}: rebuilt tree {} did not match planned tree {}",
                        git_hex(&record.id),
                        git_hex(&rebuilt_tree),
                        git_hex(&parsed.tree)
                    ));
                    continue;
                }
                objects.writer.write(GitObjectType::Commit, &record.body)?;
                written_commits.insert(record.id.clone());
                known_records.insert(record.id.clone(), record);
            }
            Err(BuildError::Missing(reason)) => {
                warnings.push(format!(
                    "could not rebuild pruned Git commit {}: {reason}",
                    git_hex(&record.id)
                ));
            }
            Err(BuildError::Cli(err)) => return Err(err),
        }
    }
    objects.writer.flush()?;
    Ok(warnings)
}
