//! A pure reference model for undo (design.md, "Undo targets" and Property 15).
//!
//! The model knows nothing about production types. A file state is only a map
//! from a `/`-separated path to that file's bytes, a View is the index of one
//! such state, and an Operation is the small record needed to replay the
//! undo/redo marking rules.

use std::collections::BTreeMap;

/// A working-copy file state: regular file paths to their bytes.
pub type FileState = BTreeMap<Vec<u8>, Vec<u8>>;

/// An Operation type in the reference model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    /// Repository init (1).
    Init,
    /// Automatic snapshot (2).
    Snapshot,
    /// Save (3).
    Save,
    /// Undo (4).
    Undo,
    /// Restore (5).
    Restore,
    /// Agent run start (6).
    RunStart,
    /// Agent run end (7).
    #[allow(dead_code)]
    RunEnd,
    /// Undo by agent run (8).
    #[allow(dead_code)]
    UndoRun,
    /// Rescue (9).
    Rescue,
    /// Run closed after its wrapper died (10).
    RunClosed,
}

impl OpKind {
    /// The Operation type's number in the format.
    pub fn code(self) -> u64 {
        match self {
            Self::Init => 1,
            Self::Snapshot => 2,
            Self::Save => 3,
            Self::Undo => 4,
            Self::Restore => 5,
            Self::RunStart => 6,
            Self::RunEnd => 7,
            Self::UndoRun => 8,
            Self::Rescue => 9,
            Self::RunClosed => 10,
        }
    }

    /// Whether a plain `ord undo` may choose this type.
    fn plain_target(self) -> bool {
        matches!(
            self,
            Self::Snapshot | Self::Save | Self::Restore | Self::UndoRun
        )
    }
}

/// One Operation as the model replays it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelOp {
    /// The Operation type.
    pub kind: OpKind,
    /// The View before it, absent only for init.
    pub input_view: Option<usize>,
    /// The View after it.
    pub output_view: usize,
    /// The model position of its second input, when it has one.
    pub second_input: Option<usize>,
}

/// The result of `save`: the Operations it appended and the save-point number
/// a later restore can name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveResult {
    /// Positions of the appended Operations, in order.
    pub positions: Vec<usize>,
    /// The save Operation's position.
    pub op_position: usize,
    /// The save point's index in [`UndoModel::save_point_files`].
    pub save_point: usize,
}

/// The pure undo model: a list of View states and the Operation replay rules.
#[derive(Debug, Clone)]
pub struct UndoModel {
    views: Vec<FileState>,
    ops: Vec<ModelOp>,
    current_view: usize,
    disk: FileState,
    save_points: Vec<(usize, FileState)>,
}

impl Default for UndoModel {
    fn default() -> Self {
        Self::new()
    }
}

impl UndoModel {
    /// A repository whose init View is the empty state.
    pub fn new() -> Self {
        let empty = FileState::new();
        Self {
            views: vec![empty.clone()],
            ops: vec![ModelOp {
                kind: OpKind::Init,
                input_view: None,
                output_view: 0,
                second_input: None,
            }],
            current_view: 0,
            disk: empty,
            save_points: Vec::new(),
        }
    }

    /// Every Operation, in log order.
    pub fn ops(&self) -> &[ModelOp] {
        &self.ops
    }

    /// The current View's model index.
    pub fn current_view(&self) -> usize {
        self.current_view
    }

    /// The bytes the working copy should have now.
    pub fn disk(&self) -> &FileState {
        &self.disk
    }

    /// The file state of a save point created by `save`.
    pub fn save_point_files(&self, index: usize) -> Option<&FileState> {
        self.save_points.get(index).map(|(_, files)| files)
    }

    /// How many save points exist.
    pub fn save_point_count(&self) -> usize {
        self.save_points.len()
    }

    /// The file state of one View.
    pub fn view_files(&self, view: usize) -> &FileState {
        &self.views[view]
    }

    /// The current View's file state.
    pub fn current_files(&self) -> &FileState {
        self.view_files(self.current_view)
    }

    /// Writes bytes in the working-copy model. No Operation happens until the
    /// next writing command snapshots them.
    pub fn write(&mut self, path: &[u8], bytes: &[u8]) {
        self.disk.insert(path.to_vec(), bytes.to_vec());
    }

    /// Removes a file in the working-copy model.
    pub fn remove(&mut self, path: &[u8]) {
        self.disk.remove(path);
    }

    /// Whether a plain undo can do anything after the command's automatic
    /// Snapshot: either the unrecorded disk edit itself becomes a snapshot
    /// target, or an earlier target exists.
    pub fn plain_undo_possible(&self) -> bool {
        self.disk != *self.current_files() || self.undo_target().is_some()
    }

    /// Applies `ord save` and returns its Operation positions. The test always
    /// passes `--allow-empty`; the model cares about the Operation, not the
    /// pre-save refusal rule, which is outside Property 15.
    pub fn save(&mut self) -> SaveResult {
        let mut positions = Vec::new();
        self.snapshot(&mut positions);
        let input = self.current_view;
        let files = self.views[input].clone();
        let output = self.new_view(files.clone());
        let op_position = self.append(OpKind::Save, Some(input), output, None);
        self.current_view = output;
        positions.push(op_position);
        let save_point = self.save_points.len();
        self.save_points.push((op_position, files));
        SaveResult {
            positions,
            op_position,
            save_point,
        }
    }

    /// Applies `ord restore --from <save point> [paths...]`. An empty `paths`
    /// restores everything; otherwise each path names a file or directory
    /// subtree to replace.
    pub fn restore(&mut self, save_point: usize, paths: &[Vec<u8>]) -> Vec<usize> {
        let source = self
            .save_point_files(save_point)
            .unwrap_or_else(|| panic!("missing save point {save_point}"))
            .clone();
        let mut positions = Vec::new();
        self.snapshot(&mut positions);
        let input = self.current_view;
        let mut target = self.views[input].clone();
        if paths.is_empty() {
            target = source;
        } else {
            for path in paths {
                replace_path(
                    &mut target,
                    self.save_point_files(save_point).unwrap(),
                    path,
                );
            }
        }
        let output = self.new_view(target.clone());
        let pos = self.append(OpKind::Restore, Some(input), output, None);
        self.current_view = output;
        self.disk = target;
        positions.push(pos);
        positions
    }

    /// Applies plain `ord undo`. The returned positions are the automatic
    /// Snapshot, when one was needed, followed by the undo Operation.
    pub fn undo_plain(&mut self) -> Vec<usize> {
        let mut positions = Vec::new();
        self.snapshot(&mut positions);
        if let Some(target) = self.undo_target() {
            positions.push(self.record_undo(target));
        }
        positions
    }

    /// Applies `ord undo --op` naming the model Operation at `target`.
    pub fn undo_op(&mut self, target: usize) -> Vec<usize> {
        assert!(target < self.ops.len(), "undo target {target} missing");
        assert!(
            self.ops[target].input_view.is_some(),
            "undo target {target} has no input View"
        );
        let mut positions = Vec::new();
        self.snapshot(&mut positions);
        positions.push(self.record_undo(target));
        positions
    }

    /// Adds View-preserving rescue, run start and run closed Operations. They
    /// are part of the log the undo rules replay, but none is a plain target.
    pub fn inject_rescue_and_run_closed(&mut self) -> Vec<usize> {
        let view = self.current_view;
        let rescue = self.append(OpKind::Rescue, Some(view), view, None);
        let start = self.append(OpKind::RunStart, Some(view), view, None);
        let closed = self.append(OpKind::RunClosed, Some(view), view, Some(start));
        vec![rescue, start, closed]
    }

    /// The Operation a plain undo chooses now, computed only from the undo
    /// rules in the design: the latest snapshot, save, restore or undo-by-run
    /// Operation that is not undone.
    pub fn undo_target(&self) -> Option<usize> {
        let undone = self.undone_flags();
        self.ops
            .iter()
            .enumerate()
            .rev()
            .find(|(position, op)| !undone[*position] && op.kind.plain_target())
            .map(|(position, _)| position)
    }

    /// Replays every undo's marks and returns each Operation's undone flag.
    ///
    /// Naming a non-undo Operation at `x` in undo `u` marks every non-undo
    /// Operation in `x..u`. Naming an earlier undo `v` clears exactly the
    /// marks whose source is `v`; marks of other undos stay.
    pub fn undone_flags(&self) -> Vec<bool> {
        let mut marked_by: Vec<Vec<usize>> = vec![Vec::new(); self.ops.len()];
        for u in 0..self.ops.len() {
            if self.ops[u].kind != OpKind::Undo {
                continue;
            }
            let Some(x) = self.ops[u].second_input else {
                continue;
            };
            if x >= u {
                continue;
            }
            if self.ops[x].kind == OpKind::Undo {
                for marks in &mut marked_by {
                    marks.retain(|&by| by != x);
                }
            } else {
                for p in x..u {
                    if self.ops[p].kind != OpKind::Undo {
                        marked_by[p].push(u);
                    }
                }
            }
        }
        marked_by.iter().map(|marks| !marks.is_empty()).collect()
    }

    /// Records the automatic Snapshot when the working copy differs from the
    /// current View.
    fn snapshot(&mut self, positions: &mut Vec<usize>) {
        if self.disk == *self.current_files() {
            return;
        }
        let input = self.current_view;
        let output = self.new_view(self.disk.clone());
        let pos = self.append(OpKind::Snapshot, Some(input), output, None);
        self.current_view = output;
        positions.push(pos);
    }

    /// Records an undo of `target`: its output View is exactly the target's
    /// input View, not a new model View.
    fn record_undo(&mut self, target: usize) -> usize {
        let input = self.current_view;
        let output = self.ops[target]
            .input_view
            .unwrap_or_else(|| panic!("undo target {target} has no input View"));
        let pos = self.append(OpKind::Undo, Some(input), output, Some(target));
        self.current_view = output;
        self.disk = self.views[output].clone();
        pos
    }

    fn new_view(&mut self, files: FileState) -> usize {
        self.views.push(files);
        self.views.len() - 1
    }

    fn append(
        &mut self,
        kind: OpKind,
        input_view: Option<usize>,
        output_view: usize,
        second_input: Option<usize>,
    ) -> usize {
        let position = self.ops.len();
        self.ops.push(ModelOp {
            kind,
            input_view,
            output_view,
            second_input,
        });
        position
    }
}

/// Replaces `path`, or the whole subtree below it, in `target` with the
/// source state. This is the tree-level rule of `ord restore`: entries the
/// source lacks are removed, entries it has are copied, and a file may replace
/// a directory subtree or the reverse.
fn replace_path(target: &mut FileState, source: &FileState, path: &[u8]) {
    let removed: Vec<Vec<u8>> = target
        .keys()
        .filter(|key| under(key, path))
        .cloned()
        .collect();
    for key in removed {
        target.remove(&key);
    }
    for (key, bytes) in source {
        if under(key, path) {
            target.insert(key.clone(), bytes.clone());
        }
    }
}

/// Whether `path` is `prefix` itself or below it. The empty prefix is the
/// repository root and contains everything.
fn under(path: &[u8], prefix: &[u8]) -> bool {
    prefix.is_empty()
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.first() == Some(&b'/'))
}
