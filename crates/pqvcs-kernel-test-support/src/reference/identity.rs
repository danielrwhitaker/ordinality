//! Reference identity models, written from requirements.md (11.2, 11.7 to
//! 11.11) and design.md ("Identity and delegation checks", "Path patterns",
//! "Delegation coverage"), plus the authorization rules for rotation, expiry
//! and revocation recorded for task 11.1. Nothing here calls the kernel.
//!
//! The models are deliberately naive: key state is found by scanning every
//! accepted event, and the path matcher is a direct recursion on the rules.

/// A Key_ID or account ID in the reference vocabulary.
pub type Id = Vec<u8>;

/// What an identity event does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// First-device enrollment of the subject key.
    Enroll,
    /// Device addition of the subject key.
    Add,
    /// Rotation: adds the subject key and retires `retired`.
    Rotate {
        /// The key retired.
        retired: Id,
    },
    /// Expiry of the subject key.
    Expire,
    /// Revocation of the subject key.
    Revoke {
        /// Suspected-compromise time, if any.
        compromise: Option<u64>,
    },
}

/// One approval: who signed it, whether its role is org admin, what it approves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The approval's signer.
    pub approver: Id,
    /// Role is org admin (otherwise account device).
    pub org_admin: bool,
    /// The approved Entry_ID.
    pub approved: Vec<u8>,
}

/// An identity record presented at an Identity_Log index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Identity_Log index.
    pub index: u64,
    /// The record's Entry_ID.
    pub entry_id: Vec<u8>,
    /// The account.
    pub account: Id,
    /// The subject key.
    pub subject: Id,
    /// What it does.
    pub kind: Kind,
    /// The key that signed it.
    pub signer: Id,
    /// Verified approvals logged before it.
    pub approvals: Vec<Approval>,
}

/// An organization recovery policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Admin keys (duplicates allowed; they count once).
    pub admins: Vec<Id>,
    /// Approvals needed.
    pub threshold: u32,
    /// Whether enrollment also needs admin approvals.
    pub require_admin_for_enrollment: bool,
}

/// Requirement 11.11: a policy is valid iff 0 < threshold <= number of distinct admins.
pub fn policy_valid(admins: &[Id], threshold: u32) -> bool {
    let mut distinct: Vec<&Id> = Vec::new();
    for a in admins {
        if !distinct.contains(&a) {
            distinct.push(a);
        }
    }
    threshold > 0 && (threshold as usize) <= distinct.len()
}

/// Key state in the reference vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Added before the position and not ended before it.
    Valid,
    /// Not added before the position.
    NotYetAdded,
    /// Revoked before the position.
    Revoked,
    /// Expired or retired before the position.
    Expired,
}

fn adds(e: &Event) -> bool {
    matches!(e.kind, Kind::Enroll | Kind::Add | Kind::Rotate { .. })
}

/// Requirement 11.9 by scanning: Valid iff added at an index < p and neither
/// revoked nor expired (or retired by a rotation) at an index < p. Revocation
/// wins over expiry.
pub fn state(accepted: &[Event], key: &[u8], p: u64) -> State {
    let added = accepted
        .iter()
        .any(|e| adds(e) && e.subject == key && e.index < p);
    if !added {
        return State::NotYetAdded;
    }
    let revoked = accepted
        .iter()
        .any(|e| matches!(e.kind, Kind::Revoke { .. }) && e.subject == key && e.index < p);
    if revoked {
        return State::Revoked;
    }
    let expired = accepted.iter().any(|e| {
        e.index < p
            && match &e.kind {
                Kind::Expire => e.subject == key,
                Kind::Rotate { retired } => retired == key,
                _ => false,
            }
    });
    if expired {
        State::Expired
    } else {
        State::Valid
    }
}

/// The account a key was added to.
pub fn account_of<'a>(accepted: &'a [Event], key: &[u8]) -> Option<&'a Id> {
    accepted
        .iter()
        .find(|e| adds(e) && e.subject == key)
        .map(|e| &e.account)
}

/// At least `threshold` distinct policy admins approved `entry_id` as org admins.
pub(crate) fn admins_approve(policy: &Policy, entry_id: &[u8], approvals: &[Approval]) -> bool {
    let mut seen: Vec<&Id> = Vec::new();
    for a in approvals {
        if a.org_admin
            && a.approved == entry_id
            && policy.admins.contains(&a.approver)
            && !seen.contains(&&a.approver)
        {
            seen.push(&a.approver);
        }
    }
    seen.len() >= policy.threshold as usize
}

/// The authorization predicate (Requirement 11.2 and the 11.1 rules): whether
/// `e` is accepted after the events in `accepted`.
pub fn authorized(accepted: &[Event], policy: &Policy, e: &Event) -> bool {
    if let Some(last) = accepted.last()
        && e.index <= last.index
    {
        return false;
    }
    let i = e.index;
    let admin_ok = admins_approve(policy, &e.entry_id, &e.approvals);
    let signer_ok = state(accepted, &e.signer, i) == State::Valid
        && account_of(accepted, &e.signer) == Some(&e.account);
    let either = signer_ok || admin_ok;
    let never_added = !accepted.iter().any(|x| adds(x) && x.subject == e.subject);
    let in_account = account_of(accepted, &e.subject) == Some(&e.account);
    match &e.kind {
        Kind::Enroll => {
            let account_has_keys = accepted.iter().any(|x| adds(x) && x.account == e.account);
            never_added
                && !account_has_keys
                && e.signer == e.subject
                && (!policy.require_admin_for_enrollment || admin_ok)
        }
        Kind::Add => never_added && either,
        Kind::Rotate { retired } => {
            never_added
                && state(accepted, retired, i) == State::Valid
                && account_of(accepted, retired) == Some(&e.account)
                && either
        }
        Kind::Expire => state(accepted, &e.subject, i) == State::Valid && in_account && either,
        Kind::Revoke { .. } => {
            matches!(
                state(accepted, &e.subject, i),
                State::Valid | State::Expired
            ) && in_account
                && either
        }
    }
}

/// Whether an Identity_Log can check `e`'s signature (Requirement 9.4 and
/// design.md "Action log", identity records): the signer must be a key the
/// log can name, which is the key `e` itself carries (enrollment, addition,
/// rotation), a key added by an earlier accepted event, or a policy admin key.
/// A log rejects an event whose signer it can't name, whatever the
/// authorization predicate says.
pub fn signer_known(accepted: &[Event], policy: &Policy, e: &Event) -> bool {
    let carried = adds(e) && e.signer == e.subject;
    let added = accepted.iter().any(|x| adds(x) && x.subject == e.signer);
    carried || added || policy.admins.contains(&e.signer)
}

/// Replays `events` in order and returns the accepted ones, with one flag per event.
pub fn replay(policy: &Policy, events: &[Event]) -> (Vec<Event>, Vec<bool>) {
    let mut accepted = Vec::new();
    let mut flags = Vec::new();
    for e in events {
        let ok = authorized(&accepted, policy, e);
        flags.push(ok);
        if ok {
            accepted.push(e.clone());
        }
    }
    (accepted, flags)
}

/// Requirement 11.10: an entry by `key` at `server_time` and `position` is
/// flagged iff some accepted revocation of `key` carries a compromise time
/// earlier than `server_time` and its index is not before `position`.
pub fn flagged(accepted: &[Event], key: &[u8], server_time: u64, position: u64) -> bool {
    accepted.iter().any(|e| match e.kind {
        Kind::Revoke {
            compromise: Some(since),
        } => e.subject == key && server_time > since && position <= e.index,
        _ => false,
    })
}

// ---- Paths and delegations -------------------------------------------------

/// `*` matches any run of bytes within a segment; other bytes match themselves.
fn glob(p: &[u8], t: &[u8]) -> bool {
    match p.split_first() {
        None => t.is_empty(),
        Some((b'*', rest)) => glob(rest, t) || (!t.is_empty() && glob(p, &t[1..])),
        Some((c, rest)) => t.first() == Some(c) && glob(rest, &t[1..]),
    }
}

fn match_segments(pat: &[&[u8]], path: &[&[u8]]) -> bool {
    match pat.split_first() {
        None => path.is_empty(),
        Some((seg, rest)) if *seg == b"**" => {
            match_segments(rest, path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        Some((seg, rest)) => {
            !path.is_empty() && glob(seg, path[0]) && match_segments(rest, &path[1..])
        }
    }
}

/// The path pattern rules, by direct recursion: split on `/`; `**` matches
/// zero or more whole segments; within a segment `*` matches any run of bytes.
pub fn path_matches(pattern: &[u8], path: &[u8]) -> bool {
    let pat: Vec<&[u8]> = pattern.split(|&b| b == b'/').collect();
    let segs: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    match_segments(&pat, &segs)
}

/// A delegation scope in the reference vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// Repository ID.
    pub repository: Vec<u8>,
    /// Path patterns.
    pub patterns: Vec<Vec<u8>>,
    /// Permitted action type codes.
    pub actions: Vec<u64>,
}

/// Seven days in milliseconds (Requirement 11.8).
pub(crate) const SEVEN_DAYS_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// What a delegation is for and what an agent action claims (Requirement 11.18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunBinding<'a> {
    /// The delegation's agent run ID.
    pub delegation_run: &'a [u8],
    /// The delegation's workload ID.
    pub workload: &'a [u8],
    /// The action's agent run ID, if it carries one.
    pub action_run: Option<&'a [u8]>,
    /// The action's device or workload ID.
    pub action_device: &'a [u8],
}

/// Requirements 11.7, 11.8 and 11.18: accepted iff the delegation lasts at
/// most 7 days, `not_before <= server_time <= expiry`, the action names the
/// delegation's agent run and workload, and some scope has the action's
/// repository, permits its action type, and has a pattern matching each of
/// its paths.
#[allow(clippy::too_many_arguments)]
pub fn delegation_covers(
    scopes: &[Scope],
    not_before: u64,
    expiry: u64,
    run: &RunBinding<'_>,
    repository: &[u8],
    action_type: u64,
    paths: &[Vec<u8>],
    server_time: u64,
) -> bool {
    let length_ok = expiry < not_before || expiry - not_before <= SEVEN_DAYS_MS;
    let in_window = not_before <= server_time && server_time <= expiry;
    let same_run = run.action_run == Some(run.delegation_run) && run.action_device == run.workload;
    let covered = scopes.iter().any(|s| {
        s.repository == repository
            && s.actions.contains(&action_type)
            && paths
                .iter()
                .all(|path| s.patterns.iter().any(|p| path_matches(p, path)))
    });
    length_ok && in_window && same_run && covered
}
