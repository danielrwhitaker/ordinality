//! Data structures representing sections of an `ord status` report.

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct ConflictItem {
    pub(super) path: Vec<u8>,
    pub(super) kind: &'static str,
    pub(super) origin: Option<&'static str>,
    pub(super) is_multi_sided: bool,
    pub(super) sides_count: usize,
    pub(super) bases_count: usize,
    pub(super) current_label: &'static str,
    pub(super) base_label: &'static str,
    pub(super) other_label: &'static str,
    pub(super) current_kind: &'static str,
    pub(super) base_kind: &'static str,
    pub(super) other_kind: &'static str,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct PathReason {
    pub(super) path: Vec<u8>,
    pub(super) reason: Vec<u8>,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct TooLargeItem {
    pub(super) path: Vec<u8>,
    pub(super) bytes: u64,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct RescueItem {
    pub(super) change_id: String,
    pub(super) change_id_prefix: String,
    pub(super) files_count: u64,
    pub(super) summary: String,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct PortabilityItem {
    pub path: Vec<u8>,
    pub reason: &'static str,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct SubmoduleItem {
    pub(super) path: Vec<u8>,
    pub(super) description: String,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct LfsMissingItem {
    pub path: Vec<u8>,
    pub(super) oid_prefix: String,
    pub(super) size: u64,
}
