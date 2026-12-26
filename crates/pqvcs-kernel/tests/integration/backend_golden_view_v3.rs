//! Golden vectors for `pqvcs/view/v3` objects (`vectors/history/view-v3.txt`).

use pqvcs_kernel_test_support::vector_file::{parse, Case};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;

const VIEW_V3: &str = include_str!("../../vectors/history/view-v3.txt");

fn present_ids(case: &Case, prefix: &str) -> Vec<ObjectId> {
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(algs.len(), digests.len(), "{}: {prefix}", case.id);
    algs.iter()
        .zip(&digests)
        .map(|(a, d)| ObjectId::from_digest(HashAlgorithm::from_name(a).unwrap(), d).unwrap())
        .collect()
}

fn one_id(case: &Case, prefix: &str) -> ObjectId {
    let mut all = present_ids(case, prefix);
    assert_eq!(all.len(), 1, "{}: {prefix}", case.id);
    all.pop().unwrap()
}

#[test]
fn view_v3_vectors() {
    let cases = parse(VIEW_V3);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let branch_names = case.all("branch_name");
        let tag_names = case.all("tag_name");
        let workspace_names = case.all("workspace_name");
        let view = View::new_with_workspaces(
            one_id(case, "working_copy"),
            branch_names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "branch"))
                .collect(),
            tag_names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "tag"))
                .collect(),
            workspace_names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "workspace"))
                .collect(),
        )
        .unwrap();

        let enc = view.encode().unwrap();
        assert_eq!(
            hex::encode(&enc),
            hex::encode(case.one("encoding")),
            "{}: encoding",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha384.digest(&enc),
            case.one("sha384"),
            "{}: sha384",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(&enc),
            case.one("sha512"),
            "{}: sha512",
            case.id
        );
        assert_eq!(View::decode(&enc).unwrap(), view, "{}: decode", case.id);
    }
}
