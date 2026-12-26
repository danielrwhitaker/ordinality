use pqvcs_cli_engine::commands::pr::stack::order_stack_topologically;
use pqvcs_cli_engine::commands::pr::stack::split_description;
use pqvcs_kernel::hash::ObjectId;
use std::collections::HashSet;

use pqvcs_kernel::hash::HashAlgorithm;

fn fake_id(byte: u8) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).unwrap()
}

#[test]
fn orders_three_branch_stack_topologically_with_parent_bases() {
    let r1 = fake_id(1);
    let r2 = fake_id(2);
    let r3 = fake_id(3);

    // Provide branches out of alphabetical & topological order: top, bottom, middle.
    let items = vec![
        (
            "z-top".to_owned(),
            r3.clone(),
            HashSet::from([r1.clone(), r2.clone(), r3.clone()]),
        ),
        (
            "m-mid".to_owned(),
            r2.clone(),
            HashSet::from([r1.clone(), r2.clone()]),
        ),
        ("a-base".to_owned(), r1.clone(), HashSet::from([r1.clone()])),
    ];
    let ordered = order_stack_topologically(&items, "main");
    assert_eq!(ordered.len(), 3);
    assert_eq!(ordered[0].0, "a-base");
    assert_eq!(ordered[0].1, "main");
    assert_eq!(ordered[1].0, "m-mid");
    assert_eq!(ordered[1].1, "a-base");
    assert_eq!(ordered[2].0, "z-top");
    assert_eq!(ordered[2].1, "m-mid");
}

#[test]
fn splits_description_into_title_and_body() {
    assert_eq!(
        split_description("First line\n\nBody paragraph", "feat/x"),
        ("First line".to_owned(), "Body paragraph".to_owned())
    );
    assert_eq!(
        split_description("   ", "feat/x"),
        ("feat/x".to_owned(), String::new())
    );
}
