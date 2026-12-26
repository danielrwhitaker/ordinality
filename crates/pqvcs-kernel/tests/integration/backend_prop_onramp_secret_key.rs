//! Property 5 of the signing on-ramp (design.md, "Correctness Properties").

use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::crypto::{verify_signature, SecretKey};
use pqvcs_kernel::KernelError;
use proptest::prelude::*;
use proptest::sample::Index;
use strategies::{exportable_key, secret_key_alg};

/// One single-character change to a Secret_Key_Text.
#[derive(Debug, Clone)]
enum Edit {
    Substitute(Index, char),
    Insert(Index, char),
    Delete(Index),
}

/// Characters to put in: other hex digits, near misses (uppercase hex,
/// separators, line endings, NUL, non-ASCII) and any character at all.
fn edit_char() -> impl Strategy<Value = char> {
    prop_oneof![
        3 => prop::sample::select("0123456789abcdef".chars().collect::<Vec<_>>()),
        2 => prop::sample::select("ABCDEFGgz:-_ \n\r\t\0é".chars().collect::<Vec<_>>()),
        1 => any::<char>(),
    ]
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<Index>(), edit_char()).prop_map(|(i, c)| Edit::Substitute(i, c)),
        (any::<Index>(), edit_char()).prop_map(|(i, c)| Edit::Insert(i, c)),
        any::<Index>().prop_map(Edit::Delete),
    ]
}

/// The edited text, or `None` when the edit changes nothing or only appends
/// one line ending, which the format allows.
fn apply(text: &str, edit: &Edit) -> Option<String> {
    let mut chars: Vec<char> = text.chars().collect();
    match edit {
        Edit::Substitute(i, c) => {
            let p = i.index(chars.len());
            if chars[p] == *c {
                return None;
            }
            chars[p] = *c;
        }
        Edit::Insert(i, c) => {
            let p = i.index(chars.len() + 1);
            if p == chars.len() && *c == '\n' {
                return None;
            }
            chars.insert(p, *c);
        }
        Edit::Delete(i) => {
            chars.remove(i.index(chars.len()));
        }
    }
    Some(chars.into_iter().collect())
}

proptest! {
    // Each case generates and signs with a key.
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100)))]

    // Feature: signing-onramp, Property 5: Secret keys round trip exactly and reject any change
    #[test]
    fn prop_5_secret_keys_round_trip_exactly_and_reject_any_change(
        alg in secret_key_alg(),
        edits in prop::collection::vec(edit(), 1..8),
        payload in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let (pair, secret) = exportable_key(alg);
        let text = secret.to_text().unwrap();
        let text = text.as_str();

        for accepted in [text.to_owned(), format!("{text}\n"), format!("{text}\r\n")] {
            let loaded = SecretKey::from_text(&accepted).unwrap();
            prop_assert_eq!(&loaded, &secret);
            let rebuilt = loaded.key_pair().unwrap();
            prop_assert_eq!(rebuilt.key_id(), pair.key_id());
            prop_assert_eq!(rebuilt.alg(), alg);
            prop_assert_eq!(rebuilt.public(), pair.public());
            let sig = rebuilt.sign(&payload).unwrap();
            prop_assert!(verify_signature(pair.public(), &payload, &sig).is_ok());
        }

        for e in &edits {
            if let Some(changed) = apply(text, e) {
                let r = SecretKey::from_text(&changed);
                prop_assert!(
                    matches!(r, Err(KernelError::SecretKey(_))),
                    "{:?} gave {:?}", e, r.map(|k| k.key_id())
                );
            }
        }
    }
}
