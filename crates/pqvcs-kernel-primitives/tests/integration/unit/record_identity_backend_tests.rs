use pqvcs_kernel_primitives::crypto::KeyId;
use pqvcs_kernel_primitives::crypto::PublicKey;
use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
use pqvcs_kernel_primitives::error::DecodeError;
use pqvcs_kernel_primitives::record::identity::{
    ApprovalRecord, ApproverRole, IdentityChange, IdentityRecord,
};
use pqvcs_kernel_primitives::record::SignedHeader;

use pqvcs_kernel_primitives::crypto::{Profile, SigAlgorithm};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::Payload;

fn header(profile: Profile) -> SignedHeader {
    match profile {
        Profile::Strict => SignedHeader {
            profile,
            alg: SigAlgorithm::MlDsa87,
            component_key_ids: vec![KeyId([2; 48])],
        },
        Profile::Default => SignedHeader {
            profile,
            alg: SigAlgorithm::InterimMlDsa87EcdsaP384,
            component_key_ids: vec![KeyId([2; 48]), KeyId([3; 48])],
        },
    }
}

fn strict_key(fill: u8) -> PublicKey {
    PublicKey::strict(&[fill; 2592]).unwrap()
}

fn composite_key(alg: SigAlgorithm, fill: u8) -> PublicKey {
    let ecdsa = pqvcs_kernel_primitives::crypto::keys::test_ecdsa_point(fill);
    PublicKey::composite(alg, &[fill; 2592], &ecdsa).unwrap()
}

/// A record about `subject`, which must be the carried key's Key_ID when there is one.
fn identity(profile: Profile, change: IdentityChange) -> Payload<IdentityRecord> {
    let subject = change
        .public_key()
        .map_or(KeyId([7; 48]), PublicKey::key_id);
    Payload {
        header: header(profile),
        record: IdentityRecord {
            account: b"alice".to_vec(),
            subject,
            change,
            client_time: 9,
        },
    }
}

fn kinds(new_key: &dyn Fn(u8) -> PublicKey) -> Vec<IdentityChange> {
    vec![
        IdentityChange::FirstDeviceEnrollment {
            public_key: new_key(1),
        },
        IdentityChange::DeviceAddition {
            public_key: new_key(2),
        },
        IdentityChange::Rotation {
            public_key: new_key(3),
            retired: KeyId([8; 48]),
        },
        IdentityChange::Expiry,
        IdentityChange::Revocation {
            suspected_compromise: None,
        },
        IdentityChange::Revocation {
            suspected_compromise: Some(0),
        },
        IdentityChange::Revocation {
            suspected_compromise: Some(u64::MAX),
        },
    ]
}

#[test]
fn every_kind_round_trips_with_typed_keys() {
    let rfc = |f| composite_key(SigAlgorithm::CompositeMlDsa87EcdsaP384, f);
    let interim = |f| composite_key(SigAlgorithm::InterimMlDsa87EcdsaP384, f);
    let cases: [(Profile, &dyn Fn(u8) -> PublicKey); 3] = [
        (Profile::Strict, &strict_key),
        (Profile::Default, &rfc),
        (Profile::Default, &interim),
    ];
    for (profile, new_key) in cases {
        let changes = kinds(new_key);
        let codes: Vec<u64> = changes.iter().map(IdentityChange::kind_code).collect();
        assert_eq!(codes, [1, 2, 3, 4, 5, 5, 5]);
        for change in changes {
            let p = identity(profile, change);
            let back = Payload::<IdentityRecord>::decode(&p.encode().unwrap()).unwrap();
            assert_eq!(back, p);
            if let Some(pk) = back.record.change.public_key() {
                assert_eq!(pk.alg(), p.record.change.public_key().unwrap().alg());
            }
        }
    }
}

/// An identity payload written field by field.
struct Raw<'a> {
    kind: u64,
    subject: [u8; 48],
    alg: &'a [u8],
    key: &'a [u8],
    retired: &'a [u8],
    flag: u64,
    time: u64,
}

impl Raw<'_> {
    fn encode(&self, profile: Profile) -> Vec<u8> {
        let mut e = Encoder::new(DomainTag::IDENTITY);
        header(profile).encode_into(&mut e);
        e.u64(self.kind);
        e.bytes(b"alice");
        e.bytes(&self.subject);
        e.bytes(self.alg);
        e.bytes(self.key);
        e.bytes(self.retired);
        e.u64(self.flag);
        e.u64(self.time);
        e.u64(9);
        e.finish().unwrap()
    }
}

#[test]
fn fields_must_match_the_kind() {
    let pk = strict_key(1);
    let key = pk.encode();
    let retired = [8u8; 48];
    let (r, r47): (&[u8], &[u8]) = (&retired, &retired[..47]);
    let raw = |kind, with_key: bool, retired, flag, time| Raw {
        kind,
        subject: pk.key_id().0,
        alg: if with_key { pk.alg().id() } else { b"" },
        key: if with_key { &key } else { b"" },
        retired,
        flag,
        time,
    };
    let bad = [
        (raw(0, true, b"", 0, 0), "identity kind"),
        (raw(6, true, b"", 0, 0), "identity kind"),
        (raw(1, false, b"", 0, 0), "identity fields for kind"),
        (raw(1, true, r, 0, 0), "identity fields for kind"),
        (raw(2, true, b"", 1, 5), "identity fields for kind"),
        (raw(3, true, b"", 0, 0), "identity fields for kind"),
        (raw(3, true, r47, 0, 0), "retired key id"),
        (raw(4, true, b"", 0, 0), "identity fields for kind"),
        (raw(5, false, r, 0, 0), "identity fields for kind"),
        (raw(5, false, b"", 0, 3), "suspected-compromise time"),
        (raw(5, false, b"", 2, 0), "suspected-compromise time"),
    ];
    for (raw, field) in bad {
        assert_eq!(
            Payload::<IdentityRecord>::decode(&raw.encode(Profile::Strict)),
            Err(DecodeError::InvalidValue { field }),
            "kind {}",
            raw.kind
        );
    }
    assert!(
        Payload::<IdentityRecord>::decode(&raw(5, false, b"", 1, 0).encode(Profile::Strict))
            .is_ok()
    );
    assert!(
        Payload::<IdentityRecord>::decode(&raw(2, true, b"", 0, 0).encode(Profile::Strict)).is_ok()
    );
}

#[test]
fn typed_key_must_match_the_subject_key_id() {
    let pk = strict_key(1);
    let key = pk.encode();
    let bytes = Raw {
        kind: 2,
        subject: strict_key(2).key_id().0,
        alg: pk.alg().id(),
        key: &key,
        retired: b"",
        flag: 0,
        time: 0,
    }
    .encode(Profile::Strict);
    assert_eq!(
        Payload::<IdentityRecord>::decode(&bytes),
        Err(DecodeError::InvalidValue {
            field: "subject public key"
        })
    );
}

#[test]
fn binding_is_taken_from_the_record_not_guessed() {
    // A composite key named with the interim ID, but the subject Key_ID is
    // the RFC-bound one: rejected, even though the other binding would match.
    let rfc = composite_key(SigAlgorithm::CompositeMlDsa87EcdsaP384, 4);
    let key = rfc.encode();
    let bytes = Raw {
        kind: 2,
        subject: rfc.key_id().0,
        alg: SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
        key: &key,
        retired: b"",
        flag: 0,
        time: 0,
    }
    .encode(Profile::Default);
    assert_eq!(
        Payload::<IdentityRecord>::decode(&bytes),
        Err(DecodeError::InvalidValue {
            field: "subject public key"
        })
    );
}

#[test]
fn typed_key_with_unknown_algorithm_or_wrong_length_is_rejected() {
    let pk = strict_key(1);
    let key = pk.encode();
    for (alg, key, field) in [
        (&b"ML-DSA-65"[..], &key[..], "public key algorithm"),
        (b"", &key[..], "public key algorithm"),
        (SigAlgorithm::MlDsa87.id(), &key[..2591], "public key"),
        (
            SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
            &key[..],
            "public key",
        ),
    ] {
        let bytes = Raw {
            kind: 1,
            subject: pk.key_id().0,
            alg,
            key,
            retired: b"",
            flag: 0,
            time: 0,
        }
        .encode(Profile::Strict);
        assert_eq!(
            Payload::<IdentityRecord>::decode(&bytes),
            Err(DecodeError::InvalidValue { field })
        );
    }
}

#[test]
fn typed_key_must_belong_to_the_records_profile() {
    let composite = composite_key(SigAlgorithm::InterimMlDsa87EcdsaP384, 5);
    let p = identity(
        Profile::Strict,
        IdentityChange::DeviceAddition {
            public_key: composite,
        },
    );
    assert_eq!(
        Payload::<IdentityRecord>::decode(&p.encode().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "public key profile"
        })
    );
    let p = identity(
        Profile::Default,
        IdentityChange::FirstDeviceEnrollment {
            public_key: strict_key(6),
        },
    );
    assert_eq!(
        Payload::<IdentityRecord>::decode(&p.encode().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "public key profile"
        })
    );
}

#[test]
fn approval_round_trips_and_rejects_unknown_roles() {
    for role in [ApproverRole::AccountDevice, ApproverRole::OrgAdmin] {
        let p = Payload {
            header: header(Profile::Strict),
            record: ApprovalRecord {
                approved: vec![5; 48],
                role,
                client_time: 3,
            },
        };
        assert_eq!(
            Payload::<ApprovalRecord>::decode(&p.encode().unwrap()).unwrap(),
            p
        );
    }
    assert_eq!(ApproverRole::AccountDevice.code(), 1);
    assert_eq!(ApproverRole::OrgAdmin.code(), 2);
    for code in [0, 3] {
        let mut e = Encoder::new(DomainTag::APPROVAL);
        header(Profile::Strict).encode_into(&mut e);
        e.bytes(&[5; 48]);
        e.u64(code);
        e.u64(3);
        assert_eq!(
            Payload::<ApprovalRecord>::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "approver role"
            })
        );
    }
}
