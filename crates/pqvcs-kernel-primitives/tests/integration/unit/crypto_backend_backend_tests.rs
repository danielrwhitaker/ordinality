use pqvcs_kernel_primitives::crypto::backend::MlDsaBackend;
use pqvcs_kernel_primitives::crypto::keys::MLDSA87_PUBLIC_KEY_LEN;
use pqvcs_kernel_primitives::error::{PrimitiveError, SigError};

#[cfg(feature = "mldsa-context")]
use pqvcs_kernel_primitives::crypto::backend::AwsLcSysContextBackend;
use pqvcs_kernel_primitives::crypto::backend::{
    backend_of, default_backend, AwsLcRsBackend, MLDSA87_SIGNATURE_LEN,
};

const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

fn backends() -> Vec<&'static dyn MlDsaBackend> {
    #[allow(unused_mut)]
    let mut v: Vec<&'static dyn MlDsaBackend> = vec![&AwsLcRsBackend];
    #[cfg(feature = "mldsa-context")]
    v.push(&AwsLcSysContextBackend);
    v
}

#[test]
fn supports_context_reports_correctly() {
    assert!(!AwsLcRsBackend.supports_context());
    #[cfg(feature = "mldsa-context")]
    assert!(AwsLcSysContextBackend.supports_context());
}

#[test]
fn default_build_selects_the_spike_backend() {
    let b = default_backend();
    if cfg!(feature = "mldsa-context") {
        assert_eq!(b.name(), "aws-lc-sys-context");
        assert!(b.supports_context());
    } else {
        assert_eq!(b.name(), "aws-lc-rs");
        assert!(!b.supports_context());
    }
}

#[test]
fn each_backend_round_trips_with_an_empty_context() {
    for b in backends() {
        let sk = b.generate().unwrap();
        assert_eq!(backend_of(&sk).name(), b.name());
        let sig = b.sign(&sk, b"msg", b"").unwrap();
        assert_eq!(sig.len(), MLDSA87_SIGNATURE_LEN);
        b.verify(sk.public_key(), b"msg", &sig, b"").unwrap();
        assert_eq!(
            b.verify(sk.public_key(), b"msG", &sig, b""),
            Err(SigError::MlDsaFailed)
        );
        // Empty-context signatures interoperate across backends.
        for other in backends() {
            other.verify(sk.public_key(), b"msg", &sig, b"").unwrap();
        }
    }
}

#[test]
fn aws_lc_rs_backend_refuses_contexts() {
    let b = AwsLcRsBackend;
    let sk = b.generate().unwrap();
    assert!(matches!(
        b.sign(&sk, b"msg", LABEL),
        Err(PrimitiveError::ContextUnavailable)
    ));
    let sig = b.sign(&sk, b"msg", b"").unwrap();
    assert_eq!(
        b.verify(sk.public_key(), b"msg", &sig, LABEL),
        Err(SigError::MlDsaFailed)
    );
}

#[test]
fn every_backend_marks_an_overlong_context_malformed_on_verify() {
    let ctx = vec![0u8; 256];
    for b in backends() {
        let sk = b.generate().unwrap();
        let sig = b.sign(&sk, b"msg", b"").unwrap();
        assert_eq!(
            b.verify(sk.public_key(), b"msg", &sig, &ctx),
            Err(SigError::Malformed),
            "{}",
            b.name()
        );
    }
}

#[cfg(feature = "mldsa-context")]
#[test]
fn context_backend_applies_the_context() {
    let b = AwsLcSysContextBackend;
    let sk = b.generate().unwrap();
    let sig = b.sign(&sk, b"msg", LABEL).unwrap();
    b.verify(sk.public_key(), b"msg", &sig, LABEL).unwrap();
    assert_eq!(
        b.verify(sk.public_key(), b"msg", &sig, b""),
        Err(SigError::MlDsaFailed)
    );
    assert_eq!(
        AwsLcRsBackend.verify(sk.public_key(), b"msg", &sig, b""),
        Err(SigError::MlDsaFailed)
    );
}

#[cfg(feature = "mldsa-context")]
#[test]
fn backends_refuse_each_others_keys() {
    let rs_key = AwsLcRsBackend.generate().unwrap();
    let ctx_key = AwsLcSysContextBackend.generate().unwrap();
    assert!(matches!(
        AwsLcSysContextBackend.sign(&rs_key, b"m", b""),
        Err(PrimitiveError::InvalidParams(_))
    ));
    assert!(matches!(
        AwsLcRsBackend.sign(&ctx_key, b"m", b""),
        Err(PrimitiveError::InvalidParams(_))
    ));
}

#[test]
fn malformed_inputs_are_rejected() {
    for b in backends() {
        let sk = b.generate().unwrap();
        let sig = b.sign(&sk, b"m", b"").unwrap();
        let pk = sk.public_key();
        assert_eq!(
            b.verify(&pk[1..], b"m", &sig, b""),
            Err(SigError::Malformed)
        );
        assert_eq!(b.verify(pk, b"m", &sig[1..], b""), Err(SigError::Malformed));
        assert_eq!(b.verify(&[], b"m", &[], b""), Err(SigError::Malformed));
        assert!(b
            .verify(&[0; MLDSA87_PUBLIC_KEY_LEN], b"m", &sig, b"")
            .is_err());
    }
}

#[test]
fn sign_into_writes_verifiable_signature_and_checks_buffer_length() {
    for b in backends() {
        let sk = b.generate().unwrap();
        let mut buf = vec![0u8; MLDSA87_SIGNATURE_LEN];
        b.sign_into(&sk, b"msg", b"", &mut buf).unwrap();
        b.verify(sk.public_key(), b"msg", &buf, b"").unwrap();

        let mut short = vec![0u8; MLDSA87_SIGNATURE_LEN - 1];
        assert!(matches!(
            b.sign_into(&sk, b"msg", b"", &mut short),
            Err(PrimitiveError::InvalidParams(_))
        ));
        let mut long = vec![0u8; MLDSA87_SIGNATURE_LEN + 1];
        assert!(matches!(
            b.sign_into(&sk, b"msg", b"", &mut long),
            Err(PrimitiveError::InvalidParams(_))
        ));
    }
}
