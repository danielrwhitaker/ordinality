use pqvcs_build_firewall::capability::{
    BuildProfile, Capability, CapabilityManifest, StartupRefusal,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    RepoOpen,
    Keygen,
    NetworkDispatch,
    BodyStaging,
    LeaseAcquisition,
}

#[test]
fn at_c20_unbuilt_feature_refusal_precedes_every_effect() {
    let manifest = CapabilityManifest::new(BuildProfile::Debug, []).unwrap();
    for effect in [
        Effect::RepoOpen,
        Effect::Keygen,
        Effect::NetworkDispatch,
        Effect::BodyStaging,
        Effect::LeaseAcquisition,
    ] {
        let mut effects = Vec::new();
        let result = manifest.run(Capability::ServerHttp, |_| effects.push(effect));
        let refusal = result.unwrap_err();
        assert_eq!(refusal.capability(), Capability::ServerHttp);
        assert_eq!(refusal.status(), 501);
        assert_eq!(refusal.code(), "ERR_NOT_BUILT");
        assert!(effects.is_empty());
    }
    assert!(!manifest.advertised().contains(&Capability::ServerHttp));
}

#[test]
fn at_c20_release_test_doubles_are_refused_at_startup() {
    for capability in [
        Capability::TestRootSigner,
        Capability::SimFs,
        Capability::SimSigner,
        Capability::ServerSim,
    ] {
        let refusal = CapabilityManifest::new(BuildProfile::Release, [capability]).unwrap_err();
        assert_eq!(refusal, StartupRefusal::TestDoubleInRelease { capability });
    }
}

#[test]
fn active_capabilities_are_the_only_advertised_capabilities() {
    let manifest = CapabilityManifest::new(BuildProfile::Debug, [Capability::ServerHttp]).unwrap();
    assert_eq!(manifest.advertised(), vec![Capability::ServerHttp]);
    let permit = manifest.enter(Capability::ServerHttp).unwrap();
    assert_eq!(permit.capability(), Capability::ServerHttp);
}
