#!/usr/bin/env python3
"""Dependency qualification and integration-port registration tests for M8-0.3."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

from docs.m8 import integration_port_registration as ipr


def load_manifest() -> dict:
    return ipr.load_manifest(REPO)


def mutate_digest(value: str) -> str:
    replacement = "0" if value[-1] != "0" else "1"
    return value[:-1] + replacement


class IntegrationPortRegistrationPositiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_manifest()

    def test_repository_registration_map_validates(self) -> None:
        ipr.validate_manifest(self.manifest, REPO)

    def test_integrator_inventory_counts_and_boundary_are_explicit(self) -> None:
        self.assertEqual(52, len(self.manifest["ownership"]["ownedFiles"]))
        self.assertEqual(6, len(self.manifest["integrationPorts"]))
        self.assertEqual(2, len(self.manifest["dependencyQualification"]["cryptoProviders"]))
        self.assertEqual(2, len(self.manifest["dependencyQualification"]["transport"]["directDependencies"]))
        self.assertEqual(4, len(self.manifest["dependencyQualification"]["storage"]["directDependencies"]))
        self.assertEqual(10, len(self.manifest["dependencyQualification"]["storage"]["criticalTransitiveDependencies"]))
        self.assertEqual(5, len(self.manifest["dependencyQualification"]["storage"]["scopedSecondaryCrypto"]))
        self.assertTrue(self.manifest["boundary"]["syntheticOnly"])
        self.assertFalse(self.manifest["boundary"]["externalTenantData"])
        self.assertFalse(self.manifest["boundary"]["formatFreeze"])
        self.assertFalse(self.manifest["boundary"]["productionQualification"])
        self.assertEqual("hexagonal adapter contracts", self.manifest["portMeaning"]["kind"])
        self.assertEqual("not reserved by this artifact", self.manifest["portMeaning"]["networkSocketNumbers"])

    def test_provider_transport_and_storage_license_pins_are_recorded(self) -> None:
        dependency = self.manifest["dependencyQualification"]
        providers = {row["name"]: row for row in dependency["cryptoProviders"]}
        self.assertEqual("1.19.0", providers["aws-lc-rs"]["version"])
        self.assertEqual(["alloc", "aws-lc-sys", "prebuilt-nasm"], providers["aws-lc-rs"]["requestedFeatures"])
        self.assertIn("ISC", providers["aws-lc-rs"]["license"])
        self.assertEqual("0.47.0", providers["aws-lc-sys"]["version"])
        storage = {row["name"]: row for row in dependency["storage"]["directDependencies"]}
        self.assertEqual("0.19.15", storage["postgres"]["version"])
        self.assertEqual("0.5.3", storage["postgres-native-tls"]["version"])
        self.assertEqual("0.2.18", storage["native-tls"]["version"])
        scoped = {row["name"]: row for row in dependency["storage"]["scopedSecondaryCrypto"]}
        self.assertEqual(["postgres-protocol"], scoped["sha2"]["wrappers"])
        self.assertEqual(["postgres-protocol"], scoped["md-5"]["wrappers"])
        self.assertEqual(["postgres-protocol"], scoped["hmac"]["wrappers"])
        self.assertEqual(["native-tls"], scoped["openssl"]["wrappers"])
        self.assertEqual(["native-tls", "openssl"], scoped["openssl-sys"]["wrappers"])

    def test_shared_integration_ports_match_adapter_contract_rows(self) -> None:
        rows = {row["id"]: row for row in self.manifest["integrationPorts"]}
        self.assertEqual(
            {
                "storage-fs-floor",
                "hosted-archive-store",
                "hosted-state-store",
                "hosted-transport-operator",
                "service-clock-terms-source",
                "recovery-store-operations-sink",
            },
            set(rows),
        )
        self.assertEqual("StorageFs + FloorStorageFs", rows["storage-fs-floor"]["contract"])
        self.assertEqual("HostedTransport / OperatorTransport", rows["hosted-transport-operator"]["contract"])
        self.assertEqual("reserved-future", rows["service-clock-terms-source"]["reservationKind"])
        self.assertEqual(["M8-1.5"], rows["service-clock-terms-source"]["ownerTasks"])
        self.assertFalse(rows["service-clock-terms-source"]["simulationAllowedInProduction"])
        self.assertEqual([], rows["service-clock-terms-source"]["definitionPins"])
        self.assertEqual(2, len(rows["service-clock-terms-source"]["absentSymbols"]))

    def test_graph_proofs_record_default_verifier_and_simulator_boundaries(self) -> None:
        proofs = self.manifest["graphProofs"]
        self.assertTrue(proofs["defaultVerifier"]["hostedClientFeatureAbsent"])
        self.assertEqual([], proofs["defaultVerifier"]["normalBuildHostedEdges"])
        self.assertEqual([], proofs["defaultVerifier"]["forbiddenNormalDependencyClosure"])
        self.assertTrue(proofs["defaultVerifier"]["positiveControl"]["hostedClientCratePresent"])
        self.assertFalse(proofs["noSimulatorInProduction"]["productionClosureContainsSimulator"])
        self.assertEqual("ERR_SERVER_SIM_IN_PRODUCTION", proofs["noSimulatorInProduction"]["firewallViolation"])
        self.assertEqual("ERR_SIMULATION_ADAPTER_IN_PRODUCTION", proofs["noSimulatorInProduction"]["runtimeAdapterRefusal"]["error"])
        self.assertTrue(proofs["unapprovedGraphChanges"]["integratorOwnedPinDigestsEnforced"])

    def test_new_m8_files_use_lf_line_endings(self) -> None:
        for path in (
            REPO / "docs/m8/integration-port-registration-map.json",
            REPO / "docs/m8/integration_port_registration.py",
            REPO / "docs/m8/test_integration_port_registration.py",
        ):
            self.assertNotIn(b"\r\n", path.read_bytes(), path)


class IntegrationPortRegistrationNegativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.valid = load_manifest()

    def mutated(self) -> dict:
        return copy.deepcopy(self.valid)

    def assert_registration_error(self, manifest: dict, needle: str) -> None:
        with self.assertRaises(ipr.RegistrationError) as caught:
            ipr.validate_manifest(manifest, REPO)
        self.assertIn(needle, str(caught.exception))

    def test_refuses_missing_pin_target(self) -> None:
        manifest = self.mutated()
        manifest["ownership"]["ownedFiles"][0]["path"] = "docs/m8/definitely-missing-input.json"
        self.assert_registration_error(manifest, "missing pin target")

    def test_refuses_changed_pin_digest(self) -> None:
        manifest = self.mutated()
        pin = manifest["ownership"]["ownedFiles"][0]
        pin["sha384"] = mutate_digest(pin["sha384"])
        self.assert_registration_error(manifest, "changed pin digest")

    def test_refuses_changed_pin_byte_length(self) -> None:
        manifest = self.mutated()
        manifest["ownership"]["ownedFiles"][0]["bytes"] += 1
        self.assert_registration_error(manifest, "changed pin byte length")

    def test_refuses_path_traversal_in_pin(self) -> None:
        manifest = self.mutated()
        manifest["ownership"]["ownedFiles"][0]["path"] = "../outside-repo"
        self.assert_registration_error(manifest, "parent traversal")

    def test_refuses_duplicate_owned_file_path(self) -> None:
        manifest = self.mutated()
        manifest["ownership"]["ownedFiles"].append(copy.deepcopy(manifest["ownership"]["ownedFiles"][0]))
        self.assert_registration_error(manifest, "duplicate pin path")

    def test_refuses_unpinned_workspace_manifest(self) -> None:
        manifest = self.mutated()
        manifest["ownership"]["ownedFiles"] = [
            pin for pin in manifest["ownership"]["ownedFiles"]
            if pin["path"] != "crates/pqvcs-server-proofs/Cargo.toml"
        ]
        self.assert_registration_error(manifest, "does not pin every workspace manifest")

    def test_refuses_license_mutation(self) -> None:
        manifest = self.mutated()
        manifest["dependencyQualification"]["cryptoProviders"][0]["license"] = "MIT"
        self.assert_registration_error(manifest, "cryptoProviders.aws-lc-rs.license")

    def test_refuses_feature_universe_mutation(self) -> None:
        manifest = self.mutated()
        manifest["dependencyQualification"]["transport"]["directDependencies"][0]["approvedFeatures"] = ["alloc"]
        self.assert_registration_error(manifest, "transport.directDependencies.aws-lc-rs.approvedFeatures")

    def test_refuses_requested_feature_outside_approved_universe(self) -> None:
        manifest = self.mutated()
        row = manifest["dependencyQualification"]["transport"]["directDependencies"][0]
        row["requestedFeatures"] = row["requestedFeatures"] + ["unapproved-feature"]
        self.assert_registration_error(manifest, "requested feature outside approved universe")

    def test_refuses_independent_review_overclaim(self) -> None:
        manifest = self.mutated()
        manifest["dependencyQualification"]["review"]["independentReview"] = True
        self.assert_registration_error(manifest, "dependency review independentReview")

    def test_refuses_freeze_or_production_claim(self) -> None:
        for key in ("formatFreeze", "productionQualification"):
            manifest = self.mutated()
            manifest["boundary"][key] = True
            self.assert_registration_error(manifest, f"boundary.{key}")

    def test_refuses_network_socket_misinterpretation(self) -> None:
        manifest = self.mutated()
        manifest["portMeaning"]["networkSocketNumbers"] = "reserved localhost ports"
        self.assert_registration_error(manifest, "portMeaning.networkSocketNumbers")

    def test_refuses_default_verifier_hosted_driver_claim_change(self) -> None:
        manifest = self.mutated()
        manifest["graphProofs"]["defaultVerifier"]["hostedClientFeatureAbsent"] = False
        self.assert_registration_error(manifest, "defaultVerifier.hostedClientFeatureAbsent")

    def test_refuses_default_verifier_closure_overwrite(self) -> None:
        manifest = self.mutated()
        manifest["graphProofs"]["defaultVerifier"]["forbiddenNormalDependencyClosure"] = ["postgres"]
        self.assert_registration_error(manifest, "defaultVerifier.forbiddenNormalDependencyClosure")

    def test_refuses_positive_control_rewrite(self) -> None:
        manifest = self.mutated()
        manifest["graphProofs"]["defaultVerifier"]["positiveControl"]["hostedClientHostedNetNormalEdge"] = False
        self.assert_registration_error(manifest, "positiveControl.hostedClientHostedNetNormalEdge")

    def test_refuses_simulator_production_overclaim(self) -> None:
        manifest = self.mutated()
        manifest["graphProofs"]["noSimulatorInProduction"]["productionClosureContainsSimulator"] = True
        self.assert_registration_error(manifest, "noSimulator.productionClosureContainsSimulator")

    def test_refuses_simulator_compile_guard_pin_mutation(self) -> None:
        manifest = self.mutated()
        pin = manifest["graphProofs"]["noSimulatorInProduction"]["releaseCompileRefusal"]["pin"]
        pin["sha384"] = mutate_digest(pin["sha384"])
        self.assert_registration_error(manifest, "changed pin digest")

    def test_refuses_runtime_adapter_refusal_rewrite(self) -> None:
        manifest = self.mutated()
        manifest["graphProofs"]["noSimulatorInProduction"]["runtimeAdapterRefusal"]["error"] = "ERR_SIMULATION_ALLOWED"
        self.assert_registration_error(manifest, "runtimeAdapterRefusal.error")

    def test_refuses_graph_rejection_weakening(self) -> None:
        manifest = self.mutated()
        manifest["graphProofs"]["unapprovedGraphChanges"]["rejections"] = ["missing approved package"]
        self.assert_registration_error(manifest, "unapprovedGraphChanges.rejections")

    def test_refuses_secondary_crypto_wrapper_rewrite(self) -> None:
        manifest = self.mutated()
        rows = manifest["dependencyQualification"]["storage"]["scopedSecondaryCrypto"]
        row = next(row for row in rows if row["name"] == "openssl-sys")
        row["wrappers"] = ["openssl"]
        self.assert_registration_error(manifest, "storage.scopedSecondaryCrypto.openssl-sys.wrappers")

    def test_refuses_duplicate_critical_transitive_dependency(self) -> None:
        manifest = self.mutated()
        rows = manifest["dependencyQualification"]["storage"]["criticalTransitiveDependencies"]
        rows.append(copy.deepcopy(rows[0]))
        self.assert_registration_error(manifest, "duplicate dependency")

    def test_refuses_duplicate_scoped_secondary_crypto_row(self) -> None:
        manifest = self.mutated()
        rows = manifest["dependencyQualification"]["storage"]["scopedSecondaryCrypto"]
        rows.append(copy.deepcopy(rows[0]))
        self.assert_registration_error(manifest, "duplicate dependency")

    def test_refuses_unschemaed_top_level_claim(self) -> None:
        manifest = self.mutated()
        manifest["productionApproval"] = True
        self.assert_registration_error(manifest, "top-level registration map keys changed")

    def test_refuses_port_removal(self) -> None:
        manifest = self.mutated()
        manifest["integrationPorts"] = [
            row for row in manifest["integrationPorts"]
            if row["id"] != "service-clock-terms-source"
        ]
        self.assert_registration_error(manifest, "integrationPorts id set")

    def test_refuses_duplicate_port_id(self) -> None:
        manifest = self.mutated()
        manifest["integrationPorts"].append(copy.deepcopy(manifest["integrationPorts"][0]))
        self.assert_registration_error(manifest, "integrationPorts duplicate id")

    def test_refuses_port_owner_rewrite(self) -> None:
        manifest = self.mutated()
        row = next(row for row in manifest["integrationPorts"] if row["id"] == "hosted-transport-operator")
        row["ownerTasks"] = ["M8-1.4"]
        self.assert_registration_error(manifest, "ownerTasks")

    def test_refuses_future_port_implementation_overclaim(self) -> None:
        manifest = self.mutated()
        row = next(row for row in manifest["integrationPorts"] if row["id"] == "service-clock-terms-source")
        row["reservationKind"] = "existing-contract"
        self.assert_registration_error(manifest, "reservationKind")

    def test_refuses_future_symbol_inventory_rewrite(self) -> None:
        manifest = self.mutated()
        row = next(row for row in manifest["integrationPorts"] if row["id"] == "service-clock-terms-source")
        row["absentSymbols"][0]["symbols"] = []
        self.assert_registration_error(manifest, "absentSymbols")

    def test_refuses_simulation_in_production_flag(self) -> None:
        manifest = self.mutated()
        manifest["integrationPorts"][0]["simulationAllowedInProduction"] = True
        self.assert_registration_error(manifest, "simulationAllowedInProduction")

    def test_refuses_verification_command_rewrite(self) -> None:
        manifest = self.mutated()
        manifest["verification"]["FIREWALL"] = ["cargo check"]
        self.assert_registration_error(manifest, "verification.FIREWALL")


if __name__ == "__main__":
    unittest.main()
