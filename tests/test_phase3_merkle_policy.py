"""Phase 3 tests for Merkle transparency log and formal policy engine."""

from __future__ import annotations

import hashlib

import pytest

from sentinel_pcc.merkle_ledger import (
    EMPTY_HASH,
    MerkleLedger,
    SignedTreeHead,
    hash_leaf,
    hash_node,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_signed_tree_head,
)
from sentinel_pcc.policy_engine import (
    PolicyContext,
    PolicyEngine,
    PolicyRule,
    check_sod,
    detect_policy_conflicts,
)


def _flip_hex_char(hex_str: str, pos: int = 0) -> str:
    """Flip the lowest bit of the nibble at index ``pos`` in a hex string."""
    val = int(hex_str[pos], 16) ^ 0x1
    return hex_str[:pos] + f"{val:x}" + hex_str[pos + 1 :]


class TestMerkleDomainSeparation:
    def test_leaf_and_node_domain_separation(self) -> None:
        raw = b"sentinel-event"
        assert hash_leaf(raw) == hashlib.sha256(b"\x00" + raw).digest()
        left = hash_leaf(b"a")
        right = hash_leaf(b"b")
        assert hash_node(left, right) == hashlib.sha256(b"\x01" + left + right).digest()
        assert hash_leaf(left + right) != hash_node(left, right)

    def test_empty_tree_root(self) -> None:
        ledger = MerkleLedger()
        assert len(ledger) == 0
        assert ledger.root_hash() == EMPTY_HASH.hex()


class TestMerkleInclusionProofs:
    @pytest.mark.parametrize("tree_size", [1, 2, 3, 7, 8, 64])
    def test_inclusion_proof_valid_for_all_leaves(self, tree_size: int) -> None:
        ledger = MerkleLedger()
        entries = [f"event-{i}".encode("utf-8") for i in range(tree_size)]
        receipts = [ledger.append(e, timestamp=1000.0 + i) for i, e in enumerate(entries)]

        assert len(ledger) == tree_size
        root = ledger.root_hash()
        assert receipts[-1].root_hash == root
        assert receipts[-1].tree_size == tree_size

        for i, payload in enumerate(entries):
            proof = ledger.inclusion_proof(i)
            assert verify_inclusion_proof(payload, i, proof, root) is True
            assert verify_inclusion_proof(
                payload, i, proof.audit_path, root, tree_size=tree_size
            ) is True

            # Single-bit tamper on leaf data must fail
            tampered_leaf = bytes([payload[0] ^ 0x01]) + payload[1:]
            assert verify_inclusion_proof(tampered_leaf, i, proof, root) is False

            # Single-bit tamper on expected root must fail
            tampered_root = _flip_hex_char(root, pos=0)
            assert verify_inclusion_proof(payload, i, proof, tampered_root) is False

            # Single-bit tamper on each sibling hash must fail
            for s_idx in range(len(proof.audit_path)):
                tampered_path = list(proof.audit_path)
                tampered_path[s_idx] = _flip_hex_char(tampered_path[s_idx], pos=0)
                assert (
                    verify_inclusion_proof(
                        payload, i, tampered_path, root, tree_size=tree_size
                    )
                    is False
                )

    def test_inclusion_proof_is_logarithmic(self) -> None:
        ledger = MerkleLedger()
        for i in range(64):
            ledger.append(f"entry-{i}")
        proof = ledger.inclusion_proof(42)
        assert len(proof.audit_path) == 6  # log2(64)

    def test_inclusion_proof_rejects_wrong_index(self) -> None:
        ledger = MerkleLedger()
        for i in range(7):
            ledger.append(f"entry-{i}")
        root = ledger.root_hash()
        proof = ledger.inclusion_proof(2)
        assert verify_inclusion_proof("entry-2", 3, proof.audit_path, root, tree_size=7) is False

    def test_inclusion_proof_out_of_range_raises(self) -> None:
        ledger = MerkleLedger()
        ledger.append("only")
        with pytest.raises(IndexError):
            ledger.inclusion_proof(1)
        with pytest.raises(ValueError):
            ledger.inclusion_proof(0, tree_size=2)


class TestMerkleSignedTreeHead:
    def test_sth_sign_and_verify(self) -> None:
        ledger = MerkleLedger()
        for i in range(7):
            ledger.append(f"log-{i}")
        secret = "super-secret-hmac-key"
        sth = ledger.signed_tree_head(secret, timestamp=1700000000.5)

        assert sth.tree_size == 7
        assert sth.root_hash == ledger.root_hash()
        assert verify_signed_tree_head(sth, secret) is True
        assert verify_signed_tree_head(sth, "wrong-secret") is False

        tampered = SignedTreeHead(
            tree_size=sth.tree_size,
            root_hash=_flip_hex_char(sth.root_hash),
            timestamp=sth.timestamp,
            signature=sth.signature,
        )
        assert verify_signed_tree_head(tampered, secret) is False

    def test_sth_empty_secret_rejected(self) -> None:
        ledger = MerkleLedger()
        ledger.append("x")
        with pytest.raises(ValueError):
            ledger.signed_tree_head("")


class TestMerkleConsistencyProof:
    @pytest.mark.parametrize(
        ("first_size", "second_size"),
        [
            (0, 7),
            (1, 2),
            (1, 7),
            (2, 7),
            (3, 7),
            (4, 8),
            (7, 7),
            (7, 64),
            (8, 64),
            (31, 64),
        ],
    )
    def test_consistency_proof_valid_and_tamper_rejected(
        self, first_size: int, second_size: int
    ) -> None:
        ledger = MerkleLedger()
        roots: dict[int, str] = {0: EMPTY_HASH.hex()}
        for i in range(1, second_size + 1):
            receipt = ledger.append(f"item-{i}")
            roots[i] = receipt.root_hash

        proof = ledger.consistency_proof(first_size, second_size)
        assert (
            verify_consistency_proof(
                first_size, roots[first_size], second_size, roots[second_size], proof
            )
            is True
        )

        # Tampered root must fail (for first_size == 0, any second_root extends EMPTY_HASH)
        if first_size == 0:
            tampered_first = _flip_hex_char(roots[first_size])
            assert (
                verify_consistency_proof(
                    first_size, tampered_first, second_size, roots[second_size], proof
                )
                is False
            )
        else:
            tampered_second = _flip_hex_char(roots[second_size])
            assert (
                verify_consistency_proof(
                    first_size, roots[first_size], second_size, tampered_second, proof
                )
                is False
            )

        # Tampered proof node (when non-empty) must fail
        if proof.proof_path:
            bad_path = list(proof.proof_path)
            bad_path[0] = _flip_hex_char(bad_path[0])
            assert (
                verify_consistency_proof(
                    first_size, roots[first_size], second_size, roots[second_size], bad_path
                )
                is False
            )


class TestPolicyEngine:
    def test_default_deny_when_no_rule_matches(self) -> None:
        engine = PolicyEngine([])
        ctx = PolicyContext(
            environment="prod",
            fault_domain="eu-west-1",
            action_type="restart_pod",
            blast_radius_pct=10.0,
        )
        decision = engine.evaluate(ctx)
        assert decision.effect == "deny"
        assert decision.matched_rule_id is None
        assert decision.require_hitl is False

    def test_priority_and_fail_closed_precedence(self) -> None:
        rules = [
            PolicyRule(rule_id="r-allow-low", effect="allow", priority=10),
            PolicyRule(rule_id="r-hitl-mid", effect="require_hitl", priority=20),
            PolicyRule(rule_id="r-allow-mid", effect="allow", priority=20),
            PolicyRule(rule_id="r-deny-high", effect="deny", priority=30, environments=("prod",)),
        ]
        engine = PolicyEngine(rules)

        prod_ctx = PolicyContext(
            environment="prod", fault_domain="us-east-1", action_type="rollback", blast_radius_pct=5.0
        )
        prod_decision = engine.evaluate(prod_ctx)
        assert prod_decision.effect == "deny"
        assert prod_decision.matched_rule_id == "r-deny-high"
        assert prod_decision.require_hitl is False

        staging_ctx = PolicyContext(
            environment="staging", fault_domain="us-east-1", action_type="rollback", blast_radius_pct=5.0
        )
        staging_decision = engine.evaluate(staging_ctx)
        assert staging_decision.effect == "require_hitl"
        assert staging_decision.matched_rule_id == "r-hitl-mid"
        assert staging_decision.require_hitl is True

    def test_blast_radius_scoping(self) -> None:
        rules = [
            PolicyRule(
                rule_id="allow-small",
                effect="allow",
                environments=("prod",),
                max_blast_radius_pct=15.0,
                priority=10,
            ),
            PolicyRule(
                rule_id="hitl-all",
                effect="require_hitl",
                environments=("prod",),
                priority=5,
            ),
        ]
        engine = PolicyEngine(rules)
        small = PolicyContext(
            environment="prod", fault_domain="az-a", action_type="drain", blast_radius_pct=15.0
        )
        large = PolicyContext(
            environment="prod", fault_domain="az-a", action_type="drain", blast_radius_pct=15.1
        )
        assert engine.evaluate(small).effect == "allow"
        assert engine.evaluate(large).effect == "require_hitl"

    def test_sod_enforcement(self) -> None:
        ok, _ = check_sod("alice", "bob")
        assert ok is True
        ok, _ = check_sod("alice", "ALICE")
        assert ok is False
        ok, _ = check_sod("alice", None)
        assert ok is False

        engine = PolicyEngine(
            [
                PolicyRule(
                    rule_id="prod-allow-sod",
                    effect="allow",
                    environments=("prod",),
                    require_sod=True,
                    priority=10,
                )
            ]
        )
        self_approve = PolicyContext(
            environment="prod",
            fault_domain="az-a",
            action_type="scale",
            requestor="alice",
            approver="alice",
        )
        missing_approver = PolicyContext(
            environment="prod",
            fault_domain="az-a",
            action_type="scale",
            requestor="alice",
            approver=None,
        )
        valid_sod = PolicyContext(
            environment="prod",
            fault_domain="az-a",
            action_type="scale",
            requestor="alice",
            approver="bob",
        )
        assert engine.evaluate(self_approve).effect == "deny"
        assert engine.evaluate(missing_approver).effect == "deny"
        assert engine.evaluate(valid_sod).effect == "allow"

    def test_detect_policy_conflicts(self) -> None:
        rules = [
            PolicyRule(
                rule_id="allow-prod-az1",
                effect="allow",
                environments=("prod",),
                fault_domains=("az-1",),
                action_types=("restart",),
                priority=10,
            ),
            PolicyRule(
                rule_id="deny-prod-any",
                effect="deny",
                environments=("prod",),
                fault_domains=(),
                action_types=("restart",),
                priority=10,
            ),
            PolicyRule(
                rule_id="hitl-prod-az1",
                effect="require_hitl",
                environments=("prod",),
                fault_domains=("az-1",),
                action_types=("restart",),
                priority=10,
            ),
            # Non-conflicting: different fault domain
            PolicyRule(
                rule_id="deny-prod-az2",
                effect="deny",
                environments=("prod",),
                fault_domains=("az-2",),
                action_types=("restart",),
                priority=10,
            ),
            # Non-conflicting: different priority
            PolicyRule(
                rule_id="deny-prod-high",
                effect="deny",
                environments=("prod",),
                fault_domains=("az-1",),
                action_types=("restart",),
                priority=20,
            ),
        ]
        conflicts = detect_policy_conflicts(rules)
        pairs = {(c.rule_a_id, c.rule_b_id) for c in conflicts}
        assert ("allow-prod-az1", "deny-prod-any") in pairs
        assert ("allow-prod-az1", "hitl-prod-az1") in pairs
        assert ("allow-prod-az1", "deny-prod-az2") not in pairs
        assert ("allow-prod-az1", "deny-prod-high") not in pairs
        assert len(conflicts) == 2
