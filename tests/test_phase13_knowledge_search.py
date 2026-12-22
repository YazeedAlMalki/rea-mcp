"""Phase 13.3: the read-only ``knowledge_search`` capability (search of the playbooks, built-in notes and the corpus)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from test_phase3 import Rig, err, fact_args, frag, text_of
from test_phase13_search import DOCUMENTS, fixture_corpus

from rea_mcp.core.models import Capability, ErrorCategory, QueryRequest
from rea_mcp.core.router import CapabilityRouter
from rea_mcp.core.security import Authorizer, AuditLog, DenyAllConsent, RedactionPipeline, SecurityPolicy
from rea_mcp.evidence.engine import EvidenceEngine
from rea_mcp.registry.catalog import Catalog


class KnowledgeRig(Rig):
    """The evidence rig, with the search catalog handed to the engine as the server does."""

    def __init__(self, root: Path, catalog: Catalog | None) -> None:
        super().__init__(root)
        self.engine = EvidenceEngine(self.policy, catalog)
        self.router = CapabilityRouter(
            backends=[self.engine, self.ida],
            authorizer=Authorizer(self.policy, AuditLog(None), DenyAllConsent()),
            redaction=RedactionPipeline.from_policy(self.policy, {}),
            cursor_key=b"k" * 32,
        )


def build(tmp_path: Path, *, corpus: bool = True) -> KnowledgeRig:
    root = fixture_corpus(tmp_path) if corpus else None
    return KnowledgeRig(tmp_path, Catalog.build(root, [tmp_path.resolve()], lambda s: s))


def ask(query: str, **extra: object) -> dict[str, object]:
    return {"capability": "knowledge_search", "query": query, **extra}


def test_a_search_returns_ranked_playbooks_notes_and_documents_with_their_uris(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = build(tmp_path)
        out = await rig.q(ask("find AES encryption routines and hard-coded keys in a binary"))
        assert out.status == "ok", out
        body = text_of(out)
        assert "rea://prompts/crypto-audit" in body
        assert "rea://cases/crypto/hard-coded-keys" in body

    asyncio.run(scenario())


def test_limit_caps_the_number_of_results_and_the_default_is_five(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = build(tmp_path)
        few = await rig.q(ask("binary analysis notes", limit=2))
        many = await rig.q(ask("binary analysis notes"))
        assert len(few.fragments) <= 2 and 2 <= len(many.fragments) <= 5

    asyncio.run(scenario())


def test_works_with_no_corpus_mounted_because_the_playbooks_are_always_there(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = build(tmp_path, corpus=False)
        out = await rig.q(ask("how do I review the evidence ledger and promote hypotheses"))
        assert out.status == "ok" and "rea://prompts/evidence-review" in text_of(out)

    asyncio.run(scenario())


@pytest.mark.parametrize("bad", [
    ask(""), ask("x" * 201), ask("aes", limit=0), ask("aes", limit=11), ask("aes", limit="3"), ask("aes", extra=1),
    {"capability": "knowledge_search"},
])
def test_invalid_arguments_are_refused_before_anything_runs(bad: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        QueryRequest.model_validate_json(json.dumps({"args": bad, "control": {}}))


def test_a_query_of_only_punctuation_is_refused_cleanly(tmp_path: Path) -> None:
    async def scenario() -> None:
        out = await build(tmp_path).q(ask("?!?! ... ---"))
        assert out.status == "error" and err(out) is ErrorCategory.INVALID_REQUEST

    asyncio.run(scenario())


def test_search_operators_in_the_query_do_not_error_through_the_tool(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = build(tmp_path)
        for query in ('aes AND "rsa', "NEAR(aes rsa)", "title:aes OR *", "-aes"):
            out = await rig.q(ask(query))
            assert out.status in {"ok", "error"}
            if out.status == "error":
                assert err(out) is ErrorCategory.INVALID_REQUEST

    asyncio.run(scenario())


def test_a_search_result_is_not_evidence_and_cannot_be_cited_in_a_fact(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = build(tmp_path)
        out = await rig.q(ask("aes"))
        assert out.status == "ok" and out.fragments
        rejected = await rig.m(fact_args("the binary uses AES", frag(out.fragments[0].hash)))
        assert err(rejected) is ErrorCategory.EVIDENCE_REJECTED

    asyncio.run(scenario())


def test_the_engine_does_not_claim_the_capability_without_a_catalog(tmp_path: Path) -> None:
    policy = SecurityPolicy.from_environ({"REA_ALLOWED_ROOTS": str(tmp_path)})
    assert EvidenceEngine(policy).supports(Capability.KNOWLEDGE_SEARCH) is False
    assert EvidenceEngine(policy, Catalog.build(None, [], lambda s: s)).supports(Capability.KNOWLEDGE_SEARCH) is True


def test_the_fixture_corpus_is_what_the_tests_think_it_is(tmp_path: Path) -> None:
    assert Catalog.build(fixture_corpus(tmp_path), [tmp_path.resolve()], lambda s: s).document_count() == len(DOCUMENTS)


def test_the_doctor_checks_that_knowledge_search_answers(tmp_path: Path) -> None:
    from rea_mcp import doctor

    checks = asyncio.run(doctor.smoke_test({"REA_ALLOWED_ROOTS": str(tmp_path)}))
    found = [c for c in checks if c.name == "knowledge search"]
    assert len(found) == 1 and found[0].ok, checks
    assert "FTS5" in found[0].detail and "evidence-review" in found[0].detail
