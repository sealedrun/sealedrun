import json
from typing import Any

import pytest
from sealedrun import AnchorCheck, ApprovalAnchor, VerificationError, verify_run
from sealedrun.schema import SCHEMA_DIR
from sealedrun.timeutil import parse_timestamp
from sealedrun.trust import Witness

VECTORS = SCHEMA_DIR.parent / "vectors"


def load_coverage() -> tuple[list[Witness], dict[str, Any], list[dict[str, Any]]]:
    document = json.loads((VECTORS / "anchors" / "coverage.json").read_text())
    trust = [Witness.from_json(entry) for entry in document["trust"]]
    return trust, document["delegation"], document["cases"]


@pytest.mark.parametrize("case", load_coverage()[2], ids=lambda c: c["name"])
def test_coverage_vectors(case: dict[str, Any]) -> None:
    trust, delegation, _ = load_coverage()
    expected = case["expected"]

    def verify() -> Any:
        return verify_run(
            case["records"],
            {delegation["delegation_id"]: delegation},
            witnesses=trust if case["trusted"] else [],
            strict_witness=case["strict_witness"],
            max_approval_anchor_lag=case["max_approval_anchor_lag"],
        )

    if expected["error"] is not None:
        with pytest.raises(VerificationError) as failure:
            verify()
        assert failure.value.check == expected["error"]
        return
    report = verify()
    assert report.unanchored_records == expected["unanchored_records"]
    assert [{"seq": a.seq, "lag_ms": a.lag_ms} for a in report.approval_anchors] == expected[
        "approval_anchors"
    ]
    assert [{"check": f.check, "seq": f.seq} for f in report.findings] == expected["findings"]
    by_seq = {r["seq"]: r["record_id"] for r in case["records"]}
    assert all(a.record_id == by_seq[a.seq] for a in report.approval_anchors)
    assert all(f.record_id == by_seq[f.seq] for f in report.findings)


def test_late_finding_names_the_lag_and_the_limit() -> None:
    trust, delegation, cases = load_coverage()
    case = next(c for c in cases if c["name"] == "anchored-late")
    report = verify_run(
        case["records"],
        {delegation["delegation_id"]: delegation},
        witnesses=trust,
        max_approval_anchor_lag=5,
    )
    assert report.findings[0].reason == (
        "a witness saw this approval 600.000 s after it was recorded, limit 5 s"
    )
    assert report.approval_anchors == [ApprovalAnchor(1, case["records"][1]["record_id"], 600_000)]


def test_reference_run_coverage() -> None:
    records = [
        json.loads(line)
        for line in (VECTORS / "records" / "valid-run.jsonl").read_text().splitlines()
        if line
    ]
    delegation = json.loads((VECTORS / "delegations" / "valid.json").read_text())
    report = verify_run(records, {delegation["delegation_id"]: delegation})
    assert [(a.seq, a.lag_ms) for a in report.approval_anchors] == [(5, 1018027000)]
    assert report.unanchored_records == 2


def _case(name: str) -> tuple[list[Witness], dict[str, dict[str, Any]], dict[str, Any]]:
    trust, delegation, cases = load_coverage()
    return (
        trust,
        {delegation["delegation_id"]: delegation},
        next(c for c in cases if c["name"] == name),
    )


def test_strict_witness_fails_a_run_without_a_verified_anchor() -> None:
    trust, delegations, case = _case("strict-no-anchor")
    assert verify_run(case["records"], delegations, witnesses=trust).anchors == 0
    with pytest.raises(VerificationError) as failure:
        verify_run(case["records"], delegations, witnesses=trust, strict_witness=True)
    assert (failure.value.check, failure.value.seq) == ("witness", None)
    assert failure.value.reason == "run has no witness-verified anchor"


def test_record_dated_after_the_witness_time_is_a_finding() -> None:
    trust, delegations, case = _case("records-dated-after-the-witness-time")
    report = verify_run(case["records"], delegations, witnesses=trust)
    assert report.findings[1].reason == (
        "occurred_at is 18000.000 s after a witness saw a chain head that covers this record, "
        "allowance 300 s"
    )
    with pytest.raises(VerificationError) as failure:
        verify_run(case["records"], delegations, witnesses=trust, strict_witness=True)
    assert (failure.value.check, failure.value.seq) == ("time.after_witness", 0)


def test_anchor_checks_carry_the_witness_time_of_verified_anchors_only() -> None:
    trust, delegations, case = _case("anchored-at-once")
    approval = case["records"][2]
    report = verify_run(case["records"], delegations, witnesses=trust)
    assert [(c.seq, c.anchored_seq) for c in report.anchor_checks] == [(3, 2)]
    seen_at = report.anchor_checks[0].witnessed_at
    assert seen_at is not None
    lag = parse_timestamp(seen_at) - parse_timestamp(approval["occurred_at"])
    assert lag.total_seconds() == 2
    untrusted = verify_run(case["records"], delegations, witnesses=[])
    assert untrusted.anchor_checks == [AnchorCheck(3, 2, None)]
