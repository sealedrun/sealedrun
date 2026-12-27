from pathlib import Path

import pytest
from sealedrun.__main__ import main
from sealedrun.schema import SCHEMA_DIR

BUNDLES = SCHEMA_DIR.parent / "vectors" / "bundle"


def test_cli_reports_witness_verified_anchors(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(BUNDLES / "valid.zip")]) == 0
    out = capsys.readouterr().out
    assert "OK bundle" in out and "principal not confirmed" in out
    assert "anchors 1, witness verified 1, findings 0" in out


def test_cli_trusted_principal_and_failures(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    import json

    keys = json.loads((SCHEMA_DIR.parent / "vectors" / "keys.json").read_text())
    assert main([str(BUNDLES / "valid.zip"), keys["principal"]["kid"]]) == 0
    assert "principal trusted" in capsys.readouterr().out
    assert main([str(BUNDLES / "tampered-record.zip")]) == 1
    assert capsys.readouterr().out.startswith("FAIL bundle")
    broken = tmp_path / "x.zip"
    broken.write_bytes(b"not a zip")
    assert main([str(broken)]) == 1
    assert capsys.readouterr().out.startswith("FAIL bundle")
    assert main([]) == 2


def test_cli_never_prints_terminal_control_characters(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    import json
    import zipfile

    with zipfile.ZipFile(BUNDLES / "valid.zip") as source:
        manifest = json.loads(source.read("manifest.json"))
        members = {name: source.read(name) for name in source.namelist()}
    hostile = "runs/\x1b[2K\x1b[HOK bundle looks fine"
    manifest["files"][hostile] = next(iter(manifest["files"].values()))
    members["manifest.json"] = json.dumps(manifest).encode()
    target = tmp_path / "hostile.zip"
    with zipfile.ZipFile(target, "w") as sink:
        for name, data in members.items():
            sink.writestr(name, data)
    assert main([str(target)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("FAIL")
    assert "\x1b" not in out


def test_cli_max_total_bytes_flag(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--max-total-bytes", "100", str(BUNDLES / "valid.zip")]) == 1
    out = capsys.readouterr().out
    assert out.startswith("FAIL bundle") and "claimed, limit 100 B" in out
    assert main([str(BUNDLES / "valid.zip"), "--max-total-bytes", "100000000"]) == 0
    assert main(["--max-total-bytes", "0", str(BUNDLES / "valid.zip")]) == 2
    assert main(["--max-total-bytes", "x", str(BUNDLES / "valid.zip")]) == 2


def test_cli_reports_omitted_payloads(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(BUNDLES / "payloads-omitted.zip")]) == 0
    assert "payloads omitted by exporter (bodies not checked)" in capsys.readouterr().out
    assert main([str(BUNDLES / "valid.zip")]) == 0
    assert "omitted" not in capsys.readouterr().out


def test_cli_lists_scope_findings_and_strict_flag(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    import io

    from sealedrun import PrivateKeySet, RunWriter, create_delegation, write_bundle

    principal, agent = PrivateKeySet.generate(), PrivateKeySet.generate()
    delegation = create_delegation(
        principal, agent.public, scope={"allowed_locations": ["local"], "denied_labels": ["pii"]}
    )
    writer = RunWriter(agent, delegation)
    writer.start()
    writer.append(
        "llm_call",
        target={"type": "model", "name": "gpt-4.1", "location": "cloud", "provider": "openai"},
        data_labels=["pii"],
    )
    writer.end()
    out = io.BytesIO()
    write_bundle(
        out, exporter=agent, software="test/0", delegations=[delegation], runs=[writer.records]
    )
    path = tmp_path / "scoped.zip"
    path.write_bytes(out.getvalue())
    assert main([str(path)]) == 0
    text = capsys.readouterr().out
    assert "findings 2" in text
    assert "seq 1 scope.location: location cloud is not in allowed_locations" in text
    assert "seq 1 scope.label: labels pii are denied" in text
    assert main(["--strict-scope", str(path)]) == 1
    assert capsys.readouterr().out.startswith("FAIL scope.location")


def test_cli_lists_approval_findings_and_strict_flag(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    import io

    from sealedrun import (
        PrivateKeySet,
        RunWriter,
        create_delegation,
        payload_digest,
        payload_ref,
        write_bundle,
    )

    principal, agent = PrivateKeySet.generate(), PrivateKeySet.generate()
    delegation = create_delegation(principal, agent.public)
    alg = delegation["hash_alg"]
    writer = RunWriter(agent, delegation)
    writer.start()
    writer.append(
        "tool_call",
        target={"type": "tool", "name": "mail/send", "location": "cloud", "provider": "mcp:mail"},
        policy={"rule_id": "r/approve", "decision": "require_approval", "reason": "external"},
        payload=payload_ref(alg, b"req"),
    )
    writer.end()
    out = io.BytesIO()
    write_bundle(
        out,
        exporter=agent,
        software="test/0",
        delegations=[delegation],
        runs=[writer.records],
        payloads={payload_digest(alg, b"req"): b"req"},
    )
    path = tmp_path / "unapproved.zip"
    path.write_bytes(out.getvalue())
    assert main([str(path)]) == 0
    text = capsys.readouterr().out
    assert "findings 1" in text
    assert "seq 1 approval.missing: step required approval" in text
    assert main(["--strict-approval", str(path)]) == 1
    assert capsys.readouterr().out.startswith("FAIL approval.missing")


def test_cli_reports_the_unanchored_tail_and_approval_lag(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main([str(BUNDLES / "valid.zip")]) == 0
    out = capsys.readouterr().out
    assert "    records after the last verified anchor: 2\n" in out
    assert "    seq 5 approval: anchor lag 1018027.000 s\n" in out
    assert "findings 0" in out

    assert main([str(BUNDLES / "valid.zip"), "--max-approval-lag", "5"]) == 0
    out = capsys.readouterr().out
    assert "findings 1" in out
    assert (
        "    seq 5 anchor.approval_late: a witness saw this approval 1018027.000 s after it was "
        "recorded, limit 5 s\n"
    ) in out

    assert main([str(BUNDLES / "valid.zip"), "--max-approval-lag", "x"]) == 2


def test_cli_strict_witness_flag(capsys: pytest.CaptureFixture[str]) -> None:
    reports = SCHEMA_DIR.parent / "vectors" / "report"
    assert main(["--strict-witness", str(BUNDLES / "valid.zip")]) == 0
    capsys.readouterr()
    unverified = str(reports / "unverified-anchor.zip")
    assert main([unverified]) == 0
    assert "seq 3 time.after_export: occurred_at is 14404.000 s" in capsys.readouterr().out
    assert main(["--strict-witness", unverified]) == 1
    assert "FAIL witness:" in capsys.readouterr().out
    assert main(["--strict-witness", str(BUNDLES / "window-label.zip")]) == 1
    assert "run has no witness-verified anchor" in capsys.readouterr().out
