import hashlib
import json
import subprocess
import sys

from attest_chain import digest_of, parse_statement, verify


def statement_for(artifact: bytes, source="https://github.com/acme/app", build="github-hosted"):
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "app.bin", "digest": {"sha256": hashlib.sha256(artifact).hexdigest()}}],
        "predicate": {
            "buildDefinition": {
                "buildType": f"https://slsa-framework.github.io/{build}",
                "externalParameters": {"source": source},
            },
            "runDetails": {"builder": {"id": "https://github.com/actions/runner"}},
            "materials": [{"uri": f"git+{source}", "digest": {"sha1": "deadbeef"}}],
        },
    }


def test_digest_of_known_value():
    assert digest_of(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_consistent_statement_is_green():
    artifact = b"hello artifact"
    v = verify(statement_for(artifact), artifact)
    assert v.consistent, [c.as_dict() for c in v.failed]
    assert not v.failed
    assert any("scope:" in n for n in v.notes)


def test_tampered_artifact_is_detected_with_evidence():
    artifact = b"original"
    v = verify(statement_for(artifact), b"tampered!!")
    assert not v.consistent
    d = next(c for c in v.failed if c.name == "subject_digest_match")
    assert "declared=" in d.detail and "actual=" in d.detail


def test_expected_source_and_builder_filters():
    artifact = b"x"
    v = verify(statement_for(artifact), artifact, expected_source="acme/app", expected_builder="github-hosted")
    assert v.consistent
    v2 = verify(statement_for(artifact), artifact, expected_source="evil/repo")
    assert not v2.consistent
    assert any(c.name == "source_matches" for c in v2.failed)


def test_two_formats_same_conclusion(tmp_path):
    artifact = b"format-parity"
    st = tmp_path / "s.json"
    st.write_text(json.dumps(statement_for(artifact)), encoding="utf-8")
    art = tmp_path / "a.bin"
    art.write_bytes(artifact)
    base = [sys.executable, "-m", "attest_chain", "--statement", str(st), "--artifact", str(art)]
    txt = subprocess.run(base + ["--format", "text"], capture_output=True, text=True, encoding="utf-8")
    js = subprocess.run(base + ["--format", "json"], capture_output=True, text=True, encoding="utf-8")
    assert txt.returncode == js.returncode == 0
    assert "CONSISTENT" in txt.stdout
    assert json.loads(js.stdout)["consistent"] is True


def test_gate_flag_exits_one_on_inconsistency(tmp_path):
    st = tmp_path / "s.json"
    st.write_text(json.dumps(statement_for(b"good")), encoding="utf-8")
    art = tmp_path / "a.bin"
    art.write_bytes(b"bad")
    cp = subprocess.run(
        [sys.executable, "-m", "attest_chain", "--statement", str(st), "--artifact", str(art),
         "--fail-on", "inconsistent"],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert cp.returncode == 1


def test_malformed_statement_rejected():
    try:
        parse_statement("[]")
    except ValueError:
        pass
    else:
        raise AssertionError("non-object statement must be rejected")

def test_missing_or_invalid_input_exits_two(tmp_path):
    from attest_chain.__main__ import main
    assert main(['--statement', str(tmp_path / 'missing-input'), '--artifact', str(tmp_path / 'missing-input')]) == 2
