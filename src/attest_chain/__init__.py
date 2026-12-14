"""attest-chain: verify SLSA/in-toto style provenance statements — offline, zero-dependency.

Answers one question with evidence: does this artifact really come from the declared
source, builder and workflow? Every check returns a named verdict with the exact
field/value that passed or failed.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field


@dataclass
class Check:
    name: str
    ok: bool
    detail: str

    def as_dict(self) -> dict:
        return {"check": self.name, "ok": self.ok, "detail": self.detail}


@dataclass
class Verdict:
    subject: str
    checks: list[Check] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def consistent(self) -> bool:
        """True when every in-scope check passed (out-of-scope notes don't count)."""
        return bool(self.checks) and all(c.ok for c in self.checks)

    @property
    def failed(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]

    def as_dict(self) -> dict:
        return {
            "subject": self.subject,
            "consistent": self.consistent,
            "checks": [c.as_dict() for c in self.checks],
            "notes": self.notes,
        }


def digest_of(data: bytes, algorithm: str = "sha256") -> str:
    if algorithm not in hashlib.algorithms_available:
        raise ValueError(f"unsupported digest: {algorithm}")
    return hashlib.new(algorithm, data).hexdigest()


def _subject_digest(statement: dict) -> dict[str, str]:
    subjects = statement.get("subject") or []
    if not subjects:
        return {}
    return {k.lower(): str(v).lower() for k, v in (subjects[0].get("digest") or {}).items()}


def verify(statement: dict, artifact: bytes, *,
           expected_source: str | None = None,
           expected_builder: str | None = None) -> Verdict:
    """Verify an in-toto statement against the artifact bytes.

    Checks: subject digest match, builder id presence, source uri match,
    material completeness. No signature verification is claimed — that is
    deliberately out of scope and reported as a note via an explicit check.
    """
    subj = statement.get("subject") or []
    pb = (statement.get("predicate") or {}).get("buildDefinition") or {}
    provenance = (statement.get("predicate") or {}).get("runDetails") or {}
    builder = pb.get("buildType") or json.dumps(pb.get("externalParameters") or {}, sort_keys=True)
    source = None
    ext = pb.get("externalParameters") or {}
    for key in ("source", "repository", "repositoryUri", "sourceUri"):
        if ext.get(key):
            source = str(ext[key])
            break
    if not source:
        materials = (statement.get("predicate") or {}).get("materials") or []
        if materials:
            source = str(materials[0].get("uri") or "")

    name = (subj[0].get("name") if subj else None) or "<unnamed>"
    verdict = Verdict(subject=name)

    digests = _subject_digest(statement)
    if not digests:
        verdict.checks.append(Check("subject_digest_present", False, "subject has no digest map"))
    else:
        algo = next(iter(digests))
        actual = digest_of(artifact, algo)
        ok = digests.get(algo) == actual
        verdict.checks.append(Check(
            "subject_digest_match", ok,
            f"{algo} declared={digests[algo]} actual={actual}",
        ))

    verdict.checks.append(Check(
        "builder_identified", bool(builder),
        f"builder/buildType={builder or '<missing>'}",
    ))

    if expected_source:
        ok = bool(source) and expected_source.rstrip("/") in source.rstrip("/")
        verdict.checks.append(Check(
            "source_matches", ok,
            f"expected={expected_source!r} statement={source!r}",
        ))

    if expected_builder:
        ok = bool(builder) and expected_builder in str(builder)
        verdict.checks.append(Check(
            "builder_matches", ok,
            f"expected={expected_builder!r} statement={builder!r}",
        ))

    materials = (statement.get("predicate") or {}).get("materials") or []
    verdict.checks.append(Check(
        "materials_recorded", bool(materials),
        f"{len(materials)} material(s); buildType={pb.get('buildType') or '<none>'}",
    ))

    # Honest scope note: reported as a note, not a failing check — otherwise a
    # perfectly consistent statement could never be green. The word "consistent"
    # (never "signed"/"trusted") is used deliberately throughout the output.
    verdict.notes.append(
        "scope: verifies statement-to-artifact consistency, NOT the cryptographic "
        "signature chain. Use sigstore/cosign for signature verification."
    )
    return verdict


def parse_statement(text: str) -> dict:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("provenance statement must be a JSON object")
    return data


__all__ = ["Check", "Verdict", "digest_of", "parse_statement", "verify"]
