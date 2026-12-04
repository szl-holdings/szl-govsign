# SPDX-License-Identifier: Apache-2.0
# (c) 2026 SZL Holdings - Stephen P. Lutar - ORCID 0009-0001-0110-4173
"""Portability chain over recorded DSSE governance-attestation runs (FA4/TK lane).

Doctrine (inherits the kernel's honesty box):
- FAIL-CLOSED. Every structural doubt is a typed ChainError with a stable
  code, or an honest kernel refusal recorded verbatim; nothing is waived.
- PARITY IS COMPUTED, NEVER ASSERTED. A record carries no report parameter:
  the recorded report is produced by RUNNING the engine itself
  (szl_govsign predicate builders, statement construction, ephemeral ECDSA
  P-256 attestation, DSSE verification), and every verification re-runs the
  engine and compares canonical bytes. Every outcome the engine honestly
  produces is valid recorded evidence: a MEASURED attestation run (any
  shape, including the honest zero-case run at results {}) and every
  refusal the kernel surfaces (fabricated-energy refused, honest-BLOCKED
  flip refused, non-finite signing refused) are first-class, recorded
  verbatim; reproducing the same outcome is a parity PASS. No manufactured
  green -- a refused case is recorded as exactly that refusal, never
  upgraded to a signed verdict.
- DETERMINISTIC PROJECTION. The engine signs with an EPHEMERAL in-process
  ECDSA P-256 keypair: envelope signature bytes and keyids are run-specific
  and never enter a record. Records carry the engine's deterministic
  projection of each run: the kernel-built predicate/statement verdict
  fields (decision status, honest_blocked), the kernel-measured boolean
  outcomes (verify, tamper detection, wrong-key rejection, malformed
  rejection), and the sha256 of the engine's own canonical statement bytes.
  Re-running the same cases re-measures the engine and must reproduce the
  projection byte-exactly offline.
- PROBE-FREE VERIFICATION. verify_receipts re-renders the bundle and
  re-runs the engine in-package. No network, no clock, no environment
  probes gate the verdict. The chain is sealed with an honest
  UNSIGNED_HONEST signature: this module never signs anything, and
  signature material other than UNSIGNED_HONEST fails closed. The kernel's
  own ephemeral attestations are engine-internal measurements and never
  enter chain bytes.
- RUN-RELATIVE PATHS. Artifact paths are run-relative POSIX paths. Windows
  backslashes are normalized to "/", drive prefixes and absolute paths are
  refused, traversal components are refused. No Windows path ever enters
  canonical bytes.
- NON-FINITE INPUTS ARE REFUSED AT THE SPEC BOUNDARY. Case specs carrying
  NaN/Infinity can never be sealed into canonical bytes at all (the chain
  hashes with allow_nan=False), so they fail closed as
  CASES_NONFINITE_REFUSED / CASES_TYPE_REFUSED at validation. The engine's
  own refusals (MEASURED-only energy with finite non-negative values, and
  canonical statement bytes refusing NaN before signing) are still recorded
  verbatim as ENERGY_REFUSED / SIGN_REFUSED -- never manufactured into a
  run.
- HONESTY BOUNDARY (inherited from the engine): the DSSE signature proves
  AUTHORSHIP + INTEGRITY of the attestation only. It does NOT prove Lambda
  uniqueness (that remains Conjecture 1, advisory); it does NOT upgrade an
  advisory verdict to proven trust; energy is MEASURED-only; honest-BLOCKED
  is signed as BLOCKED, never flipped. production_admission stays
  NOT_EVALUATED by construction, and a parity-PASS receipt authorizes
  nothing: no trust, no admission, no promotion.
- wall_ms timings are REPORTED, never gating.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

from .envelope import (
    Subject,
    _canonical_json_bytes,
    attest,
    build_statement,
    generate_ephemeral_keypair,
    verify,
)
from .pae import PAYLOAD_TYPE, pae
from .predicate import (
    GOVERNANCE_PREDICATE_TYPE,
    EnergyLabel,
    GovernanceDecision,
    LambdaVerdict,
    build_governance_predicate,
)

__all__ = [
    "CHAIN_KIND",
    "ChainError",
    "GENESIS",
    "LABELS_HONESTY",
    "LAMBDA_STATUS",
    "PRODUCTION_ADMISSION",
    "RUN_SCHEMA",
    "UNSIGNED_HONEST",
    "build_chain",
    "build_synth_rundir",
    "canonical",
    "make_record",
    "normalize_relpath",
    "probe_engines",
    "probe_machine",
    "record_id",
    "replay_record",
    "run_report",
    "strict_load",
    "synth_fixture_set",
    "verify_receipts",
]

CHAIN_KIND = "szl-govsign/portability-chain/v1"
RUN_SCHEMA = "szl.govsign-attest-run/v1"
GENESIS = "0" * 64  # chain-local genesis idiom: 64 zeros, FA4/TK lane contract
PRODUCTION_ADMISSION = "NOT_EVALUATED"
LAMBDA_STATUS = "Conjecture 1 (open) - untouched by this kernel; advisory only"
UNSIGNED_HONEST = (
    "UNSIGNED_HONEST: sha256 integrity fingerprints, never signatures; "
    "this module never signs (kernel attestations are ephemeral, "
    "engine-internal, and never enter chain bytes)"
)

SYNTH_SPEC_FLAGS = (
    "allowed_attestation",
    "blocked_attestation",
    "tampered_payload",
    "wrong_key_verify",
    "malformed_envelope",
    "energy_refused",
    "signing_refused",
    "flip_refused",
    "empty_cases",
)

_ALLOWED_DECISIONS = ("ALLOWED", "BLOCKED")

LABELS_HONESTY = {
    "labels": {
        "recorded_report": "engine-computed, embedded verbatim, never a parameter",
        "parity": "recomputed by re-running the engine on every verify",
        "inputs": "sha256 over strict canonical record bytes, keyed by run-relative POSIX path",
        "self_hash": "sha256 over canonical chain bytes with self_hash blanked",
        "signature": "UNSIGNED_HONEST: this module never signs; anything else fails closed",
        "wall_ms": "reported, never gating",
        "production_admission": "NOT_EVALUATED; no receipt authorizes trust, admission, or promotion",
        "lambda_status": "Conjecture 1 (open) - untouched; no receipt proves or upgrades Lambda",
    }
}


class ChainError(Exception):
    """Fail-closed structural error with a stable code."""


def _sha256_hex(data) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    """The engine's own canonical idiom, delegated: sorted keys, tight, utf-8."""
    return _canonical_json_bytes(obj)


def _strict_canon(obj) -> bytes:
    """Canonical bytes refusing NaN/Infinity and non-JSON values."""
    try:
        json.dumps(obj, allow_nan=False)
    except ValueError as exc:
        raise ChainError("NONFINITE_REFUSED") from exc
    except TypeError as exc:
        raise ChainError("CANON_TYPE_REFUSED") from exc
    try:
        return canonical(obj)
    except TypeError as exc:
        raise ChainError("CANON_TYPE_REFUSED") from exc
    except ValueError as exc:
        raise ChainError("NONFINITE_REFUSED") from exc


def _bad_constant(name):
    raise ChainError("STRICT_LOAD_NONFINITE")


def strict_load(text):
    """JSON load refusing duplicate keys, NaN and Infinity. Fail-closed."""

    def _no_dupes(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                raise ChainError("STRICT_LOAD_DUPLICATE_KEY")
            seen.add(key)
        return dict(pairs)

    if not isinstance(text, str):
        raise ChainError("STRICT_LOAD_MALFORMED")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_bad_constant)
    except ChainError:
        raise
    except Exception as exc:
        raise ChainError("STRICT_LOAD_MALFORMED") from exc


def normalize_relpath(path) -> str:
    """Run-relative POSIX path; backslashes normalized, drives refused."""
    if not isinstance(path, str) or not path:
        raise ChainError("RELPATH_MALFORMED")
    if ":" in path:
        raise ChainError("RELPATH_DRIVE_PREFIX_REFUSED")
    if path.startswith("/") or path.startswith("\\"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    norm = path.replace("\\", "/")
    if norm.startswith("/"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    parts = norm.split("/")
    if ".." in parts:
        raise ChainError("RELPATH_TRAVERSAL_REFUSED")
    if any(part == "" for part in parts):
        raise ChainError("RELPATH_MALFORMED")
    return norm


def _hash_is_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _validate_cases(value, where):
    """Fail-closed case-spec validation for an attestation run."""
    if not isinstance(value, (list, tuple)):
        raise ChainError(where + ":CASES_MALFORMED")
    checked = []
    seen = set()
    for entry in value:
        if not isinstance(entry, dict):
            raise ChainError(where + ":CASE_MALFORMED")
        for field in (
            "case_id",
            "decision",
            "honest_blocked",
            "tamper",
            "wrong_key",
            "malformed",
            "score",
            "energy_value",
            "energy_refused",
            "signing_refused",
            "subject_name",
            "subject_digest",
        ):
            if field not in entry:
                raise ChainError(where + ":CASE_MISSING_FIELD:" + field)
        case_id = entry["case_id"]
        if not isinstance(case_id, str) or not case_id:
            raise ChainError(where + ":CASE_ID_MALFORMED")
        if case_id in seen:
            raise ChainError(where + ":DUPLICATE_CASE_ID:" + case_id)
        seen.add(case_id)
        if entry["decision"] not in _ALLOWED_DECISIONS:
            raise ChainError(where + ":DECISION_MALFORMED:" + case_id)
        for flag in ("honest_blocked", "tamper", "wrong_key", "malformed", "energy_refused", "signing_refused"):
            if not isinstance(entry[flag], bool):
                raise ChainError(where + ":FLAG_NOT_BOOL:" + case_id + ":" + flag)
        for number in ("score", "energy_value"):
            value_num = entry[number]
            if isinstance(value_num, bool) or not isinstance(value_num, (int, float)):
                raise ChainError(where + ":NUMBER_MALFORMED:" + case_id + ":" + number)
        if not isinstance(entry["subject_name"], str) or not entry["subject_name"]:
            raise ChainError(where + ":SUBJECT_NAME_MALFORMED:" + case_id)
        if not _hash_is_hex64(entry["subject_digest"]):
            raise ChainError(where + ":SUBJECT_DIGEST_MALFORMED:" + case_id)
        try:
            json.dumps(entry, allow_nan=False)
        except ValueError as exc:
            raise ChainError(where + ":CASES_NONFINITE_REFUSED:" + case_id) from exc
        except TypeError as exc:
            raise ChainError(where + ":CASES_TYPE_REFUSED:" + case_id) from exc
        checked.append(dict(entry))
    return checked


def _subject(case):
    return Subject(name=case["subject_name"], digest={"sha256": case["subject_digest"]})


def run_report(cases):
    """RUN the engine over a case spec and return its report verbatim.

    The report is whatever the engine honestly produces: a MEASURED
    attestation run (kernel-built predicate, canonical statement bytes,
    ephemeral DSSE attestation, kernel verify verdicts, honest-BLOCKED
    surfacing, tamper/wrong-key/malformed rejections) or the kernel's own
    refusals recorded verbatim (ENERGY_REFUSED, FLIP_REFUSED, SIGN_REFUSED).
    Ephemeral key material and envelope signature bytes never enter the
    report, so it replays identically offline. Nothing is coerced,
    summarized, or upgraded.
    """
    checked = _validate_cases(cases, "RUN")
    results = {}
    for case in checked:
        if case["energy_refused"]:
            try:
                EnergyLabel(value=float("nan"), unit="joules")
            except ValueError as exc:
                results[case["case_id"]] = {
                    "state": "ENERGY_REFUSED",
                    "error": type(exc).__name__,
                }
                continue
            results[case["case_id"]] = {
                "state": "ENERGY_UNEXPECTEDLY_ALLOWED",
                "error": "NoException",
            }
            continue

        score = float("nan") if case["signing_refused"] else case["score"]
        try:
            predicate = build_governance_predicate(
                lambda_verdict=LambdaVerdict(score=score, notes="advisory only"),
                energy=EnergyLabel(value=case["energy_value"], unit="joules"),
                decision=GovernanceDecision(
                    status=case["decision"], reason="portability run"
                ),
                honest_blocked=case["honest_blocked"],
            )
        except ValueError as exc:
            state = "FLIP_REFUSED" if case["honest_blocked"] else "PREDICATE_REFUSED"
            results[case["case_id"]] = {
                "state": state,
                "error": type(exc).__name__,
            }
            continue

        statement = build_statement(
            [_subject(case)], GOVERNANCE_PREDICATE_TYPE, predicate
        )
        try:
            stmt_bytes = _canonical_json_bytes(statement)
        except ValueError as exc:
            results[case["case_id"]] = {
                "state": "SIGN_REFUSED",
                "error": type(exc).__name__,
            }
            continue

        priv = generate_ephemeral_keypair()
        pub = priv.public_key()
        envelope = attest(
            [_subject(case)], predicate, priv, predicate_type=GOVERNANCE_PREDICATE_TYPE
        )
        if case["wrong_key"]:
            other = generate_ephemeral_keypair()
            verify_ok = verify(envelope, other.public_key())
        else:
            verify_ok = verify(envelope, pub)

        tamper_detected = None
        if case["tamper"]:
            import base64
            import copy

            tampered = copy.deepcopy(envelope)
            body = base64.b64decode(tampered["payload"])
            stmt = json.loads(body)
            stmt["predicate"]["decision"]["status"] = (
                "BLOCKED" if stmt["predicate"]["decision"]["status"] == "ALLOWED" else "ALLOWED"
            )
            tampered_body = json.dumps(
                stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            tampered["payload"] = base64.b64encode(tampered_body).decode("ascii")
            tamper_detected = verify(tampered, pub) is False

        malformed_rejected = None
        if case["malformed"]:
            malformed_rejected = verify(
                {"payloadType": PAYLOAD_TYPE, "payload": "!!not-base64!!", "signatures": []},
                pub,
            ) is False

        results[case["case_id"]] = {
            "state": "MEASURED",
            "verify_ok": bool(verify_ok),
            "tamper_detected": tamper_detected,
            "malformed_rejected": malformed_rejected,
            "decision_status": predicate["decision"]["status"],
            "honest_blocked": predicate["honest_blocked"],
            "statement_sha256": _sha256_hex(stmt_bytes),
        }
    return {
        "schema": RUN_SCHEMA,
        "state": "MEASURED",
        "results": results,
    }


def _validate_record_shape(record, where):
    if not isinstance(record, dict):
        raise ChainError(where + ":RECORD_MALFORMED")
    for field in ("relpath", "cases", "recorded_report"):
        if field not in record:
            raise ChainError(where + ":RECORD_MISSING_FIELD:" + field)
    normalize_relpath(record["relpath"])
    _validate_cases(record["cases"], where)
    if not isinstance(record["recorded_report"], dict):
        raise ChainError(where + ":RECORD_REPORT_MALFORMED")


def make_record(relpath, cases):
    """Build a record by RUNNING the engine. No report parameter."""
    rel = normalize_relpath(relpath)
    checked = _validate_cases(cases, "RECORD")
    return {
        "relpath": rel,
        "cases": checked,
        "recorded_report": run_report(checked),
    }


def record_id(record) -> str:
    """Deterministic record identity: sha256 over strict canonical bytes."""
    _validate_record_shape(record, "RECORD")
    return _sha256_hex(_strict_canon(record))


def replay_record(record):
    """Re-run the engine in-package and COMPUTE parity. Never trusted."""
    _validate_record_shape(record, "REPLAY")
    replayed = run_report(record["cases"])
    parity = canonical(replayed) == canonical(record["recorded_report"])
    return {"relpath": record["relpath"], "parity": bool(parity), "replayed_report": replayed}


def _validate_spec(spec, where):
    if not isinstance(spec, dict):
        raise ChainError(where + ":SPEC_MALFORMED")
    for flag in SYNTH_SPEC_FLAGS:
        if flag not in spec:
            raise ChainError(where + ":SPEC_MISSING_FLAG:" + flag)
        if not isinstance(spec[flag], bool):
            raise ChainError(where + ":SPEC_FLAG_NOT_BOOL:" + flag)
    for key in spec:
        if key not in SYNTH_SPEC_FLAGS:
            raise ChainError(where + ":SPEC_UNKNOWN_FLAG:" + key)


def build_chain(records, spec, prev=GENESIS):
    """Seal records into an honest unsigned chain."""
    _validate_spec(spec, "BUILD")
    if not isinstance(records, (list, tuple)) or len(records) == 0:
        raise ChainError("BUILD:NO_RECORDS")
    if not isinstance(prev, str) or len(prev) != 64:
        raise ChainError("BUILD:PREV_MALFORMED")
    seen = set()
    inputs = {}
    checked = []
    for record in records:
        _validate_record_shape(record, "BUILD")
        rel = record["relpath"]
        if rel in seen:
            raise ChainError("BUILD:DUPLICATE_RELPATH:" + rel)
        seen.add(rel)
        checked.append(record)
        inputs[rel] = _sha256_hex(_strict_canon(record))
    chain = {
        "kind": CHAIN_KIND,
        "spec": spec,
        "inputs": inputs,
        "records": checked,
        "prev": prev,
        "signature": UNSIGNED_HONEST,
        "production_admission": PRODUCTION_ADMISSION,
        "lambda_status": LAMBDA_STATUS,
        "labels": LABELS_HONESTY["labels"],
        "self_hash": "",
    }
    chain["self_hash"] = _sha256_hex(_strict_canon(chain))
    return chain


def verify_receipts(chain):
    """Fail-closed, probe-free verification: re-render bundle, re-run engine."""
    t0 = time.monotonic()
    fail_reasons = []

    def verdict(decision):
        return {
            "decision": decision,
            "fail_reasons": fail_reasons,
            "n_audited": n_audited,
            "parity_pass": parity_pass,
            "wall_ms": reported_ms,
            "production_admission": PRODUCTION_ADMISSION,
            "lambda_status": LAMBDA_STATUS,
        }

    n_audited = 0
    parity_pass = 0
    reported_ms = None

    if not isinstance(chain, dict):
        raise ChainError("VERIFY:CHAIN_MALFORMED")
    if chain.get("kind") != CHAIN_KIND:
        raise ChainError("VERIFY:KIND_MISMATCH")
    if chain.get("signature") != UNSIGNED_HONEST:
        fail_reasons.append("SIGNATURE_NOT_UNSIGNED_HONEST")

    spec = chain.get("spec")
    inputs = chain.get("inputs")
    records = chain.get("records")
    prev = chain.get("prev")
    self_hash = chain.get("self_hash")

    spec_ok = True
    try:
        _validate_spec(spec, "VERIFY")
    except ChainError as exc:
        spec_ok = False
        fail_reasons.append(str(exc))
    if not _hash_is_hex64(prev or ""):
        fail_reasons.append("PREV_MALFORMED")
    if not _hash_is_hex64(self_hash or ""):
        fail_reasons.append("SELF_HASH_MALFORMED")

    recomputed = dict(chain) if isinstance(chain, dict) else {}
    if recomputed:
        recomputed["self_hash"] = ""
        try:
            expect = _sha256_hex(_strict_canon(recomputed))
        except ChainError as exc:
            expect = None
            fail_reasons.append("CHAIN_NONFINITE:" + str(exc))
        if expect is not None and self_hash != expect:
            fail_reasons.append("SELF_HASH_MISMATCH")

    if not isinstance(inputs, dict):
        fail_reasons.append("INPUTS_MALFORMED")
    if not isinstance(records, list) or not records:
        fail_reasons.append("RECORDS_MALFORMED")
        records = []

    seen = set()
    for index, record in enumerate(records):
        where = "VERIFY:RECORD[%d]" % index
        try:
            _validate_record_shape(record, where)
        except ChainError as exc:
            fail_reasons.append(str(exc))
            continue
        rel = record["relpath"]
        if rel in seen:
            fail_reasons.append(where + ":DUPLICATE_RELPATH")
            continue
        seen.add(rel)
        n_audited += 1
        try:
            rendered = _sha256_hex(_strict_canon(record))
        except ChainError as exc:
            fail_reasons.append(where + ":NONFINITE:" + str(exc))
            continue
        if not isinstance(inputs, dict) or inputs.get(rel) != rendered:
            fail_reasons.append(where + ":INPUT_HASH_MISMATCH")
            continue
        try:
            outcome = replay_record(record)
        except ChainError as exc:
            fail_reasons.append(where + ":REPLAY:" + str(exc))
            continue
        if outcome["parity"]:
            parity_pass += 1
        else:
            fail_reasons.append(where + ":PARITY_FAIL")

    if spec_ok and isinstance(inputs, dict) and seen:
        for rel in inputs:
            if rel not in seen:
                fail_reasons.append("VERIFY:INPUT_ORPHAN:" + str(rel))

    reported_ms = round((time.monotonic() - t0) * 1000.0, 3)
    decision = "VERIFIED" if not fail_reasons else "REJECTED"
    return verdict(decision)


def _case(case_id, decision="ALLOWED", honest_blocked=False, tamper=False,
          wrong_key=False, malformed=False, score=0.92, energy_value=12.5,
          energy_refused=False, signing_refused=False, subject_name=None,
          subject_digest=None):
    return {
        "case_id": case_id,
        "decision": decision,
        "honest_blocked": honest_blocked,
        "tamper": tamper,
        "wrong_key": wrong_key,
        "malformed": malformed,
        "score": score,
        "energy_value": energy_value,
        "energy_refused": energy_refused,
        "signing_refused": signing_refused,
        "subject_name": subject_name or ("szl_kernels/UnifiedReceiptChain/" + case_id),
        "subject_digest": subject_digest or hashlib.sha256(case_id.encode("utf-8")).hexdigest(),
    }


def synth_fixture_set(spec):
    """Deterministic fixtures chosen by bool flags.

    Every fixture is fully offline: the engine's ephemeral ECDSA keypairs
    are generated in-process and their material never enters a record, so
    reports replay identically in every environment. Honest kernel
    refusals (fabricated energy, honest-BLOCKED flip, non-finite signing)
    are valid recorded evidence recorded verbatim -- reproducing them is
    a parity PASS, never a manufactured green. The empty_cases fixture
    records the engine's honest zero-case run (state MEASURED, results {})
    verbatim.
    """
    _validate_spec(spec, "SYNTH")
    fixtures = []
    if spec["allowed_attestation"]:
        fixtures.append(("allowed", [_case("allowed")]))
    if spec["blocked_attestation"]:
        fixtures.append(
            ("blocked", [_case("blocked", decision="BLOCKED", honest_blocked=True, score=0.10)])
        )
    if spec["tampered_payload"]:
        fixtures.append(("tampered", [_case("tampered", tamper=True)]))
    if spec["wrong_key_verify"]:
        fixtures.append(("wrong_key", [_case("wrong_key", wrong_key=True)]))
    if spec["malformed_envelope"]:
        fixtures.append(("malformed", [_case("malformed", malformed=True)]))
    if spec["energy_refused"]:
        fixtures.append(("energy_refused", [_case("energy_refused", energy_refused=True)]))
    if spec["signing_refused"]:
        fixtures.append(("signing_refused", [_case("signing_refused", signing_refused=True)]))
    if spec["flip_refused"]:
        fixtures.append(
            ("flip_refused", [_case("flip_refused", honest_blocked=True, decision="ALLOWED")])
        )
    if spec["empty_cases"]:
        fixtures.append(("empty", []))
    if not fixtures:
        raise ChainError("SYNTH:NO_FIXTURES_SELECTED")
    return fixtures


def build_synth_rundir(root, spec):
    """Render fixture files under root/runs/<name>/ and return records.

    Returns (records, relpaths). Each fixture's case spec is rendered as
    strict canonical bytes (the same bytes the record embeds), so replay
    never depends on the filesystem.
    """
    fixtures = synth_fixture_set(spec)
    if not isinstance(root, str) or not root:
        raise ChainError("SYNTH:ROOT_MALFORMED")
    records = []
    relpaths = []
    for name, cases in fixtures:
        rel_cases = "runs/%s/cases.json" % name
        path_cases = os.path.join(root, rel_cases.replace("/", os.sep))
        os.makedirs(os.path.dirname(path_cases), exist_ok=True)
        with open(path_cases, "wb") as handle:
            handle.write(_strict_canon(cases))
        relpaths.append(rel_cases)
        records.append(make_record("runs/%s/receipt.json" % name, cases))
    return records, relpaths


def probe_engines():
    """MEASURE the engine's own deterministic controls c1-c10.

    Probes are measurements, not assertions of quality: each control
    reports ok honestly. Every probe is offline and in-process; the
    engine's ephemeral key material is generated per probe and never
    leaves the process.
    """
    probes = []

    def measure(pid, fn):
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001 - probe must never crash the bundle
            ok, detail = False, "EXC:" + type(exc).__name__
        probes.append({"probe": pid, "ok": bool(ok), "detail": str(detail)})

    def _c1():
        body = b"hello"
        expect = (
            b"DSSEv1 "
            + str(len(PAYLOAD_TYPE.encode("utf-8"))).encode("ascii")
            + b" "
            + PAYLOAD_TYPE.encode("utf-8")
            + b" "
            + str(len(body)).encode("ascii")
            + b" "
            + body
        )
        return pae(PAYLOAD_TYPE, body) == expect and pae(PAYLOAD_TYPE, body) == pae(
            PAYLOAD_TYPE, b"hello"
        ), "pae_spec_bytes_deterministic"

    def _c2():
        refused = False
        try:
            pae(PAYLOAD_TYPE, "not-bytes")
        except TypeError:
            refused = True
        return refused, "pae_refuses_non_bytes"

    def _c3():
        verdict = LambdaVerdict(score=0.5, notes="probe").to_dict()
        locked = (
            verdict["proven_trust"] is False
            and verdict["basis"] == "Conjecture-1-advisory"
            and verdict["advisory"] is True
        )
        fabricated_rejected = False
        try:
            EnergyLabel(value=12.5, unit="joules", label="ESTIMATED")
        except ValueError:
            fabricated_rejected = True
        return locked and fabricated_rejected, "predicate_doctrines_locked"

    def _c4():
        flip_rejected = False
        try:
            build_governance_predicate(
                lambda_verdict=LambdaVerdict(score=0.9, notes="probe"),
                energy=EnergyLabel(value=1.0, unit="joules"),
                decision=GovernanceDecision(status="ALLOWED", reason="probe"),
                honest_blocked=True,
            )
        except ValueError:
            flip_rejected = True
        blocked_pred = build_governance_predicate(
            lambda_verdict=LambdaVerdict(score=0.1, notes="probe"),
            energy=EnergyLabel(value=1.0, unit="joules"),
            decision=GovernanceDecision(status="BLOCKED", reason="probe"),
            honest_blocked=True,
        )
        surfaced = (
            blocked_pred["decision"]["status"] == "BLOCKED"
            and blocked_pred["honest_blocked"] is True
        )
        return flip_rejected and surfaced, "honest_blocked_never_flipped"

    def _c5():
        case = _case("probe_c5")
        predicate = build_governance_predicate(
            lambda_verdict=LambdaVerdict(score=case["score"], notes="probe"),
            energy=EnergyLabel(value=case["energy_value"], unit="joules"),
            decision=GovernanceDecision(status="ALLOWED", reason="probe"),
            honest_blocked=False,
        )
        priv = generate_ephemeral_keypair()
        envelope = attest(
            [_subject(case)], predicate, priv, predicate_type=GOVERNANCE_PREDICATE_TYPE
        )
        return verify(envelope, priv.public_key()) is True, "sign_verify_roundtrip"

    def _c6():
        import base64
        import copy

        case = _case("probe_c6")
        predicate = build_governance_predicate(
            lambda_verdict=LambdaVerdict(score=case["score"], notes="probe"),
            energy=EnergyLabel(value=case["energy_value"], unit="joules"),
            decision=GovernanceDecision(status="ALLOWED", reason="probe"),
            honest_blocked=False,
        )
        priv = generate_ephemeral_keypair()
        envelope = attest(
            [_subject(case)], predicate, priv, predicate_type=GOVERNANCE_PREDICATE_TYPE
        )
        tampered = copy.deepcopy(envelope)
        body = base64.b64decode(tampered["payload"])
        stmt = json.loads(body)
        stmt["predicate"]["decision"]["status"] = "BLOCKED"
        tampered["payload"] = base64.b64encode(
            json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).decode("ascii")
        return verify(tampered, priv.public_key()) is False, "tamper_detected"

    def _c7():
        case = _case("probe_c7")
        predicate = build_governance_predicate(
            lambda_verdict=LambdaVerdict(score=case["score"], notes="probe"),
            energy=EnergyLabel(value=case["energy_value"], unit="joules"),
            decision=GovernanceDecision(status="ALLOWED", reason="probe"),
            honest_blocked=False,
        )
        priv = generate_ephemeral_keypair()
        envelope = attest(
            [_subject(case)], predicate, priv, predicate_type=GOVERNANCE_PREDICATE_TYPE
        )
        other = generate_ephemeral_keypair()
        wrong_key_rejected = verify(envelope, other.public_key()) is False
        malformed_rejected = verify(
            {"payloadType": PAYLOAD_TYPE, "payload": "%%%", "signatures": []},
            priv.public_key(),
        ) is False
        return wrong_key_rejected and malformed_rejected, "wrong_key_and_malformed_rejected"

    def _c8():
        bad_energy = (float("nan"), float("inf"), float("-inf"), -5.0)
        energy_refused = True
        for value in bad_energy:
            try:
                EnergyLabel(value=value, unit="joules")
                energy_refused = False
            except ValueError:
                continue
        predicate = build_governance_predicate(
            lambda_verdict=LambdaVerdict(score=float("nan"), notes="probe"),
            energy=EnergyLabel(value=1.0, unit="joules"),
            decision=GovernanceDecision(status="ALLOWED", reason="probe"),
            honest_blocked=False,
        )
        sign_refused = False
        try:
            _canonical_json_bytes(build_statement(
                [_subject(_case("probe_c8"))],
                GOVERNANCE_PREDICATE_TYPE,
                predicate,
            ))
        except ValueError:
            sign_refused = True
        return energy_refused and sign_refused, "nonfinite_refused_at_boundary"

    def _c9():
        obj = {"b": 2, "a": [1, 2, 3], "c": {"z": 1.5, "y": None}}
        mine = canonical(obj)
        engine = _canonical_json_bytes(obj)
        return mine == engine, "canonical_delegated_parity"

    def _c10():
        from .selfcheck import selfcheck

        report = selfcheck(verbose=False)
        return (
            report["all_passed"] is True
            and GENESIS == "0" * 64
            and len(CHAIN_KIND) > 0
            and RUN_SCHEMA == "szl.govsign-attest-run/v1"
            and PAYLOAD_TYPE == "application/vnd.in-toto+json"
        ), "kernel_selfcheck_and_surface_complete"

    measure("c1_pae_spec_bytes_deterministic", _c1)
    measure("c2_pae_refuses_non_bytes", _c2)
    measure("c3_predicate_doctrines_locked", _c3)
    measure("c4_honest_blocked_never_flipped", _c4)
    measure("c5_sign_verify_roundtrip", _c5)
    measure("c6_tamper_detected", _c6)
    measure("c7_wrong_key_and_malformed_rejected", _c7)
    measure("c8_nonfinite_refused_at_boundary", _c8)
    measure("c9_canonical_delegated_parity", _c9)
    measure("c10_kernel_selfcheck_and_surface_complete", _c10)

    return {
        "probes": probes,
        "n_total": len(probes),
        "n_ok": sum(1 for p in probes if p["ok"]),
        "all_ok": all(p["ok"] for p in probes),
    }


def probe_machine():
    """Machine facts, number-or-UNAVAILABLE. Reported, never gating."""
    cpu = os.cpu_count()
    if isinstance(cpu, int) and cpu > 0:
        cpu_report = cpu
    else:
        cpu_report = "UNAVAILABLE"
    ram_report = "UNAVAILABLE"  # no stdlib RAM probe; honest unavailable
    return {"cpu": cpu_report, "ram": ram_report}
