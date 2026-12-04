# SPDX-License-Identifier: Apache-2.0
# (c) 2026 SZL Holdings - Stephen P. Lutar - ORCID 0009-0001-0110-4173
"""Adversarial test suite for the szl_govsign portability chain (FA4/TK lane).

Every vector is deterministic and offline. The suite asserts:
- records embed engine-computed DSSE attestation run reports (never a
  report parameter); ephemeral ECDSA material never enters a record
- parity is recomputed on every replay; the engine's honest refusals
  (fabricated energy, honest-BLOCKED flip, non-finite signing) and the
  honest zero-case run are valid evidence, never coerced
- the chain is fail-closed: tamper, forge, orphan, or go nonfinite and it
  rejects
- probes measure the engine's own controls honestly
- no receipt authorizes trust: production_admission stays NOT_EVALUATED
  and Lambda stays Conjecture 1 - untouched
"""

import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "torch-ext"))

from szl_govsign import portability as sp  # noqa: E402
from szl_govsign.envelope import _canonical_json_bytes  # noqa: E402
from szl_govsign.pae import PAYLOAD_TYPE  # noqa: E402
from szl_govsign.predicate import GOVERNANCE_PREDICATE_TYPE  # noqa: E402

SPEC_ALL = {
    "allowed_attestation": True,
    "blocked_attestation": True,
    "tampered_payload": True,
    "wrong_key_verify": True,
    "malformed_envelope": True,
    "energy_refused": True,
    "signing_refused": True,
    "flip_refused": True,
    "empty_cases": True,
}

SPEC_MIN = {
    "allowed_attestation": True,
    "blocked_attestation": False,
    "tampered_payload": False,
    "wrong_key_verify": False,
    "malformed_envelope": False,
    "energy_refused": False,
    "signing_refused": False,
    "flip_refused": False,
    "empty_cases": False,
}


def _case(case_id, **overrides):
    base = {
        "case_id": case_id,
        "decision": "ALLOWED",
        "honest_blocked": False,
        "tamper": False,
        "wrong_key": False,
        "malformed": False,
        "score": 0.92,
        "energy_value": 12.5,
        "energy_refused": False,
        "signing_refused": False,
        "subject_name": "szl_kernels/UnifiedReceiptChain/" + case_id,
        "subject_digest": "a" * 64,
    }
    base.update(overrides)
    return base


def _clean_cases():
    return [_case("allowed")]


def _clean_record(relpath="runs/clean/receipt.json"):
    return sp.make_record(relpath, _clean_cases())


def _chain_with_clean_record():
    record = _clean_record()
    chain = sp.build_chain([record], SPEC_MIN)
    return chain, record


# --- strict_load -----------------------------------------------------------


def test_strict_load_accepts_plain_object():
    obj = sp.strict_load('{"a": 1, "b": [true, null, "x"]}')
    assert obj == {"a": 1, "b": [True, None, "x"]}


def test_strict_load_refuses_duplicate_keys():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": 1, "a": 2}')
    assert "STRICT_LOAD_DUPLICATE_KEY" in str(caught.value)


def test_strict_load_refuses_nan():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": NaN}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_infinity():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": Infinity}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_neg_infinity():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": -Infinity}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_malformed_text():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": 1,,}')
    assert "STRICT_LOAD_MALFORMED" in str(caught.value)


def test_strict_load_refuses_non_string():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load({"a": 1})
    assert "STRICT_LOAD_MALFORMED" in str(caught.value)


# --- normalize_relpath ------------------------------------------------------


def test_normalize_backslash_to_posix():
    assert sp.normalize_relpath("runs\\clean\\receipt.json") == "runs/clean/receipt.json"


def test_normalize_refuses_drive_prefix():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("C:/runs/receipt.json")
    assert "RELPATH_DRIVE_PREFIX_REFUSED" in str(caught.value)


def test_normalize_refuses_absolute():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("/runs/receipt.json")
    assert "RELPATH_ABSOLUTE_REFUSED" in str(caught.value)
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath("\\runs\\receipt.json")


def test_normalize_refuses_traversal():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("runs/../receipt.json")
    assert "RELPATH_TRAVERSAL_REFUSED" in str(caught.value)


def test_normalize_refuses_empty_and_non_string():
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath("")
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath(None)


def test_normalize_refuses_empty_component():
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath("runs//receipt.json")


# --- run_report: engine runs, never a report parameter ----------------------


def test_run_report_measures_allowed_case():
    report = sp.run_report([_case("allowed")])
    assert report["schema"] == sp.RUN_SCHEMA
    assert report["state"] == "MEASURED"
    result = report["results"]["allowed"]
    assert result["state"] == "MEASURED"
    assert result["verify_ok"] is True
    assert result["decision_status"] == "ALLOWED"
    assert result["honest_blocked"] is False
    assert len(result["statement_sha256"]) == 64


def test_run_report_blocked_signed_as_blocked():
    report = sp.run_report(
        [_case("blocked", decision="BLOCKED", honest_blocked=True, score=0.10)]
    )
    result = report["results"]["blocked"]
    assert result["state"] == "MEASURED"
    assert result["decision_status"] == "BLOCKED"
    assert result["honest_blocked"] is True
    assert result["verify_ok"] is True


def test_run_report_tamper_detected():
    report = sp.run_report([_case("tampered", tamper=True)])
    result = report["results"]["tampered"]
    assert result["tamper_detected"] is True
    assert result["verify_ok"] is True


def test_run_report_wrong_key_rejected():
    report = sp.run_report([_case("wrong_key", wrong_key=True)])
    assert report["results"]["wrong_key"]["verify_ok"] is False


def test_run_report_malformed_rejected():
    report = sp.run_report([_case("malformed", malformed=True)])
    assert report["results"]["malformed"]["malformed_rejected"] is True


def test_run_report_energy_refused_recorded_verbatim():
    report = sp.run_report([_case("energy_refused", energy_refused=True)])
    result = report["results"]["energy_refused"]
    assert result["state"] == "ENERGY_REFUSED"
    assert result["error"] == "ValueError"


def test_run_report_signing_refused_recorded_verbatim():
    report = sp.run_report([_case("signing_refused", signing_refused=True)])
    result = report["results"]["signing_refused"]
    assert result["state"] == "SIGN_REFUSED"
    assert result["error"] == "ValueError"


def test_run_report_flip_refused_recorded_verbatim():
    report = sp.run_report([_case("flip_refused", honest_blocked=True, decision="ALLOWED")])
    result = report["results"]["flip_refused"]
    assert result["state"] == "FLIP_REFUSED"
    assert result["error"] == "ValueError"


def test_run_report_empty_cases_first_class():
    report = sp.run_report([])
    assert report["state"] == "MEASURED"
    assert report["results"] == {}


def test_run_report_replay_is_deterministic_offline():
    cases = [_case("allowed"), _case("blocked", decision="BLOCKED", honest_blocked=True)]
    one = sp.run_report(cases)
    two = sp.run_report(cases)
    assert sp.canonical(one) == sp.canonical(two)


def test_run_report_refuses_nonfinite_spec():
    bad = _case("nonfinite", score=float("nan"))
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report([bad])
    assert "CASES_NONFINITE_REFUSED" in str(caught.value)


def test_run_report_refuses_malformed_case():
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report([{"case_id": "x"}])
    assert "CASE_MISSING_FIELD" in str(caught.value)


def test_run_report_refuses_duplicate_case_ids():
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report([_case("dup"), _case("dup")])
    assert "DUPLICATE_CASE_ID" in str(caught.value)


def test_run_report_refuses_bad_decision():
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report([_case("bad", decision="MAYBE")])
    assert "DECISION_MALFORMED" in str(caught.value)


def test_run_report_refuses_bad_digest():
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report([_case("bad", subject_digest="zz" * 32)])
    assert "SUBJECT_DIGEST_MALFORMED" in str(caught.value)


def test_run_report_refuses_non_bool_flag():
    bad = _case("flag")
    bad["tamper"] = "yes"
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report([bad])
    assert "FLAG_NOT_BOOL" in str(caught.value)


def test_run_report_refuses_non_numeric_score():
    bad = _case("num")
    bad["score"] = "0.9"
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report([bad])
    assert "NUMBER_MALFORMED" in str(caught.value)


def test_run_report_refuses_non_list_cases():
    with pytest.raises(sp.ChainError) as caught:
        sp.run_report("not-a-list")
    assert "CASES_MALFORMED" in str(caught.value)


# --- make_record / record_id / replay ----------------------------------------


def test_make_record_normalizes_relpath():
    record = sp.make_record("runs\\x\\receipt.json", _clean_cases())
    assert record["relpath"] == "runs/x/receipt.json"


def test_make_record_has_no_report_parameter():
    record = _clean_record()
    assert set(record.keys()) == {"relpath", "cases", "recorded_report"}
    assert record["recorded_report"]["schema"] == sp.RUN_SCHEMA


def test_record_id_deterministic():
    one = sp.record_id(_clean_record())
    two = sp.record_id(_clean_record())
    assert one == two
    assert len(one) == 64


def test_replay_clean_record_parity_true():
    outcome = sp.replay_record(_clean_record())
    assert outcome["parity"] is True
    assert outcome["relpath"] == "runs/clean/receipt.json"


def test_replay_tampered_report_parity_false():
    record = _clean_record()
    record["recorded_report"]["results"]["allowed"]["verify_ok"] = False
    outcome = sp.replay_record(record)
    assert outcome["parity"] is False


def test_replay_tampered_decision_parity_false():
    record = _clean_record()
    record["recorded_report"]["results"]["allowed"]["decision_status"] = "BLOCKED"
    outcome = sp.replay_record(record)
    assert outcome["parity"] is False


def test_replay_refused_fixture_parity_true():
    record = sp.make_record(
        "runs/refused/receipt.json", [_case("energy_refused", energy_refused=True)]
    )
    assert sp.replay_record(record)["parity"] is True


def test_replay_empty_cases_parity_true():
    record = sp.make_record("runs/empty/receipt.json", [])
    assert sp.replay_record(record)["parity"] is True


# --- canonical --------------------------------------------------------------


def test_canonical_delegates_to_engine_bytes():
    obj = {"b": 2, "a": [1, 2, 3], "c": {"z": 1.5, "y": None}}
    assert sp.canonical(obj) == _canonical_json_bytes(obj)
    assert sp.canonical(obj) == sp.canonical(copy.deepcopy(obj))


def test_strict_canon_refuses_nan():
    with pytest.raises(sp.ChainError) as caught:
        sp._strict_canon({"a": float("nan")})
    assert "NONFINITE_REFUSED" in str(caught.value)


def test_strict_canon_refuses_infinity():
    with pytest.raises(sp.ChainError) as caught:
        sp._strict_canon({"a": float("inf")})
    assert "NONFINITE_REFUSED" in str(caught.value)


def test_strict_canon_refuses_non_json():
    with pytest.raises(sp.ChainError) as caught:
        sp._strict_canon({"a": object()})
    assert "CANON_TYPE_REFUSED" in str(caught.value)


# --- build_chain -------------------------------------------------------------


def test_build_chain_basic_fields():
    chain, _ = _chain_with_clean_record()
    assert chain["kind"] == sp.CHAIN_KIND
    assert chain["prev"] == sp.GENESIS == "0" * 64
    assert chain["signature"] == sp.UNSIGNED_HONEST
    assert chain["production_admission"] == "NOT_EVALUATED"
    assert "Conjecture 1" in chain["lambda_status"]
    assert len(chain["self_hash"]) == 64
    assert chain["records"][0]["relpath"] == "runs/clean/receipt.json"
    assert chain["inputs"]["runs/clean/receipt.json"] == sp.record_id(chain["records"][0])


def test_build_chain_self_hash_recomputes():
    chain, _ = _chain_with_clean_record()
    recomputed = dict(chain)
    recomputed["self_hash"] = ""
    assert chain["self_hash"] == sp._sha256_hex(sp._strict_canon(recomputed))


def test_build_chain_refuses_no_records():
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([], SPEC_MIN)
    assert "BUILD:NO_RECORDS" in str(caught.value)


def test_build_chain_refuses_duplicate_relpath():
    one = _clean_record()
    two = _clean_record()
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([one, two], SPEC_MIN)
    assert "BUILD:DUPLICATE_RELPATH" in str(caught.value)


def test_build_chain_refuses_bad_prev():
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], SPEC_MIN, prev="short")
    assert "BUILD:PREV_MALFORMED" in str(caught.value)


def test_build_chain_prev_threading():
    first = sp.build_chain([_clean_record()], SPEC_MIN)
    second = sp.build_chain(
        [sp.make_record("runs/two/receipt.json", _clean_cases())], SPEC_MIN, prev=first["self_hash"]
    )
    assert second["prev"] == first["self_hash"]
    assert sp.verify_receipts(second)["decision"] == "VERIFIED"


def test_build_chain_refuses_missing_spec_flag():
    spec = dict(SPEC_MIN)
    del spec["allowed_attestation"]
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_MISSING_FLAG" in str(caught.value)


def test_build_chain_refuses_non_bool_spec_flag():
    spec = dict(SPEC_MIN)
    spec["allowed_attestation"] = 1
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_FLAG_NOT_BOOL" in str(caught.value)


def test_build_chain_refuses_unknown_spec_flag():
    spec = dict(SPEC_MIN)
    spec["surprise"] = True
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_UNKNOWN_FLAG" in str(caught.value)


def test_build_chain_lambda_status_sealed_inside_hash():
    chain, _ = _chain_with_clean_record()
    tampered = copy.deepcopy(chain)
    tampered["lambda_status"] = "proven"
    # tampering the honesty field without re-sealing breaks the self_hash
    result = sp.verify_receipts(tampered)
    assert result["decision"] == "REJECTED"
    assert "SELF_HASH_MISMATCH" in result["fail_reasons"]
    # verify always reports the module constant, never the chain's field
    assert result["lambda_status"] == sp.LAMBDA_STATUS


# --- verify_receipts ----------------------------------------------------------


def test_verify_clean_chain():
    chain, _ = _chain_with_clean_record()
    result = sp.verify_receipts(chain)
    assert result["decision"] == "VERIFIED"
    assert result["fail_reasons"] == []
    assert result["n_audited"] == 1
    assert result["parity_pass"] == 1
    assert result["production_admission"] == "NOT_EVALUATED"
    assert isinstance(result["wall_ms"], (int, float))


def test_verify_all_fixture_chain():
    fixtures = sp.synth_fixture_set(SPEC_ALL)
    records = [sp.make_record("runs/%s/receipt.json" % name, cases) for name, cases in fixtures]
    chain = sp.build_chain(records, SPEC_ALL)
    result = sp.verify_receipts(chain)
    assert result["decision"] == "VERIFIED"
    assert result["n_audited"] == len(fixtures)
    assert result["parity_pass"] == len(fixtures)


def test_verify_refuses_non_dict_chain():
    with pytest.raises(sp.ChainError) as caught:
        sp.verify_receipts("not-a-chain")
    assert "VERIFY:CHAIN_MALFORMED" in str(caught.value)


def test_verify_refuses_kind_mismatch():
    chain, _ = _chain_with_clean_record()
    chain["kind"] = "some-other-chain/v1"
    with pytest.raises(sp.ChainError) as caught:
        sp.verify_receipts(chain)
    assert "VERIFY:KIND_MISMATCH" in str(caught.value)


def test_verify_forged_signature_rejected():
    chain, _ = _chain_with_clean_record()
    chain["signature"] = "BASE64:AAAAfake-signature"
    chain["self_hash"] = sp._sha256_hex(sp._strict_canon(dict(chain, self_hash="")))
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "SIGNATURE_NOT_UNSIGNED_HONEST" in result["fail_reasons"]


def test_verify_tampered_self_hash_rejected():
    chain, _ = _chain_with_clean_record()
    chain["self_hash"] = "f" * 64
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "SELF_HASH_MISMATCH" in result["fail_reasons"]


def test_verify_tampered_record_rejected():
    chain, _ = _chain_with_clean_record()
    chain["records"][0]["recorded_report"]["results"]["allowed"]["verify_ok"] = False
    # re-seal inputs + self_hash so the ONLY remaining signal is parity:
    # the rendered record bytes changed, so recompute the input hash too
    rel = chain["records"][0]["relpath"]
    chain["inputs"][rel] = sp._sha256_hex(sp._strict_canon(chain["records"][0]))
    chain["self_hash"] = sp._sha256_hex(sp._strict_canon(dict(chain, self_hash="")))
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "PARITY_FAIL" in " ".join(result["fail_reasons"])


def test_verify_tampered_input_hash_rejected():
    chain, _ = _chain_with_clean_record()
    chain["inputs"]["runs/clean/receipt.json"] = "0" * 64
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "INPUT_HASH_MISMATCH" in " ".join(result["fail_reasons"])


def test_verify_orphan_input_rejected():
    chain, _ = _chain_with_clean_record()
    chain["inputs"]["runs/ghost/receipt.json"] = "0" * 64
    chain["self_hash"] = sp._sha256_hex(sp._strict_canon(dict(chain, self_hash="")))
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert any("INPUT_ORPHAN" in r for r in result["fail_reasons"])


def test_verify_missing_records_rejected():
    chain, _ = _chain_with_clean_record()
    chain["records"] = []
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "RECORDS_MALFORMED" in result["fail_reasons"]


def test_verify_malformed_inputs_rejected():
    chain, _ = _chain_with_clean_record()
    chain["inputs"] = "not-a-dict"
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "INPUTS_MALFORMED" in result["fail_reasons"]


def test_verify_malformed_prev_rejected():
    chain, _ = _chain_with_clean_record()
    chain["prev"] = "short"
    chain["self_hash"] = sp._sha256_hex(sp._strict_canon(dict(chain, self_hash="")))
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "PREV_MALFORMED" in result["fail_reasons"]


def test_verify_nonfinite_record_rejected():
    chain = sp.build_chain([sp.make_record("runs/ok/receipt.json", _clean_cases())], SPEC_MIN)
    bad = sp.make_record("runs/bad/receipt.json", _clean_cases())
    bad["cases"][0]["score"] = float("nan")
    chain["records"].append(bad)
    chain["inputs"]["runs/bad/receipt.json"] = "0" * 64
    # a chain carrying NaN can never be re-sealed (strict canon refuses it),
    # so the pre-tamper self_hash stands and verification must fail closed
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert "NONFINITE" in " ".join(result["fail_reasons"])


def test_verify_duplicate_relpath_rejected():
    chain, _ = _chain_with_clean_record()
    chain["records"].append(copy.deepcopy(chain["records"][0]))
    chain["self_hash"] = sp._sha256_hex(sp._strict_canon(dict(chain, self_hash="")))
    result = sp.verify_receipts(chain)
    assert result["decision"] == "REJECTED"
    assert any("DUPLICATE_RELPATH" in r for r in result["fail_reasons"])


def test_verify_never_trusts_wall_ms():
    chain, _ = _chain_with_clean_record()
    first = sp.verify_receipts(chain)
    second = sp.verify_receipts(chain)
    assert first["decision"] == second["decision"] == "VERIFIED"


# --- synth fixtures -------------------------------------------------------------


def test_synth_fixture_set_all_flags():
    fixtures = sp.synth_fixture_set(SPEC_ALL)
    names = [name for name, _ in fixtures]
    assert names == [
        "allowed",
        "blocked",
        "tampered",
        "wrong_key",
        "malformed",
        "energy_refused",
        "signing_refused",
        "flip_refused",
        "empty",
    ]


def test_synth_fixture_set_min():
    fixtures = sp.synth_fixture_set(SPEC_MIN)
    assert [name for name, _ in fixtures] == ["allowed"]


def test_synth_fixture_set_no_selection_refused():
    spec = {flag: False for flag in SPEC_ALL}
    with pytest.raises(sp.ChainError) as caught:
        sp.synth_fixture_set(spec)
    assert "SYNTH:NO_FIXTURES_SELECTED" in str(caught.value)


def test_build_synth_rundir_writes_strict_canonical_cases(tmp_path):
    records, relpaths = sp.build_synth_rundir(str(tmp_path), SPEC_ALL)
    assert len(records) == len(relpaths) == 9
    for name, rel in zip(
        [
            "allowed",
            "blocked",
            "tampered",
            "wrong_key",
            "malformed",
            "energy_refused",
            "signing_refused",
            "flip_refused",
            "empty",
        ],
        relpaths,
    ):
        path = tmp_path / rel.replace("/", os.sep)
        assert path.exists(), rel
        rendered = sp.strict_load(path.read_text(encoding="utf-8"))
        assert sp._strict_canon(rendered) == path.read_bytes()
    chain = sp.build_chain(records, SPEC_ALL)
    assert sp.verify_receipts(chain)["decision"] == "VERIFIED"


def test_build_synth_rundir_refuses_bad_root():
    with pytest.raises(sp.ChainError) as caught:
        sp.build_synth_rundir("", SPEC_MIN)
    assert "SYNTH:ROOT_MALFORMED" in str(caught.value)


# --- probes ---------------------------------------------------------------------


def test_probe_engines_measures_ten_controls():
    report = sp.probe_engines()
    assert report["n_total"] == 10
    assert report["n_ok"] == 10
    assert report["all_ok"] is True
    assert [p["probe"] for p in report["probes"]][0] == "c1_pae_spec_bytes_deterministic"


def test_probe_engines_offline_repeatable():
    one = sp.probe_engines()
    two = sp.probe_engines()
    assert one == two


def test_probe_machine_number_or_unavailable():
    report = sp.probe_machine()
    assert isinstance(report["cpu"], int) and report["cpu"] > 0 or report["cpu"] == "UNAVAILABLE"
    assert report["ram"] == "UNAVAILABLE"


# --- honesty fields ----------------------------------------------------------------


def test_unsigned_honest_never_signs():
    assert "never signs" in sp.UNSIGNED_HONEST
    assert sp.PRODUCTION_ADMISSION == "NOT_EVALUATED"
    assert "Conjecture 1" in sp.LAMBDA_STATUS


def test_labels_honesty_complete():
    labels = sp.LABELS_HONESTY["labels"]
    for key in (
        "recorded_report",
        "parity",
        "inputs",
        "self_hash",
        "signature",
        "wall_ms",
        "production_admission",
        "lambda_status",
    ):
        assert key in labels


def test_genesis_is_64_zeros():
    assert sp.GENESIS == "0" * 64
    assert PAYLOAD_TYPE == "application/vnd.in-toto+json"
    assert GOVERNANCE_PREDICATE_TYPE == "https://szl.holdings/governance/v1"


def test_ephemeral_material_never_enters_chain_bytes():
    chain, _ = _chain_with_clean_record()
    blob = sp.canonical(chain)
    # the chain's own "signature" key is the UNSIGNED_HONEST text; the DSSE
    # envelope's ephemeral material (keyid, base64 sig, PEM) never appears
    assert b"-----BEGIN" not in blob
    assert b"keyid" not in blob
    assert b'"signatures"' not in blob
    assert b'"payload"' not in blob


def test_records_carry_only_deterministic_projection():
    record = _clean_record()
    blob = sp.canonical(record["recorded_report"])
    assert b"signatures" not in blob
    assert b"payload" not in blob
    assert b"keyid" not in blob
