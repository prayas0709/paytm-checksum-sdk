"""The fixed module: same checksums, no crashes.

    pip install pycryptodome pytest
    pytest -q test_fixed.py
"""

import paytmchecksum_fixed as fixed
import paytmchecksum_original as original

KEY = "merchant_key_123"


def test_roundtrip():
    params = {"ORDERID": "ORD1", "TXNAMOUNT": "10.50"}
    assert fixed.verifySignature(params, KEY, fixed.generateSignature(params, KEY))


def test_numeric_and_boolean_values_are_stringified():
    params = {"ORDERID": "ORD1", "TXNAMOUNT": 10.5, "AUTOCAPTURE": True, "NOTE": None}
    checksum = fixed.generateSignature(params, KEY)
    assert fixed.verifySignature(params, KEY, checksum)
    # keys sort as AUTOCAPTURE, NOTE, ORDERID, TXNAMOUNT
    assert fixed.getStringByParams(params) == "true||ORD1|10.5"


def test_string_parameters_produce_identical_checksums_to_the_original():
    for params in ({"ORDERID": "ORD1"}, {"ORDERID": "ORD1", "TXNAMOUNT": "10.50", "CUST_ID": "c1"}):
        text = original.getStringByParams(params)
        assert fixed.calculateChecksum(text, KEY, "aB3d") == original.calculateChecksum(text, KEY, "aB3d")


def test_original_checksums_still_verify_and_vice_versa():
    params = {"ORDERID": "ORD1", "TXNAMOUNT": "10.50"}
    assert fixed.verifySignature(dict(params), KEY, original.generateSignature(dict(params), KEY))
    assert original.verifySignature(dict(params), KEY, fixed.generateSignature(dict(params), KEY))


def test_tampered_body_returns_false():
    checksum = fixed.generateSignature({"ORDERID": "ORD1", "TXNAMOUNT": "10.50"}, KEY)
    assert fixed.verifySignature({"ORDERID": "ORD2", "TXNAMOUNT": "10.50"}, KEY, checksum) is False


def test_malformed_checksum_returns_false():
    assert fixed.verifySignature("ORDERID|ORD1", KEY, "not-base64!!") is False
    assert fixed.verifySignature("ORDERID|ORD1", KEY, "") is False
    assert fixed.verifySignature("ORDERID|ORD1", KEY, None) is False


def test_verify_signature_leaves_the_callers_dict_alone():
    params = {"ORDERID": "ORD1", "TXNAMOUNT": "10.50"}
    checksum = fixed.generateSignature(dict(params), KEY)
    params["CHECKSUMHASH"] = checksum
    assert fixed.verifySignature(params, KEY, checksum) is True
    assert params["CHECKSUMHASH"] == checksum


def test_comparison_is_constant_time():
    import inspect

    assert "compare_digest" in inspect.getsource(fixed.verifySignatureByString)
