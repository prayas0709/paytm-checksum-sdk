"""What paytmchecksum 1.7.0 does today. Every test here passes against the
published package, and each one is a defect.

    pip install paytmchecksum pycryptodome pytest
    pytest -q test_defects.py
"""

import importlib.metadata as metadata

import pytest
from paytmchecksum import PaytmChecksum

KEY = "merchant_key_123"


def test_package_declares_no_dependencies():
    """pip install paytmchecksum installs nothing else, but the module imports Crypto."""
    declared = metadata.requires("paytmchecksum")
    assert not declared


def test_the_module_imports_pycryptodome_at_import_time():
    import paytmchecksum

    source = open(paytmchecksum.__file__.replace("__init__.py", "PaytmChecksum.py")).read()
    assert "from Crypto.Cipher import AES" in source


def test_numeric_parameter_raises_attribute_error():
    """A payment amount is a number in most integrations."""
    with pytest.raises(AttributeError):
        PaytmChecksum.generateSignature({"ORDERID": "ORD1", "TXNAMOUNT": 10.5}, KEY)


def test_malformed_checksum_raises_instead_of_returning_false():
    with pytest.raises(Exception):
        PaytmChecksum.verifySignature("ORDERID|ORD1", KEY, "not-base64!!")


def test_verify_signature_mutates_the_callers_dict():
    params = {"ORDERID": "ORD1", "TXNAMOUNT": "10.50"}
    checksum = PaytmChecksum.generateSignature(dict(params), KEY)
    params["CHECKSUMHASH"] = checksum
    PaytmChecksum.verifySignature(params, KEY, checksum)
    assert "CHECKSUMHASH" not in params


def test_comparison_is_not_constant_time():
    import paytmchecksum

    source = open(paytmchecksum.__file__.replace("__init__.py", "PaytmChecksum.py")).read()
    assert "paytm_hash == calculateHash" in source
    assert "compare_digest" not in source
