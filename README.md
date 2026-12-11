# paytmchecksum 1.7.0: `pip install` leaves it unimportable, numeric amounts crash it, and a malformed checksum raises instead of returning False

A reproducible set of defects in Paytm's official Python checksum package (`paytmchecksum` 1.7.0 on PyPI, `paytm/Paytm_Python_Checksum` on GitHub), with a fix and tests.

## The gap

### 1. The package does not declare the dependency it imports

`setup.py` has no `install_requires`, and the module imports `Crypto` (pycryptodome) at import time:

```py
from Crypto.Cipher import AES
```

So the command their own documentation gives produces a package that cannot be imported. Two clean virtualenvs, same result:

```
$ python3 -m venv /tmp/pin1 && /tmp/pin1/bin/pip install paytmchecksum
$ /tmp/pin1/bin/python -c "import paytmchecksum"
ModuleNotFoundError: No module named 'Crypto'
```

The published metadata agrees: `importlib.metadata.requires("paytmchecksum")` is `None`. Every downstream consumer of that metadata - pip, poetry, a lockfile, a CI image, a Dependabot scan - sees a package with no dependencies and gets a broken import.

### 2. A numeric parameter raises `AttributeError`

`getStringByParams` calls `.lower()` on every value:

```py
value = params[key] if params[key] is not None and params[key].lower() != "null" else ""
```

A payment amount is a number in most integrations:

```py
>>> PaytmChecksum.generateSignature({"ORDERID": "ORD1", "TXNAMOUNT": 10.5}, key)
AttributeError: 'float' object has no attribute 'lower'
```

### 3. A malformed checksum raises instead of returning False

`verifySignature` is the function a server calls on an untrusted input, and a checksum it cannot decode makes `decrypt` throw before any comparison happens, so the exception escapes to the caller:

```py
>>> PaytmChecksum.verifySignature("ORDERID|ORD1", key, "not-base64!!")
binascii.Error: Invalid base64-encoded string: number of data characters (9) cannot be 1 more than a multiple of 4
>>> PaytmChecksum.verifySignature("ORDERID|ORD1", key, "")
IndexError: string index out of range
>>> PaytmChecksum.verifySignature("ORDERID|ORD1", key, "AAAA")
ValueError: Data must be padded to 16 byte boundary in CBC mode
```

A verification function that raises on hostile input is a 500 waiting to happen, and it invites the caller to wrap it in a bare `try/except` that returns True.

### 4. Verifying deletes a key from the caller's dict, and compares with `==`

`verifySignature` does `del params["CHECKSUMHASH"]` on the dict it was handed, so the caller's request body loses a field as a side effect. The final comparison is `paytm_hash == calculateHash(params, salt)`, which is not constant time.

## Evidence

Both clean-install runs above were repeated, with identical output. The defects are also visible in the source of the published sdist, and each one is pinned by a test in `test_defects.py` that passes against the published package.

On the documentation: Paytm's checksum implementation page (https://www.paytmpayments.com/docs/checksum-implementation) tells you to install the package with `pip install paytmchecksum`, and the page content I fetched does not mention pycryptodome anywhere. So the documented install is the broken one.

## The fix

`setup.patch` declares the dependency and the supported Python version:

```diff
     license="MIT",
     packages=setuptools.find_packages(),
+    python_requires=">=3.8",
+    install_requires=["pycryptodome"],
```

`checksum.patch` hardens the module without touching the algorithm:

- non-string values (int, float, bool, None, Decimal) are stringified instead of crashing
- `verifySignature` returns `False` for any malformed checksum, never raises
- the caller's dict is left alone
- the comparison uses `hmac.compare_digest`

The checksum itself is unchanged. Given the same parameters and salt, `calculateChecksum` produces a byte-identical result to the original, so checksums already in flight keep verifying in both directions:

```
fixed verifies original: True
original verifies fixed: True
identical with same salt: True
```

## Tests

14 tests, no network, no Paytm account:

- `test_defects.py` - six tests that pass against the published package and describe each defect (no declared dependencies, import-time Crypto, numeric `AttributeError`, malformed checksum raising, caller dict mutated, `==` comparison).
- `test_fixed.py` - eight tests against `paytmchecksum_fixed.py`: roundtrip, numeric and boolean values, byte-identical checksums with the same salt, cross-verification with the original implementation in both directions, tampered body returning `False`, malformed input returning `False`, no mutation, constant-time comparison.

```
$ pytest -q test_defects.py test_fixed.py
14 passed
```

`paytmchecksum_original.py` is Paytm's module, vendored unchanged from `master` (MIT, Paytm), so the compatibility tests compare against the real implementation rather than a paraphrase. `master` and the 1.7.0 sdist on PyPI differ by one line, the salt RNG (`random.SystemRandom` on `master`, `random.choice` in 1.7.0); the checksum algorithm and the defects are identical in both, and the fixed module also cross-verifies with the 1.7.0 file from PyPI in both directions.

## Limits

- The algorithm was not changed, so this is not a security review of the checksum scheme itself. AES-CBC with a fixed IV and a four-character salt are what they are; that is Paytm's design and changing it would break every merchant.
- I did not call Paytm's API. Every test runs locally against the two implementations.
- The patches are against `master` of `paytm/Paytm_Python_Checksum` (last commit `f1efd1d`, 2023-08-02). The 1.7.0 sdist on PyPI carries the same `setup.py` and the same defects, with the one-line salt difference noted above.
- I did not test Python 3.13 or the Python 2 branch the classifiers still advertise.

## Reproduce

```
python3 -m venv /tmp/pin && /tmp/pin/bin/pip install paytmchecksum
/tmp/pin/bin/python -c "import paytmchecksum"     # ModuleNotFoundError: No module named 'Crypto'

/tmp/pin/bin/pip install pycryptodome pytest
pytest -q test_defects.py test_fixed.py
```

MIT.
