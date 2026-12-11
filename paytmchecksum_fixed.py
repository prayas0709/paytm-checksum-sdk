"""Paytm checksum, fixed.

The algorithm is unchanged: for string parameters the checksum is byte-identical
to the original, so checksums already in flight keep verifying. What changes:

* parameter values that are not strings (int, float, bool, Decimal) are stringified
  instead of raising AttributeError on .lower()
* verifySignature never raises on a malformed checksum: it returns False
* verifySignature does not delete CHECKSUMHASH from the caller's dict
* the final comparison is constant time (hmac.compare_digest)
"""

import base64
import hashlib
import hmac
import random
import string

from Crypto.Cipher import AES

iv = '@@@@&&&&####$$$$'
BLOCK_SIZE = 16


def __pad__(s):
    s = str(s)
    return bytes(s + (BLOCK_SIZE - len(s) % BLOCK_SIZE) * chr(BLOCK_SIZE - len(s) % BLOCK_SIZE), 'utf-8')


def __unpad__(s):
    return s[0:-ord(s[-1])]


def encrypt(input, key):
    input = __pad__(input)
    cipher = AES.new(key.encode("utf8"), AES.MODE_CBC, iv.encode("utf8"))
    input = cipher.encrypt(input)
    return base64.b64encode(input).decode("UTF-8")


def decrypt(encrypted, key):
    encrypted = base64.b64decode(encrypted, validate=True)
    cipher = AES.new(key.encode("utf8"), AES.MODE_CBC, iv.encode("utf8"))
    param = cipher.decrypt(encrypted)
    if isinstance(param, bytes):
        param = param.decode()
    return __unpad__(param)


def generateSignature(params, key):
    if not isinstance(params, (dict, str)):
        raise Exception("string or dict expected, " + str(type(params)) + " given")
    if isinstance(params, dict):
        params = getStringByParams(params)
    return generateSignatureByString(params, key)


def verifySignature(params, key, checksum):
    """Return True or False. Never raises because of a malformed checksum."""
    if not isinstance(params, (dict, str)):
        raise Exception("string or dict expected, " + str(type(params)) + " given")
    if isinstance(params, dict):
        params = getStringByParams({k: v for k, v in params.items() if k != "CHECKSUMHASH"})
    try:
        return verifySignatureByString(params, key, checksum)
    except Exception:
        return False


def generateSignatureByString(params, key):
    salt = generateRandomString(4)
    return calculateChecksum(params, key, salt)


def verifySignatureByString(params, key, checksum):
    paytm_hash = decrypt(checksum, key)
    salt = paytm_hash[-4:]
    return hmac.compare_digest(paytm_hash, calculateHash(params, salt))


def generateRandomString(length):
    return ''.join(random.SystemRandom().choice(string.ascii_uppercase + string.digits + string.ascii_lowercase)
                   for _ in range(length))


def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return "" if value.lower() == "null" else value
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def getStringByParams(params):
    return '|'.join(_as_text(params[key]) for key in sorted(params.keys()))


def calculateHash(params, salt):
    finalString = '%s|%s' % (params, salt)
    hasher = hashlib.sha256(finalString.encode())
    return hasher.hexdigest() + salt


def calculateChecksum(params, key, salt):
    return encrypt(calculateHash(params, salt), key)
