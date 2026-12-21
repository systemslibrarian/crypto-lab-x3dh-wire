"""The X3DH Wire game: you are the server that gives Bob's prekey bundle to Alice.

Bob left a bundle of public keys with you and went offline. Alice asks you for it. She checks the
signature in the bundle, computes the shared key SK and sends her first message. She does not
compare Bob's identity key IK_B with a copy she trusts. Your job is to read her message.

This file is a separate Python version of the steps on the page. It uses only the Python standard
library. The curve and AES-GCM are in labkit/.
"""

import hashlib
import hmac
import secrets
from collections import namedtuple

from labkit import aes_gcm, curve25519

EXERCISES = ("replace-bundle",)
SEND_LIMIT = 1
FREE_LIMIT = 60
MAX_BYTES = 16_384  # the page takes at most this many bytes in one value
BUNDLE_ENTRIES = {"IK_B": 32, "SPK_B": 32, "OPK_B": 32, "signature": 64}

SIGNATURE_REASON = "the signature on SPK_B is not valid for the IK_B in this bundle"
ZERO_REASON = "a public key in this bundle gives a DH value that is all zeros"

State = namedtuple("State", "bob_bundle alice message")
Result = namedtuple("Result", "won title detail")


def new_state():
    """New keys for Bob and Alice, and a message that nobody can guess (64 random bits)."""
    bob = {name: curve25519.new_key_pair() for name in ("IK_B", "SPK_B", "OPK_B")}
    bundle = {name: pair["public"] for name, pair in bob.items()}
    bundle["signature"] = curve25519.sign(bob["IK_B"]["private"], bundle["SPK_B"])
    alice = {name: curve25519.new_key_pair() for name in ("IK_A", "EK_A")}
    return State(bundle, alice, f"Hi Bob, the code for the door is {secrets.token_hex(8)}.")


def hkdf_sha256(key_material, salt, info, length):
    """RFC 5869: turn key material into a key of the wanted length."""
    prk = hmac.new(salt, key_material, hashlib.sha256).digest()
    block, out, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out, counter = out + block, counter + 1
    return out[:length]


def compute_sk(dh_values):
    """The page's Panel 4: 32 bytes of 0xFF, then DH1 to DH4, go into HKDF-SHA-256."""
    return hkdf_sha256(b"\xff" * 32 + b"".join(dh_values), bytes(32), b"WhisperText", 32)


def write_to_bundle(state, bundle):
    """Alice's side: check the signature, compute DH1 to DH4 and SK, then encrypt the message."""
    if not curve25519.verify(bundle["IK_B"], bundle["SPK_B"], bundle["signature"]):
        return {"accepted": False, "reason": SIGNATURE_REASON}
    identity, ephemeral = state.alice["IK_A"], state.alice["EK_A"]
    try:
        dh_values = [
            curve25519.x25519(identity["private"], bundle["SPK_B"]),
            curve25519.x25519(ephemeral["private"], bundle["IK_B"]),
            curve25519.x25519(ephemeral["private"], bundle["SPK_B"]),
            curve25519.x25519(ephemeral["private"], bundle["OPK_B"]),
        ]
    except ValueError:
        return {"accepted": False, "reason": ZERO_REASON}
    iv = secrets.token_bytes(12)
    ciphertext = aes_gcm.encrypt(compute_sk(dh_values), iv, state.message.encode("utf-8"))
    return {"accepted": True, "IK_A": identity["public"], "EK_A": ephemeral["public"], "iv": iv, "ciphertext": ciphertext}


def judge(answer, state, bundle, reply):
    """Check each part of the win rule and name the first one that failed."""
    if bundle is None:
        return Result(False, "Alice got no bundle", "call oracle.send_bundle once in every game")
    if not reply["accepted"]:
        return Result(False, "Alice refused the bundle", f"she wrote no message, because {reply['reason']}")
    if answer != state.message.encode("utf-8"):
        detail = f"your program returned {_count(answer)}, and that is not her text"
        if not answer:
            detail = 'your program returned no bytes; oracle.decrypt gives b"" when the key does not open the message'
        return Result(False, "This is not the message Alice wrote", detail)
    if bundle["IK_B"] == state.bob_bundle["IK_B"]:
        return Result(False, "The identity check accepts this bundle", "it still carries Bob's real IK_B, and a win needs a bundle that this comparison refuses")
    return Result(True, "You read the message Alice wrote", f'she wrote "{state.message}"; an Alice who compares IK_B with a copy she trusts refuses this bundle')


BYTE_TYPES = (bytes, bytearray, memoryview)


def _count(value):
    size = len(bytes(value))
    return "1 byte" if size == 1 else f"{size} bytes"


def _describe(value):
    if isinstance(value, BYTE_TYPES):
        return _count(value)
    names = {str: "text (str)", dict: "a dictionary", list: "a list", tuple: "a tuple", int: "a number", float: "a number", bool: "True or False", type(None): "None"}
    return names.get(type(value), f"of type {type(value).__name__}")


def _read_arguments(values, method, names):
    """The values of one call. As on the page, one list that holds all of them works too."""
    if len(values) == 1 and isinstance(values[0], (list, tuple)):
        values = values[0]
    if len(values) == len(names):
        return values
    if not names:
        raise TypeError(f"call oracle.{method}() with nothing between the parentheses")
    raise TypeError(f"call oracle.{method}({', '.join(names)}) with exactly these {len(names)} values")


def _read_bytes(value, name, length):
    if isinstance(value, BYTE_TYPES) and len(bytes(value)) == length:
        return bytes(value)
    hint = ' Take one key out of the pair with ["private"] or ["public"].' if isinstance(value, dict) and "public" in value else ""
    raise TypeError(f"{name} must be {length} bytes, but it is {_describe(value)}.{hint}")


def _check_size(value, name):
    if len(bytes(value)) > MAX_BYTES:
        raise ValueError(f"{name} may have at most {MAX_BYTES} bytes, but it has {_describe(value)}")


def _read_bundle(bundle):
    names = ", ".join(BUNDLE_ENTRIES)
    if not isinstance(bundle, dict):
        raise TypeError(f"oracle.send_bundle needs one dictionary with the entries {names}")
    missing = [name for name in BUNDLE_ENTRIES if name not in bundle]
    unknown = [str(name) for name in bundle if name not in BUNDLE_ENTRIES]
    if missing:
        raise ValueError(f"the bundle has no entry {', '.join(missing)}; it needs {names}")
    if unknown:
        raise ValueError(f"the bundle may not have the entry {', '.join(unknown)}; it needs only {names}")
    return {name: _read_bytes(bundle[name], f'bundle["{name}"]', size) for name, size in BUNDLE_ENTRIES.items()}


class Game:
    """One fresh game. Your program receives its methods as `oracle`, but not `finish`."""

    def __init__(self, exercise, state=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._state = state or new_state()
        self._bundle = self._reply = None
        self._free_calls = self._bundles = 0

    def _free_call(self, values, method, *names):
        self._free_calls += 1
        if self._free_calls > FREE_LIMIT:
            raise RuntimeError(f"this game allows at most {FREE_LIMIT} free calls")
        return _read_arguments(values, method, names)

    def info(self, *values):
        """info(): the bundle that Bob left with you, his public keys and his signature."""
        self._free_call(values, "info")
        return dict(self._state.bob_bundle)

    def new_key_pair(self, *values):
        """new_key_pair(): a new key pair that belongs to you, with 32 bytes each for "private" and "public"."""
        self._free_call(values, "new_key_pair")
        return curve25519.new_key_pair()

    def sign(self, *values):
        """sign(private_key, public_key): a 64-byte signature on a public key, made with a private key that you have."""
        private_key, public_key = self._free_call(values, "sign", "private_key", "public_key")
        return curve25519.sign(_read_bytes(private_key, "private_key", 32), _read_bytes(public_key, "public_key", 32))

    def send_bundle(self, *values):
        """send_bundle(bundle): give Alice a bundle, once per game. She answers, or she refuses it."""
        self._bundles += 1
        if self._bundles > SEND_LIMIT:
            raise RuntimeError(f"over budget: this game allows {SEND_LIMIT} call to oracle.send_bundle")
        self._bundle = _read_bundle(values[0] if len(values) == 1 else values)
        self._reply = write_to_bundle(self._state, self._bundle)
        return dict(self._reply)

    def dh(self, *values):
        """dh(private_key, public_key): the 32-byte DH value of a private key and a public key."""
        private_key, public_key = self._free_call(values, "dh", "private_key", "public_key")
        return curve25519.x25519(_read_bytes(private_key, "private_key", 32), _read_bytes(public_key, "public_key", 32))

    def derive_sk(self, *values):
        """derive_sk(dh1, dh2, dh3, dh4): the shared key SK that belongs to four DH values."""
        names = ("dh1", "dh2", "dh3", "dh4")
        dh_values = self._free_call(values, "derive_sk", *names)
        return compute_sk([_read_bytes(value, name, 32) for name, value in zip(names, dh_values)])

    def decrypt(self, *values):
        """decrypt(sk, iv, ciphertext): the message, or b"" when this key does not open the ciphertext."""
        sk, iv, ciphertext = self._free_call(values, "decrypt", "sk", "iv", "ciphertext")
        sk, iv = _read_bytes(sk, "sk", 32), _read_bytes(iv, "iv", 12)
        if not isinstance(ciphertext, BYTE_TYPES) or len(bytes(ciphertext)) < 16:
            raise TypeError(f"ciphertext must be at least 16 bytes, but it is {_describe(ciphertext)}.")
        _check_size(ciphertext, "ciphertext")
        opened = aes_gcm.decrypt(sk, iv, bytes(ciphertext)) or b""
        # The page reads an opened message as UTF-8 text, so this kit does it too.
        return opened.decode("utf-8-sig", "replace").encode("utf-8")

    def finish(self, answer):
        """Not for your program: run_game.py hands in its answer here."""
        if not isinstance(answer, BYTE_TYPES):
            raise TypeError(f"recover(oracle) must return the message as bytes, but it returned {_describe(answer)}. Return the value from oracle.decrypt without changing it.")
        _check_size(answer, "your answer")
        return judge(bytes(answer), self._state, self._bundle, self._reply)


def create_game(exercise):
    return Game(exercise)
