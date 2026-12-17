import hashlib, hmac, json, base64, unicodedata
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58btc(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = B58[r] + out
    for b in data:                     # leading zero bytes -> '1'
        if b == 0: out = "1" + out
        else: break
    return out

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

def nfc(s: str) -> str:
    """JCS deliberately does NOT normalise. This contract does, one layer above."""
    return unicodedata.normalize("NFC", s)

def jcs(obj) -> bytes:
    """RFC 8785 for the subset this contract allows: objects, strings, arrays.
    Keys sorted by UTF-16 code unit; no whitespace; JSON string escaping."""
    def key(k): return [ord(c) for c in k.encode("utf-16-be").decode("utf-16-be")] and k.encode("utf-16-be")
    def ser(o):
        if isinstance(o, str):
            return json.dumps(nfc(o), ensure_ascii=False, separators=(",", ":"))
        if isinstance(o, dict):
            items = sorted(((nfc(k), v) for k, v in o.items()),
                           key=lambda kv: kv[0].encode("utf-16-be"))
            return "{" + ",".join(ser(k) + ":" + ser(v) for k, v in items) + "}"
        if isinstance(o, list):
            return "[" + ",".join(ser(v) for v in o) + "]"
        raise TypeError(f"JSON numbers/bools/null are not allowed in a signed payload: {o!r}")
    return ser(obj).encode("utf-8")

# RFC 8032 section 7.1 TEST 1 -- a published keypair, so an implementer can
# cross-check the key material without trusting this repo.
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
sk = Ed25519PrivateKey.from_private_bytes(SEED)
pk = sk.public_key().public_bytes_raw()
assert pk.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk.hex()

did = "did:key:z" + b58btc(b"\xed\x01" + pk)

# A household id is 16 random bytes, base58btc. This one is fixed and obviously
# a test value: 16 bytes of 0x42. Never generate one this way.
HID = b58btc(b"\x42" * 16)

def fingerprint(did_str: str) -> str:
    h = hashlib.sha256(b"lazi-fingerprint-v1:" + did_str.encode("ascii")).digest()
    n = int.from_bytes(h[:8], "big") % (10 ** 16)
    d = f"{n:016d}"
    return " ".join(d[i:i+4] for i in range(0, 16, 4))

def envelope(payload: dict):
    header = {"alg": "EdDSA", "kid": did}
    hb, pb = jcs(header), jcs(payload)
    signing_input = (b64u(hb) + "." + b64u(pb)).encode("ascii")
    sig = sk.sign(signing_input)
    return {
        "payload": payload,
        "canonicalBytes": pb.decode("utf-8"),
        "canonicalBytesHex": pb.hex(),
        "protectedHeader": hb.decode("utf-8"),
        "signingInput": signing_input.decode("ascii"),
        "detachedJws": b64u(hb) + ".." + b64u(sig),
        "signatureHex": sig.hex(),
    }

# --- Per-complex identity ------------------------------------------------
# One household seed, two complexes, two identities with nothing in common.
# Generated with the platform's own HKDF, so the hand-written one in
# `Hkdf.kt` is checked against an implementation sharing no code with it.

def derive(seed: bytes, complex_id: str, info: str, length: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=complex_id.encode("utf-8"),
        info=info.encode("utf-8"),
    ).derive(seed)

def identity_for(complex_id: str) -> dict:
    hid_bytes = derive(SEED, complex_id, "lazi-hid-v1", 16)
    key_seed = derive(SEED, complex_id, "lazi-sig-v1", 32)
    sk_c = Ed25519PrivateKey.from_private_bytes(key_seed)
    pk_c = sk_c.public_key().public_bytes_raw()
    did_c = "did:key:z" + b58btc(b"\xed\x01" + pk_c)
    return {
        "complexId": complex_id,
        "householdId": b58btc(hid_bytes),
        "householdIdHex": hid_bytes.hex(),
        "signingSeedHex": key_seed.hex(),
        "did": did_c,
        "fingerprint": fingerprint(did_c),
    }

# Two complexes for one household. The point of the pair is what it proves:
# nothing about the first identity is recoverable from the second.
COMPLEX_A = "9BYzAer6QtbStWaJLKusZT"
COMPLEX_B = "7Ld3Hqm2XvNcRbTgYuPkWs"

vectors = {
    "did": did,
    "publicKeyHex": pk.hex(),
    "privateKeySeedHex": SEED.hex(),
    "privateKeySource": "RFC 8032 section 7.1, TEST 1 -- published, never use for a real household",
    "fingerprint": fingerprint(did),
    "householdId": HID,
    "derivedIdentities": {
        "note": "One seed, two complexes. hid and signing key are HKDF-SHA256 over "
                "the complex id as salt; nothing links the two, and neither yields "
                "the other. See card 0062.",
        "seedHex": SEED.hex(),
        "identities": [identity_for(COMPLEX_A), identity_for(COMPLEX_B)],
    },
    "cases": [
        {"name": "reading-ascii",
         "note": "The base reading: a month and an index from the whatsapp-index-message-v2 fixture, a neutral label, and hid.",
         **envelope({"typ": "ro.asistentlocatar.reading.v1", "hid": HID, "id": "Casa 7 ap 3",
                     "luna": "2026-05", "index": "776"})},
        {"name": "reading-diacritics",
         "note": "Romanian diacritics in the identifier: pins UTF-8 handling in canonicalisation.",
         **envelope({"typ": "ro.asistentlocatar.reading.v1", "hid": HID, "id": "Casă 7 ap 3 — scara C",
                     "luna": "2026-05", "index": "776"})},
        {"name": "reading-decimal-index",
         "note": "A decimal index travels as a string; no JSON number is ever signed.",
         **envelope({"typ": "ro.asistentlocatar.reading.v1", "hid": HID, "id": "Casa 7 ap 3",
                     "luna": "2026-06", "index": "776.5"})},
        {"name": "reading-decomposed-nfc",
         "note": "Same identifier typed decomposed (a + U+0306). NFC makes the canonical "
                 "bytes -- and therefore the signature -- identical to reading-diacritics.",
         **envelope({"typ": "ro.asistentlocatar.reading.v1", "hid": HID,
                     "id": "Casa\u0306 7 ap 3 \u2014 scara C",
                     "luna": "2026-05", "index": "776"})},
        # communication-artifacts-v1 section 6. The ballot is the payload the
        # family exists for; the other three are here so a verifier of any
        # artifact has something to check itself against.
        {"name": "ballot",
         "note": "A #VOT for the poll of communication-artifacts-v1 section 4. "
                 "`optiune` is a decimal string: no JSON number is ever signed. `la` is "
                 "already canonical here -- UTC, whole seconds -- so a message rendering "
                 "the same instant as 2026-09-18T22:04:00+03:00 signs to these same "
                 "bytes. That conversion is the implementation's, not this file's.",
         **envelope({"typ": "ro.asistentlocatar.ballot.v1",
                     "sondaj": "sondaj-2026-09-parcare", "hid": HID, "id": "Casa 7 ap 3",
                     "optiune": "2", "la": "2026-09-18T19:04:00Z"})},
        {"name": "poll",
         "note": "A #SONDAJ. `optiuni` is an array in option order, because the option's "
                 "meaning is its position.",
         **envelope({"typ": "ro.asistentlocatar.poll.v1", "hid": HID,
                     "id": "sondaj-2026-09-parcare", "de-la": "Casa 7 ap 3",
                     "intrebare": "Mont\u0103m bariera la intrare?",
                     "optiuni": ["Da", "Nu", "M\u0103 ab\u021bin"],
                     "termen": "2026-09-20T20:00:00Z",
                     "eligibilitate": "oricine-din-grup"})},
        {"name": "poll-no-deadline",
         "note": "The same poll with no `termen` line. The field is OMITTED, never an "
                 "empty string: the two canonicalise differently and a verifier that "
                 "guesses wrong sees tampering.",
         **envelope({"typ": "ro.asistentlocatar.poll.v1", "hid": HID,
                     "id": "sondaj-2026-09-parcare", "de-la": "Casa 7 ap 3",
                     "intrebare": "Mont\u0103m bariera la intrare?",
                     "optiuni": ["Da", "Nu", "M\u0103 ab\u021bin"],
                     "eligibilitate": "oricine-din-grup"})},
        {"name": "announcement",
         "note": "An #ANUNT with both optional fields present.",
         **envelope({"typ": "ro.asistentlocatar.announcement.v1", "hid": HID,
                     "id": "anunt-2026-09-a", "de-la": "Administra\u021bie",
                     "titlu": "Oprire ap\u0103 joi",
                     "text": "Joi 12.09 \u00eentre 09:00 \u0219i 14:00 se opre\u0219te "
                             "apa pe toat\u0103 strada.",
                     "termen": "2026-09-12", "doc": "factura-2026-08.pdf"})},
        {"name": "result",
         "note": "A #REZULTAT. `optiuni` is an object keyed by the option number as a "
                 "string, because a tally is sparse and an array would have to invent "
                 "a zero to hold a place.",
         **envelope({"typ": "ro.asistentlocatar.result.v1", "hid": HID,
                     "sondaj": "sondaj-2026-09-parcare", "de-la": "Casa 7 ap 3",
                     "regula": "ultimul-vot-per-gospodarie-v1",
                     "optiuni": {"1": "12", "2": "5", "3": "2"},
                     "eligibili": "34", "numarate": "19", "tarzii": "2", "invalide": "1"})},
        {"name": "result-ten-options",
         "note": "A tally with ten options. JCS sorts object keys by UTF-16 code unit, "
                 "so \"10\" sorts BEFORE \"2\" -- the place two implementations that "
                 "reached for numeric order would disagree.",
         **envelope({"typ": "ro.asistentlocatar.result.v1",
                     "sondaj": "sondaj-2026-09-culoare", "hid": HID, "de-la": "Casa 7 ap 3",
                     "regula": "ultimul-vot-per-gospodarie-v1",
                     "optiuni": {str(n): str(n) for n in range(1, 11)}})},
    ],
}
print(json.dumps(vectors, ensure_ascii=False, indent=2))
