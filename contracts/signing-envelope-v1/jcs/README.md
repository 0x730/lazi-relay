# Published JCS test vectors — vendored

From <https://github.com/cyberphone/json-canonicalization>, `testdata/`.
Copyright 2018 Anders Rundgren, Apache License 2.0 — see [`LICENSE`](./LICENSE).

Vendored rather than fetched so the gate has no network dependency, and so a
second implementation of [`../../signing-envelope-v1.md`](../../signing-envelope-v1.md)
can be checked against the same bytes this repository was checked against.

`input/<name>.json` is the input; `output/<name>.json` is the expected RFC 8785
canonical form.

## What a conforming implementation must do with each

Two vectors deviate. **Both deviate for exactly one reason — the NFC rule in
§3 of the contract — and for no other.** That was verified, not assumed.

| Vector | Expected result | Why |
| --- | --- | --- |
| `french` | **Byte-identical match** | Key ordering ignores locale: `péché` before `pêche`. |
| `weird` | **Deviates — declared** | Surrogate-pair and control-character keys. NFC decomposes `דּ` (U+FB33) to U+05D3 U+05BC, because U+FB33 is on the Unicode composition-exclusion list and NFC does not recompose it. That moves the key from after `€` to before it. Everything else in this vector matches, including `😂` (U+1F602) sorting before U+FB33 in the unnormalised form — the proof that ordering is by UTF-16 code unit, not code point. |
| `unicode` | **Deviates — declared** | The vector's whole point is that JCS does *not* normalise: `A` + U+030A stays decomposed. This contract does normalise. This is the deviation, stated. |
| `arrays` | **Rejected** | Contains `56`, `null`, `true`. |
| `structures` | **Rejected** | Contains `56.0`, `5`. |
| `values` | **Rejected** | The ECMAScript number clause — `1E30`, `4.50`, `2e-3`. |

The three `Rejected` vectors are not failures to fix. §2 of the contract forbids
JSON numbers, `true`, `false` and `null` in a signed payload, and requires an
implementation to **reject** such a payload rather than serialise it. These
three are the tests that the rejection actually happens; an implementation that
silently canonicalises them is wrong in the direction that matters.

## Checking the current reference implementation

```
python3 ../generate-vectors.py     # regenerates ../vectors.json
```

The generator's `jcs()` function is the reference implementation of §2 and §3.
It was run against all six vectors above and produced exactly the results in
this table.
