# Internals

## Signing

Nested ZIPs (any `.zip` case) are signed before the parent archive, up to a
nesting depth of 10; signed nested copies are streamed through temp files,
never held whole in memory. The signer writes SHA-256 file digests to
`META-INF/MANIFEST.MF`, manifest digests to `META-INF/CERT.SF`, and the RSA
signature block to `META-INF/CERT.RSA`. ZIP entry timestamps come from the
certificate's `notBefore` date. Signed attributes include `signingTime`, so
signatures differ between runs even though entry timestamps are reproducible.

The signer rejects duplicate names and checks the staged archive's CRCs
before publishing it. Published output takes the input file's permissions
(0644 for stdin input). Signing requires both `--private-key` and
`--public-key`, or neither (embedded dev key).

## Verification

The verifier selects the embedded signer certificate by issuer and serial
number, checks it against the expected public key or certificate pin, and
verifies the RSA signature. Every `.SF` signature pair in `META-INF` must
verify. The signer certificate must have been valid at signing time (from
the PKCS7 `signingTime` attribute when present, otherwise verification
time). Signed attributes must include the `.SF` digest. Without signed
attributes, the signature covers the `.SF` file directly.

The verifier checks manifest and payload digests and rejects duplicate
archive entries. It accepts SHA-1, SHA-256, SHA-384, and SHA-512 digests for
verification.
