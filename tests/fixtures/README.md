# Test fixtures

`rsa2048.pkcs1.der` is a **test-only** RSA-2048 private key (PKCS#1 DER). The software authenticator uses it to produce RS256 signatures, because `ring` cannot generate RSA keys.

It protects nothing. Never reuse it, and expect secret scanners to flag it: that is a false positive. The file is excluded from the published crate (see `include` in `Cargo.toml`).

To regenerate it:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER -out /tmp/k.der
openssl rsa -in /tmp/k.der -inform DER -traditional -outform DER -out rsa2048.pkcs1.der
```
