https://developer.ibm.com/tutorials/awb-quantum-safe-openssl/

## Build dev container
```
docker build -t lspiehler/node-openssl-cert2-dev:latest .
```

## Run dev container
```
docker run --name node-openssl-cert2-dev -it lspiehler/node-openssl-cert2-dev:latest
```

## Subjects and subjectAltName
- `x509.CASignCSR` and `x509.selfSignCSR` mark the subjectAltName critical when the subject they issue is empty (RFC 5280 4.2.1.6). For `CASignCSR` that is decided from the `-subj` it passes (`options.subject` of `null`, `false`, `[]`, only empty values, or a value such as a nested list that gives no attribute) or, without `options.subject`, from the request's subject, leaving out attributes outside the signing policy unless `preserveDN` is set. For `selfSignCSR` it is decided from the request's subject. `csr.create` doesn't (a request is not a certificate). The issued subject itself is unchanged.
- `options.extensions.SANs.critical` sets the flag yourself, as `keyUsage`'s `critical` does: `true` makes the subjectAltName critical and `false` makes it non-critical, whatever the subject (`x509.CASignCSR`, `x509.selfSignCSR` and `csr.create`). Left out, the flag is automatic as above. **`false` with an empty subject breaks RFC 5280 4.2.1.6**, which requires the subjectAltName to be critical then; it is allowed so you can issue such a certificate on purpose. `critical` is a setting, not a name type: SANs with only `critical` and no names add no subjectAltName, as empty SANs don't. A value that isn't `true` or `false` (e.g. `'true'`, `1`, `null`) is refused: `Provided SANs parameter 'critical' is type string, boolean required`.
  ```
  extensions: {SANs: {critical: true, DNS: ['example.com']}}
  ```
- Known gap: `x509.parse` and `csr.parse` don't return the subjectAltName's critical flag. Their `extensions.SANs` is a map of name types (`DNS`, `IP`, ...) with no place for properties of the extension itself, so parsed SANs never carry `critical`. A renewal that copies parsed SANs into new options therefore gets the automatic flag: an empty subject stays critical, but an explicit `critical: true` on a subject with a value, or `critical: false` on an empty subject, isn't carried over; set it again in the new options. This is a limitation of the parse data structures, to revisit if they are ever redesigned to mirror the ASN.1 (extensions as `{critical, value}`, SANs as typed GeneralNames).
- `x509.getDistinguishedName` returns `/` (an empty subject) for an object whose values are all empty lists, such as `{}`, as it does for `[]`; `CASignCSR` used to fail on those. A subject that gives no attribute at all (e.g. `{postalCode: 70112}`) still fails, with `Invalid subject: no value is a string or a list of strings`.

## OCSP responses

`ocsp.response({request, database, ca, cert, key, password, digest, days, nonce}, callback)` signs a response to a DER OCSP request with `openssl ocsp`. `data` is the signed response as a DER `Buffer`; `text` is OpenSSL's text output.

- `key` may be encrypted: pass its passphrase as `password` (handed to OpenSSL through the environment, never in the command). Without `password`, an encrypted key fails at once instead of waiting for a passphrase.
- `digest` sets the response signature's hash (`-rmd`, e.g. `sha256`); leave it out (or `undefined`) for keys that choose their own (ML-DSA, SLH-DSA).
- `days` (default 7, a whole number above 0) sets nextUpdate; `nonce: false` adds `-no_nonce`, which OpenSSL ignores when answering: a request's nonce is always copied into the response.
- Every file, the responder key included, is written with mode 0600 in a private temp dir, which is removed before the callback runs.
- `request`, `database`, `ca`, `cert` and `key` must be strings or Buffers. A bad input, password, digest or `days` is refused with an error before OpenSSL runs, and the error never contains the password.
