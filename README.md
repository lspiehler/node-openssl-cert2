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
- `x509.parse` returns `critical: true` in `extensions.SANs` (as its first key, as in `keyUsage`) when the certificate's subjectAltName is critical, and leaves it out otherwise, so the parsed SANs sign the same flag again. `csr.parse` never returns it: a request's flag is not the certificate's.
- `x509.getDistinguishedName` returns `/` (an empty subject) for an object whose values are all empty lists, such as `{}`, as it does for `[]`; `CASignCSR` used to fail on those. A subject that gives no attribute at all (e.g. `{postalCode: 70112}`) still fails, with `Invalid subject: no value is a string or a list of strings`.
