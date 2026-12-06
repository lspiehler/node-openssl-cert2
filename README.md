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
- `x509.getDistinguishedName` returns `/` (an empty subject) for an object whose values are all empty lists, such as `{}`, as it does for `[]`; `CASignCSR` used to fail on those. A subject that gives no attribute at all (e.g. `{postalCode: 70112}`) still fails, with `Invalid subject: no value is a string or a list of strings`.
