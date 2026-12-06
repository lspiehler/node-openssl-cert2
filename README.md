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
- `x509.CASignCSR` and `x509.selfSignCSR` mark the subjectAltName critical when the certificate's subject will be empty (RFC 5280 4.2.1.6): an `options.subject` of `null`, `false`, `{}`, `[]` or only empty values, or, without `options.subject` (or, for `selfSignCSR`, with a request), a request whose subject is empty or, without `preserveDN`, holds only attributes outside the signing policy. `csr.create` doesn't (a request is not a certificate).
- A subject value must be a string or a list of strings; `CASignCSR` refuses any other value, and `x509.getDistinguishedName` returns `false` for it. `getDistinguishedName` returns `/` (an empty subject) for `null`, `false`, `{}` and `[]`.
