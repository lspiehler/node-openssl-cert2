const node_openssl = require('../index.js');
var openssl = new node_openssl();

// calls fn and waits a moment after its first callback, so a second callback for the same call is counted too
function call(fn, params) {
    return new Promise(function(resolve) {
        const calls = [];
        fn(params, function(err, result) {
            calls.push({err: err, result: result});
            if(calls.length == 1) {
                setTimeout(function() {
                    resolve({err: calls[0].err, result: calls[0].result, callbacks: calls.length});
                }, 500);
            }
        });
    });
}

// Synthetic requests and a certificate (made byte by byte with a throwaway key) that OpenSSL prints in a way the -text
// reading can't follow. Each used to throw inside openssl's exit handler, which stopped the whole process; each is now
// a parse error.

// a challengePassword attribute with no value: openssl prints "Error printing certificate request", exits 0 and stops
const EMPTY_CHALLENGE = `-----BEGIN CERTIFICATE REQUEST-----
MIHlMIGLAgEAMBoxGDAWBgNVBAMMD2J1aWxkZXIuZXhhbXBsZTBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABL09tVI++/9Y5k5NRIBmLPGI+XvKy/KF9jRUmDEDp5jt
9aXYyffFEizoxQMRzEvoxvvddhzQtPVge11qgSkKC1igDzANBgkqhkiG9w0BCQcx
ADAKBggqhkjOPQQDAgNJADBGAiEAmIgvkaN4BhNlMmbnAMjZLp4IFMQWYxjK7FL5
p0ESMxoCIQCC6GpfdKx4Bb3/DOwvlfe7cEwm4nHEYjErRSRsSyRYhA==
-----END CERTIFICATE REQUEST-----`;

// an unstructuredName "a\nX509v3 forged\nb": openssl prints it raw, so a line reads as an extension header without ':'
const FORGED_HEADER = `-----BEGIN CERTIFICATE REQUEST-----
MIH2MIGeAgEAMBoxGDAWBgNVBAMMD2J1aWxkZXIuZXhhbXBsZTBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABL09tVI++/9Y5k5NRIBmLPGI+XvKy/KF9jRUmDEDp5jt
9aXYyffFEizoxQMRzEvoxvvddhzQtPVge11qgSkKC1igIjAgBgkqhkiG9w0BCQIx
EwwRYQpYNTA5djMgZm9yZ2VkCmIwCgYIKoZIzj0EAwIDRwAwRAIgPQse3eYnqD3l
oUGFe9FnkYuxCz45Jf9IvywNPNJc3VACIHan7Fas/gkHlc0WHVZzw00GNCBkG47A
UFxhMzsB6GRo
-----END CERTIFICATE REQUEST-----`;

// an OCSP access description followed by an unknown extension "\nOCSP\n", whose line reads as an OCSP entry without ' - '
const FORGED_OCSP = `-----BEGIN CERTIFICATE-----
MIIBcTCCARigAwIBAgIQSx08Xm9wgZKjtMXW5/gJETAKBggqhkjOPQQDAjAVMRMw
EQYDVQQDDApCdWlsZGVyIENBMB4XDTI2MDEwMTAwMDAwMFoXDTI3MDEwMTAwMDAw
MFowGjEYMBYGA1UEAwwPYnVpbGRlci5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEvT21Uj77/1jmTk1EgGYs8Yj5e8rL8oX2NFSYMQOnmO31pdjJ98US
LOjFAxHMS+jG+912HNC09WB7XWqBKQoLWKNFMEMwMAYIKwYBBQUHAQEEJDAiMCAG
CCsGAQUFBzABhhRodHRwOi8vb2NzcC5leGFtcGxlLzAPBgMqAwQECAwGCk9DU1AK
MAoGCCqGSM49BAMCA0cAMEQCIC67UKKtl1Mrtjwafv7v9cgvM+F0Od5Z9W+aKxa1
qGY7AiAZkDnNHEBfDYBdoqG3o+xaiVt1i9tj8NRiqMZampWRww==
-----END CERTIFICATE-----`;

test('a request with an attribute that has no value is refused, not thrown', async function() {
    const parsed = await call(openssl.csr.parse, {csr: EMPTY_CHALLENGE, verify: false});
    expect(parsed.err).toBe("Unable to read the certificate request: OpenSSL can't print all of it (an attribute with no value, for example): create a new request");
    expect(parsed.result.data).toBe(false);
    expect(parsed.result.command[0]).toMatch(/ -in request\.csr$/);
    expect(parsed.callbacks).toBe(1);
});

test('a request whose attribute text breaks the reading is refused, not thrown', async function() {
    const parsed = await call(openssl.csr.parse, {csr: FORGED_HEADER, verify: false});
    expect(parsed.err).toMatch(/^Unable to read the certificate request: .+: create a new request$/);
    expect(parsed.result.data).toBe(false);
    expect(parsed.result.command[0]).toMatch(/ -in request\.csr$/);
    expect(parsed.callbacks).toBe(1);
});

test('a certificate whose extension text breaks the reading is refused, not thrown', async function() {
    const parsed = await call(openssl.x509.parse, {cert: FORGED_OCSP});
    expect(parsed.err).toMatch(/^Unable to read the certificate: .+: get a fresh copy from its issuer$/);
    expect(parsed.result.data).toBe(false);
    expect(parsed.result.command[0]).toMatch(/ -in cert\.crt$/);
    expect(parsed.callbacks).toBe(1);
});

test('a request with a challenge password still parses', async function() {
    const key = await call(openssl.keypair.generateECC, {curve: 'prime256v1'});
    const csr = await call(openssl.csr.create, {key: key.result.data, options: {hash: 'sha256', subject: {commonName: 'parse.example'}, requestAttributes: {challengePassword: 'secret'}}});
    expect(csr.err).toBeFalsy();
    const parsed = await call(openssl.csr.parse, {csr: csr.result.data, verify: true});
    expect(parsed.err).toBeFalsy();
    expect(parsed.result.data.attributes.challengePassword).toBe('secret');
    expect(parsed.callbacks).toBe(1);
});

// openssl reads only the first PEM block and closes stdin, so writing a long tail after it fails with EPIPE; that used to
// call back with the EPIPE error and then again with the result
test('a request followed by a long tail calls back once, with the result', async function() {
    const key = await call(openssl.keypair.generateECC, {curve: 'prime256v1'});
    const csr = await call(openssl.csr.create, {key: key.result.data, options: {hash: 'sha256', subject: {commonName: 'tail.example'}}});
    expect(csr.err).toBeFalsy();
    const parsed = await call(openssl.csr.parse, {csr: csr.result.data + '\n' + 'x'.repeat(150000), verify: false});
    expect(parsed.err).toBeFalsy();
    expect(parsed.result.data.subject.commonName).toBe('tail.example');
    expect(parsed.callbacks).toBe(1);
});

test('a command openssl refuses calls back once, with the error', async function() {
    const parsed = await call(openssl.csr.parse, {csr: 'not a request', verify: false});
    expect(parsed.err).toBeTruthy();
    expect(parsed.result.data).toBe(false);
    expect(parsed.callbacks).toBe(1);
});
