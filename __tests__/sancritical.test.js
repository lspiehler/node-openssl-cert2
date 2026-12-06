const node_openssl = require('../index.js');
const { execFile } = require('child_process');
var openssl = new node_openssl();

function call(fn, params) {
    return new Promise(function(resolve) {
        fn(params, function(err, result) {
            resolve({err: err, result: result});
        });
    });
}

// the issued subject and subjectAltName as OpenSSL prints them, which says whether the extension is critical
function opensslText(cert) {
    return new Promise(function(resolve, reject) {
        const child = execFile('openssl', ['x509', '-noout', '-subject', '-ext', 'subjectAltName'], function(err, stdout) {
            if(err) {
                reject(err);
            } else {
                resolve(stdout);
            }
        });
        child.stdin.end(cert);
    });
}

let key;
let ca;
let csr;

beforeAll(async () => {
    key = (await call(openssl.keypair.generateECC, {curve: 'prime256v1'})).result.data;
    const cacsr = await call(openssl.csr.create, {options: {subject: {commonName: 'SAN Criticality Test CA'}}, key: key});
    ca = (await call(openssl.x509.selfSignCSR, {
        options: {days: 1, subject: {commonName: 'SAN Criticality Test CA'}, extensions: {basicConstraints: {critical: true, CA: true}}},
        csr: cacsr.result.data,
        key: key
    })).result.data;
    csr = (await call(openssl.csr.create, {options: {subject: {commonName: 'from the request'}}, key: key})).result.data;
});

// a Windows template with no subject name, only a UPN
async function sign(options) {
    const signed = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: Object.assign({
        days: 1,
        extensions: {SANs: {otherName: ['1.3.6.1.4.1.311.20.2.3;UTF8:user@example.com']}}
    }, options)});
    expect(signed.err).toEqual(false);
    return opensslText(signed.result.data);
}

const emptySubjects = [null, false, {}, [], {commonName: ''}, {commonName: []}, [{type: 'commonName', value: ''}]];

// RFC 5280 4.2.1.6
test.each(emptySubjects)('An empty subject (%j) is issued with a critical subjectAltName', async (subject) => {
    const text = await sign({subject: subject});
    expect(text).toMatch(/^subject=\s*$/m);
    expect(text).toMatch(/X509v3 Subject Alternative Name: critical/);
    expect(text).toMatch(/othername: UPN:user@example\.com/);
});

test.each([[{commonName: 'x'}], [[{type: 'commonName', value: 'x'}]], [{commonName: ['', 'x']}]])('A subject with a value (%j) keeps a non-critical subjectAltName', async (subject) => {
    const text = await sign({subject: subject});
    expect(text).toMatch(/^subject=CN=x$/m);
    expect(text).toMatch(/X509v3 Subject Alternative Name: *\r?\n/);
    expect(text).not.toMatch(/critical/);
});

test('Without options.subject the request subject is issued and the subjectAltName stays non-critical', async () => {
    const text = await sign({});
    expect(text).toMatch(/^subject=CN=from the request$/m);
    expect(text).not.toMatch(/critical/);
});

test('An object with no values is an empty -subj, as an empty list is', () => {
    expect(openssl.x509.getDistinguishedName({})).toEqual('/');
    expect(openssl.x509.getDistinguishedName({commonName: []})).toEqual('/');
    expect(openssl.x509.getDistinguishedName({commonName: 'x'})).toEqual('/CN=x');
});

test('csr.create and selfSignCSR still write a non-critical subjectAltName', async () => {
    const options = {subject: null, extensions: {SANs: {DNS: ['example.com']}}};
    const request = await call(openssl.csr.create, {options: options, key: key});
    expect(request.err).toEqual(false);
    expect(request.result.files.config).toContain('subjectAltName = @alt_names');
    const self = await call(openssl.x509.selfSignCSR, {options: Object.assign({days: 1}, options), csr: request.result.data, key: key});
    expect(self.err).toEqual(false);
    expect(self.result.files.config).toContain('subjectAltName = @alt_names');
});
