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

// a request made by OpenSSL directly, as clients make them, so it can hold any subject
function opensslReq(dn) {
    const tmp = require('tmp');
    const fs = require('fs');
    const dir = tmp.dirSync({unsafeCleanup: true});
    fs.writeFileSync(dir.name + '/key.pem', key);
    fs.writeFileSync(dir.name + '/req.cnf', '[ req ]\ndistinguished_name = dn\n[ dn ]\n');
    return new Promise(function(resolve, reject) {
        execFile('openssl', ['req', '-new', '-key', dir.name + '/key.pem', '-config', dir.name + '/req.cnf', '-subj', dn], function(err, stdout) {
            dir.removeCallback();
            if(err) {
                reject(err);
            } else {
                resolve(stdout);
            }
        });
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
async function sign(options, request) {
    const signed = await call(openssl.x509.CASignCSR, {csr: request || csr, ca: ca, key: key, options: Object.assign({
        days: 1,
        extensions: {SANs: {otherName: ['1.3.6.1.4.1.311.20.2.3;UTF8:user@example.com']}}
    }, options)});
    expect(signed.err).toEqual(false);
    return opensslText(signed.result.data);
}

const emptySubjects = [null, false, {}, [], {commonName: ''}, {commonName: []}, {commonName: ['', '']}, [{type: 'commonName', value: ''}]];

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

// the subject 0.7.42 (master before this change) issues for each shape, '' being an empty subject; nested lists
// such as [['US']] are real template shapes, and a value that is not a string ends or skips the subject there
const masterSubjects = [
    [null, ''],
    [false, ''],
    [[], ''],
    [{commonName: ''}, ''],
    [{commonName: 'x'}, 'CN=x'],
    [{countryName: [['US']]}, ''],
    [{commonName: [['x']]}, ''],
    [{commonName: [[]]}, ''],
    [{countryName: [['US']], commonName: 'x'}, ''],
    [{commonName: 'x', organizationalUnitName: [['a']]}, 'CN=x'],
    [{organizationalUnitName: [['a']], commonName: 'x'}, ''],
    [{commonName: 'x', postalCode: 70112}, 'CN=x'],
    [{commonName: '', postalCode: 70112}, ''],
    [{commonName: ['a', 5, 'c'], organizationName: 'o'}, 'CN=a']
];

function escapeRegExp(text) {
    return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

test.each(masterSubjects)('%j issues the subject it did before (%j), with a SAN critical only when that is empty', async (subject, expected) => {
    const text = await sign({subject: subject});
    expect(text).toMatch(new RegExp('^subject=' + escapeRegExp(expected) + '\\s*$', 'm'));
    if(expected === '') {
        expect(text).toMatch(/X509v3 Subject Alternative Name: critical/);
    } else {
        expect(text).toMatch(/X509v3 Subject Alternative Name: *\r?\n/);
        expect(text).not.toMatch(/critical/);
    }
});

test.each(masterSubjects)('%j without SANs issues the subject it did before (%j)', async (subject, expected) => {
    const signed = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, subject: subject}});
    expect(signed.err).toEqual(false);
    const text = await opensslText(signed.result.data);
    expect(text).toMatch(new RegExp('^subject=' + escapeRegExp(expected) + '\\s*$', 'm'));
});

// these failed in openssl ca before (-subj with nothing after it) and are refused with a clearer message now
test.each([{postalCode: 70112}, {commonName: 70112}, {commonName: true}, {commonName: {}}])('%j, which gives no attribute, is still refused', async (subject) => {
    const signed = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, subject: subject, extensions: {SANs: {DNS: ['example.com']}}}});
    expect(signed.err).toEqual('Invalid subject: no value is a string or a list of strings');
    expect(openssl.x509.getDistinguishedName(subject)).toEqual('');
});

test('A request with an empty subject and no options.subject is issued with a critical subjectAltName', async () => {
    const request = await call(openssl.csr.create, {options: {subject: null}, key: key});
    expect(request.err).toEqual(false);
    const text = await sign({}, request.result.data);
    expect(text).toMatch(/^subject=\s*$/m);
    expect(text).toMatch(/X509v3 Subject Alternative Name: critical/);
});

test('A request subject with only attributes outside the signing policy is issued empty with a critical subjectAltName', async () => {
    const request = await opensslReq('/description=only outside the policy');
    const text = await sign({}, request);
    expect(text).toMatch(/^subject=\s*$/m);
    expect(text).toMatch(/X509v3 Subject Alternative Name: critical/);
});

test('preserveDN keeps a request attribute outside the signing policy, so the subjectAltName stays non-critical', async () => {
    const request = await opensslReq('/description=only outside the policy');
    const text = await sign({preserveDN: true}, request);
    expect(text).toMatch(/^subject=description=only outside the policy$/m);
    expect(text).not.toMatch(/critical/);
});

test('selfSignCSR marks the subjectAltName critical for a request with an empty subject', async () => {
    const options = {subject: null, extensions: {SANs: {DNS: ['example.com']}}};
    const request = await call(openssl.csr.create, {options: options, key: key});
    expect(request.err).toEqual(false);
    const self = await call(openssl.x509.selfSignCSR, {options: Object.assign({days: 1}, options), csr: request.result.data, key: key});
    expect(self.err).toEqual(false);
    const text = await opensslText(self.result.data);
    expect(text).toMatch(/^subject=\s*$/m);
    expect(text).toMatch(/X509v3 Subject Alternative Name: critical/);
});

test('selfSignCSR keeps a non-critical subjectAltName when the subject has a value', async () => {
    const options = {subject: {commonName: 'x'}, extensions: {SANs: {DNS: ['example.com']}}};
    const withRequest = await call(openssl.x509.selfSignCSR, {options: Object.assign({days: 1}, options), csr: csr, key: key});
    expect(withRequest.err).toEqual(false);
    expect(await opensslText(withRequest.result.data)).toMatch(/^subject=CN=from the request$/m);
    expect(await opensslText(withRequest.result.data)).not.toMatch(/critical/);
    const withoutRequest = await call(openssl.x509.selfSignCSR, {options: Object.assign({days: 1}, options), key: key});
    expect(withoutRequest.err).toEqual(false);
    expect(await opensslText(withoutRequest.result.data)).toMatch(/^subject=CN=x$/m);
    expect(await opensslText(withoutRequest.result.data)).not.toMatch(/critical/);
});

test('csr.create writes a non-critical subjectAltName even with an empty subject (a request is not a certificate)', async () => {
    const request = await call(openssl.csr.create, {options: {subject: null, extensions: {SANs: {DNS: ['example.com']}}}, key: key});
    expect(request.err).toEqual(false);
    expect(request.result.files.config).toContain('subjectAltName = @alt_names');
    expect(request.result.files.config).not.toContain('critical,@alt_names');
});
