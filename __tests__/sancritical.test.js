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

// a request OpenSSL's req won't make: its subject has one attribute, commonName, with an empty value
function requestWithEmptyCommonName() {
    const crypto = require('crypto');
    const tlv = function(tag, ...parts) {
        const body = Buffer.concat(parts);
        const length = body.length < 128 ? Buffer.from([body.length]) : Buffer.from([0x81, body.length]);
        return Buffer.concat([Buffer.from([tag]), length, body]);
    };
    const privateKey = crypto.createPrivateKey(key);
    const spki = crypto.createPublicKey(privateKey).export({type: 'spki', format: 'der'});
    const commonName = tlv(0x31, tlv(0x30, Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]), tlv(0x0c, Buffer.alloc(0))));
    const info = tlv(0x30, Buffer.from([0x02, 0x01, 0x00]), tlv(0x30, commonName), spki, Buffer.from([0xa0, 0x00]));
    const signature = crypto.sign('sha256', info, privateKey);
    const der = tlv(0x30, info, tlv(0x30, Buffer.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])), tlv(0x03, Buffer.from([0x00]), signature));
    return '-----BEGIN CERTIFICATE REQUEST-----\n' + der.toString('base64').match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE REQUEST-----\n';
}

function toDER(request) {
    return new Promise(function(resolve, reject) {
        const child = execFile('openssl', ['req', '-outform', 'DER'], {encoding: 'buffer'}, function(err, stdout) {
            if(err) {
                reject(err);
            } else {
                resolve(stdout);
            }
        });
        child.stdin.end(request);
    });
}

test('A request attribute with an empty value is issued as an attribute, so the subjectAltName stays non-critical', async () => {
    const text = await sign({}, requestWithEmptyCommonName());
    expect(text).toMatch(/^subject=CN\s*=\s*$/m);
    expect(text).not.toMatch(/critical/);
});

test('A DER request is read for its subject as signing reads it', async () => {
    const named = await sign({}, await toDER(csr));
    expect(named).toMatch(/^subject=CN=from the request$/m);
    expect(named).not.toMatch(/critical/);
    const emptyRequest = await call(openssl.csr.create, {options: {subject: null}, key: key});
    const empty = await sign({}, await toDER(emptyRequest.result.data));
    expect(empty).toMatch(/^subject=\s*$/m);
    expect(empty).toMatch(/X509v3 Subject Alternative Name: critical/);
    const self = await call(openssl.x509.selfSignCSR, {options: {days: 1, extensions: {SANs: {DNS: ['example.com']}}}, csr: await toDER(emptyRequest.result.data), key: key});
    expect(self.err).toEqual(false);
    expect(await opensslText(self.result.data)).toMatch(/X509v3 Subject Alternative Name: critical/);
});

test('A request that cannot be read, or an empty one, goes on to fail in signing as before', async () => {
    for(const request of ['', 'not a request']) {
        const signed = await call(openssl.x509.CASignCSR, {csr: request, ca: ca, key: key, options: {days: 1, extensions: {SANs: {DNS: ['example.com']}}}});
        expect(signed.err).toBeTruthy();
        expect(signed.result.command[0]).toMatch(/^openssl ca /);
    }
}, 15000);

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

// SANs.critical: true or false sets the flag, left out it is automatic (above)
const withCritical = function(critical) {
    return {SANs: {critical: critical, otherName: ['1.3.6.1.4.1.311.20.2.3;UTF8:user@example.com']}};
};

test.each([[true, null], [true, {commonName: 'x'}], [false, null], [false, {commonName: 'x'}]])('SANs.critical %j with subject %j sets the flag', async (critical, subject) => {
    const text = await sign({subject: subject, extensions: withCritical(critical)});
    expect(text).toMatch(subject ? /^subject=CN=x$/m : /^subject=\s*$/m);
    expect(text).toMatch(/othername: UPN:user@example\.com/);
    if(critical) {
        expect(text).toMatch(/X509v3 Subject Alternative Name: critical/);
    } else {
        // breaks RFC 5280 4.2.1.6 for the empty subject, as asked
        expect(text).toMatch(/X509v3 Subject Alternative Name: *\r?\n/);
        expect(text).not.toMatch(/critical/);
    }
});

test('SANs.critical sets the flag without options.subject, for a request subject with a value or an empty one', async () => {
    const emptyRequest = (await call(openssl.csr.create, {options: {subject: null}, key: key})).result.data;
    const named = await sign({extensions: withCritical(true)});
    expect(named).toMatch(/^subject=CN=from the request$/m);
    expect(named).toMatch(/X509v3 Subject Alternative Name: critical/);
    const empty = await sign({extensions: withCritical(false)}, emptyRequest);
    expect(empty).toMatch(/^subject=\s*$/m);
    expect(empty).not.toMatch(/critical/);
});

test('selfSignCSR and csr.create take SANs.critical too', async () => {
    const emptyRequest = (await call(openssl.csr.create, {options: {subject: null}, key: key})).result.data;
    const self = await call(openssl.x509.selfSignCSR, {options: {days: 1, extensions: withCritical(false)}, csr: emptyRequest, key: key});
    expect(self.err).toEqual(false);
    expect(await opensslText(self.result.data)).not.toMatch(/critical/);
    const request = await call(openssl.csr.create, {options: {subject: {commonName: 'x'}, extensions: withCritical(true)}, key: key});
    expect(request.err).toEqual(false);
    expect(request.result.files.config).toContain('subjectAltName = critical,@alt_names');
    expect(request.result.files.config).not.toMatch(/^critical/m);
});

test.each([[{critical: true}], [{critical: false}], [{}]])('SANs %j, with no names, adds no subjectAltName', async (sans) => {
    for(const subject of [null, {commonName: 'x'}]) {
        const signed = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, subject: subject, extensions: {SANs: sans}}});
        expect(signed.err).toEqual(false);
        expect(signed.result.files.config).not.toContain('subjectAltName');
    }
});

test.each([['true', 'string'], [1, 'number'], [null, 'null']])('SANs.critical %j is refused', async (critical, type) => {
    const message = 'Provided SANs parameter \'critical\' is type ' + type + ', boolean required';
    for(const sans of [{critical: critical, DNS: ['example.com']}, {critical: critical}]) {
        const signed = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, extensions: {SANs: sans}}});
        expect(signed.err).toEqual(message);
        const request = await call(openssl.csr.create, {options: {subject: {commonName: 'x'}, extensions: {SANs: sans}}, key: key});
        expect(request.err).toEqual(message);
    }
});

test('SANs.critical left out (or undefined) writes the config it did before', async () => {
    for(const subject of [null, {commonName: 'x'}]) {
        const before = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, subject: subject, extensions: {SANs: {DNS: ['example.com']}}}});
        const undef = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, subject: subject, extensions: {SANs: {critical: undefined, DNS: ['example.com']}}}});
        expect(undef.err).toEqual(false);
        const withoutDir = function(config) { return config.replace(/^base_dir = .*$/m, ''); };
        expect(withoutDir(undef.result.files.config)).toEqual(withoutDir(before.result.files.config));
        expect(before.result.files.config).toContain(subject ? 'subjectAltName = @alt_names' : 'subjectAltName = critical,@alt_names');
    }
});

test('x509.parse reports a critical subjectAltName as SANs.critical, and only then; csr.parse never does', async () => {
    const critical = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, extensions: {SANs: {critical: true, DNS: ['example.com']}}}});
    const parsed = await call(openssl.x509.parse, {cert: critical.result.data});
    expect(parsed.err).toEqual(false);
    expect(parsed.result.data.extensions.SANs).toEqual({critical: true, DNS: ['example.com']});
    expect(Object.keys(parsed.result.data.extensions.SANs)[0]).toEqual('critical');
    // the parsed SANs sign the same flag again, with a subject that has a value
    const again = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, extensions: {SANs: parsed.result.data.extensions.SANs}}});
    expect(await opensslText(again.result.data)).toMatch(/X509v3 Subject Alternative Name: critical/);

    const plain = await call(openssl.x509.CASignCSR, {csr: csr, ca: ca, key: key, options: {days: 1, extensions: {SANs: {DNS: ['example.com']}}}});
    expect((await call(openssl.x509.parse, {cert: plain.result.data})).result.data.extensions.SANs).toEqual({DNS: ['example.com']});

    const request = await call(openssl.csr.create, {options: {subject: null, extensions: {SANs: {critical: true, DNS: ['example.com']}}}, key: key});
    expect(request.err).toEqual(false);
    expect((await call(openssl.csr.parse, {csr: request.result.data})).result.data.extensions.SANs).toEqual({DNS: ['example.com']});
});
