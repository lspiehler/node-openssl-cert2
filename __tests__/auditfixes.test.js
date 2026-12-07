const node_openssl = require('../index.js');
const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
var openssl = new node_openssl();

function call(fn, params) {
    return new Promise(function(resolve) {
        fn(params, function(err, result) {
            resolve({err: err, result: result});
        });
    });
}

function certText(pem) {
    return new Promise(function(resolve, reject) {
        const child = execFile('openssl', ['x509', '-noout', '-text'], function(err, stdout) {
            if(err) {
                reject(err);
            } else {
                resolve(stdout);
            }
        });
        child.stdin.end(pem);
    });
}

async function testCA() {
    const key = await call(openssl.keypair.generateECC, {curve: 'prime256v1'});
    const csr = await call(openssl.csr.create, {options: {subject: {commonName: 'Audit Fixes Test CA'}}, key: key.result.data});
    const ca = await call(openssl.x509.selfSignCSR, {
        options: {days: 1, subject: {commonName: 'Audit Fixes Test CA'}, extensions: {basicConstraints: {critical: true, CA: true}}},
        csr: csr.result.data,
        key: key.result.data
    });
    expect(ca.err).toEqual(false);
    return {key: key.result.data, cert: ca.result.data};
}

async function signLeaf(ca, options) {
    const key = await call(openssl.keypair.generateECC, {curve: 'prime256v1'});
    const csr = await call(openssl.csr.create, {options: {subject: {commonName: 'leaf'}}, key: key.result.data});
    return call(openssl.x509.CASignCSR, {csr: csr.result.data, ca: ca.cert, key: ca.key, options: options});
}

describe('customOIDs', function() {
    let ca;
    beforeAll(async function() {
        ca = await testCA();
    });

    test.each([
        ['a name', 'basicConstraints'],
        ['a $ENV reference', '1.2.3$ENV::HOME'],
        ['a space', '1.2.3.4 '],
        ['a leading zero', '1.2.03'],
        ['a single arc', '1'],
        ['not a string', 12345]
    ])('refuses an OID that is %s, before signing', async function(kind, oid) {
        const signed = await signLeaf(ca, {days: 1, extensions: {customOIDs: [{OID: oid, value: 'ASN1:NULL'}]}});
        expect(signed.err).toBe('Invalid customOIDs OID: ' + JSON.stringify(oid) + ' is not a dotted OID such as 1.3.6.1.4.1.311.20.2');
    });

    test('refuses an extension the library writes from its own option, such as basicConstraints', async function() {
        const signed = await signLeaf(ca, {days: 1, extensions: {
            basicConstraints: {critical: true, CA: false},
            customOIDs: [{OID: '2.5.29.19', value: 'critical,DER:30:03:01:01:FF'}]
        }});
        expect(signed.err).toBe('Invalid customOIDs OID: 2.5.29.19 is the basicConstraints extension, which is set with its own option');
    });

    test('refuses a key identifier on a certificate, which always gets one, but adds it to a request', async function() {
        const signed = await signLeaf(ca, {days: 1, extensions: {customOIDs: [{OID: '2.5.29.14', value: 'hash'}]}});
        expect(signed.err).toBe('Invalid customOIDs OID: 2.5.29.14 is the subjectKeyIdentifier extension, which every certificate gets from its key');
        const key = await call(openssl.keypair.generateECC, {curve: 'prime256v1'});
        const csr = await call(openssl.csr.create, {options: {subject: {commonName: 'leaf'}, extensions: {customOIDs: [{OID: '2.5.29.14', value: 'DER:04:04:01:02:03:04'}]}}, key: key.result.data});
        expect(csr.err).toEqual(false);
    });

    test('adds a dotted OID the library does not write', async function() {
        const signed = await signLeaf(ca, {days: 1, extensions: {customOIDs: [{OID: '1.3.6.1.5.5.7.48.1.5', value: 'ASN1:NULL'}]}});
        expect(signed.err).toEqual(false);
        expect(await certText(signed.result.data)).toContain('OCSP No Check');
    });
});

describe('CASignCSR validity', function() {
    let ca;
    beforeAll(async function() {
        ca = await testCA();
    });

    test('refuses a startdate without an enddate, which signed a certificate that ends as it starts', async function() {
        const signed = await signLeaf(ca, {startdate: new Date()});
        expect(signed.err).toBe('Invalid validity: startdate needs an enddate');
        expect(signed.result).toEqual({command: null, data: null});
    });

    test('refuses an enddate that is not after the startdate', async function() {
        const start = new Date(Date.now() + 3 * 86400000);
        const signed = await signLeaf(ca, {startdate: start, enddate: new Date()});
        expect(signed.err).toBe('Invalid validity: enddate must be after startdate');
        const same = await signLeaf(ca, {startdate: start, enddate: start});
        expect(same.err).toBe('Invalid validity: enddate must be after startdate');
    });

    test('refuses an enddate in the same second as the startdate, as the certificate gets whole seconds', async function() {
        const signed = await signLeaf(ca, {startdate: new Date('2026-06-15T12:00:00.100Z'), enddate: new Date('2026-06-15T12:00:00.900Z')});
        expect(signed.err).toBe('Invalid validity: enddate must be after startdate');
    });

    test('signs with exactly the startdate and enddate given', async function() {
        const start = new Date('2026-06-15T12:00:00Z');
        const end = new Date('2026-06-15T12:00:01Z');
        const signed = await signLeaf(ca, {startdate: start, enddate: end});
        expect(signed.err).toEqual(false);
        const parsed = new (require('crypto').X509Certificate)(signed.result.data);
        expect(new Date(parsed.validFrom).toISOString()).toBe(start.toISOString());
        expect(new Date(parsed.validTo).toISOString()).toBe(end.toISOString());
    });
});

describe('policies', function() {
    test('each policy keeps its own user notices', async function() {
        const ca = await testCA();
        const signed = await signLeaf(ca, {days: 1, extensions: {policies: [
            {policyIdentifier: '1.3.6.1.4.1.67606.2.10', userNotice: [{explicitText: 'first policy notice'}]},
            {policyIdentifier: '1.3.6.1.4.1.67606.2.11', userNotice: [{explicitText: 'second policy notice'}]}
        ]}});
        expect(signed.err).toEqual(false);
        const text = await certText(signed.result.data);
        const first = text.indexOf('Policy: 1.3.6.1.4.1.67606.2.10');
        const second = text.indexOf('Policy: 1.3.6.1.4.1.67606.2.11');
        expect(first).toBeGreaterThanOrEqual(0);
        expect(second).toBeGreaterThan(first);
        expect(text.slice(first, second)).toContain('Explicit Text: first policy notice');
        expect(text.slice(second)).toContain('Explicit Text: second policy notice');
        expect(text.slice(second)).not.toContain('first policy notice');
    });
});

// runs one failing call in a node process of its own whose TMPDIR is a new, empty directory (jest gives a test file its
// own copy of process.env, which os.tmpdir() doesn't read), and returns the call's error and what is left there once
// nothing else is left to run (tmp removes a directory asynchronously)
function leftAfter(script) {
    const tmpdir = fs.mkdtempSync(path.join(os.tmpdir(), 'cert2-auditfixes-'));
    const program = "const openssl = new (require(" + JSON.stringify(path.join(__dirname, '..', 'index.js')) + "))();\n" +
        "const done = function(err) { process.once('beforeExit', function() { console.log(JSON.stringify({err: String(err), left: require('fs').readdirSync(process.env.TMPDIR)})); }); };\n" +
        script;
    return new Promise(function(resolve, reject) {
        execFile(process.execPath, ['-e', program], {env: Object.assign({}, process.env, {TMPDIR: tmpdir})}, function(err, stdout, stderr) {
            fs.rmSync(tmpdir, {recursive: true, force: true});
            if(err) {
                reject(new Error(stderr));
            } else {
                resolve(JSON.parse(stdout));
            }
        });
    });
}

describe('temp files of failed calls', function() {
    test('selfSignCSR removes the key it wrote when the config is refused', async function() {
        const result = await leftAfter(
            "openssl.keypair.generateECC({curve: 'prime256v1'}, function(err, key) {\n" +
            "    openssl.x509.selfSignCSR({options: {days: 1, subject: {commonName: 'x'}, extensions: {extendedKeyUsage: {usages: ['notAUsage']}}}, key: key.data}, done);\n" +
            "});");
        expect(result).toEqual({err: 'Invalid extendedKeyUsage: notAUsage', left: []});
    });

    test.each([
        ['selfSignCSR', 'priv.key', "openssl.x509.selfSignCSR({options: {days: 1, subject: {commonName: 'x'}, extensions: {extendedKeyUsage: {critical: true}}}, key: key.data}, done);"],
        ['CASignCSR', 'the CA key', "openssl.csr.create({options: {subject: {commonName: 'leaf'}}, key: key.data}, function(err, csr) {\n" +
            "    openssl.x509.selfSignCSR({options: {days: 1, subject: {commonName: 'ca'}}, key: key.data}, function(err, ca) {\n" +
            "        openssl.x509.CASignCSR({csr: csr.data, ca: ca.data, key: key.data, options: {days: 1, extensions: {extendedKeyUsage: {critical: true}}}}, done);\n" +
            "    });\n" +
            "});"],
        ['CASignCSR with a null customOIDs entry', 'the CA key', "openssl.csr.create({options: {subject: {commonName: 'leaf'}}, key: key.data}, function(err, csr) {\n" +
            "    openssl.x509.selfSignCSR({options: {days: 1, subject: {commonName: 'ca'}}, key: key.data}, function(err, ca) {\n" +
            "        openssl.x509.CASignCSR({csr: csr.data, ca: ca.data, key: key.data, options: {days: 1, extensions: {customOIDs: [null]}}}, done);\n" +
            "    });\n" +
            "});"]
    ])('%s removes %s when an option is malformed, instead of crashing', async function(fn, key, call) {
        const result = await leftAfter(
            "openssl.keypair.generateECC({curve: 'prime256v1'}, function(err, key) {\n" + call + "\n});");
        expect(result.left).toEqual([]);
        expect(result.err).toMatch(/^Invalid /);
    });

    test('ocsp.response removes the responder key it wrote when OpenSSL fails', async function() {
        const result = await leftAfter(
            "openssl.keypair.generateECC({curve: 'prime256v1'}, function(err, key) {\n" +
            "    openssl.x509.selfSignCSR({options: {days: 1, subject: {commonName: 'x'}}, key: key.data}, function(err, ca) {\n" +
            "        openssl.ocsp.response({key: key.data, cert: ca.data, ca: ca.data, database: openssl.crl.generateIndex([]), request: Buffer.from('not an OCSP request'), nonce: false}, done);\n" +
            "    });\n" +
            "});");
        expect(result.err).toContain('Error reading OCSP request');
        expect(result.left).toEqual([]);
    });
});
