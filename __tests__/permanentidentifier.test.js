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

// the subjectAltName extension's value (the DER inside its OCTET STRING), in upper-case hex
function sanHex(pem) {
    return new Promise(function(resolve, reject) {
        const child = execFile('openssl', ['asn1parse'], function(err, stdout) {
            if(err) {
                reject(err);
                return;
            }
            const lines = stdout.split(/\r?\n/);
            const at = lines.findIndex(function(line) { return line.indexOf('X509v3 Subject Alternative Name') >= 0; });
            resolve(at >= 0 ? lines[at + 1].split('[HEX DUMP]:')[1] : undefined);
        });
        child.stdin.end(pem);
    });
}

async function keyAndCA() {
    const key = await call(openssl.keypair.generateECC, {curve: 'prime256v1'});
    const cacsr = await call(openssl.csr.create, {options: {subject: {commonName: 'Permanent Identifier Test CA'}}, key: key.result.data});
    const ca = await call(openssl.x509.selfSignCSR, {
        options: {days: 1, subject: {commonName: 'Permanent Identifier Test CA'}, extensions: {basicConstraints: {critical: true, CA: true}}},
        csr: cacsr.result.data,
        key: key.result.data
    });
    return {key: key.result.data, ca: ca.result.data};
}

async function signedWith(SANs) {
    const {key, ca} = await keyAndCA();
    const csr = await call(openssl.csr.create, {options: {subject: {commonName: 'leaf'}}, key: key});
    return call(openssl.x509.CASignCSR, {csr: csr.result.data, ca: ca, key: key, options: {days: 1, extensions: {SANs: SANs}}});
}

// GeneralNames: dNSName example.com, then otherName 1.3.6.1.5.5.7.8.3 [0] SEQUENCE { UTF8String "C02XK0ABJG5J" }
// (RFC 4043 PermanentIdentifier, assigner left out), the same for "josé" (trimmed, UTF-8 encoded once), then msUPN
const permanentIdentifierSAN =
    '3061' +
    '820B6578616D706C652E636F6D' +
    'A01C06082B06010505070803A010300E0C0C433032584B3041424A47354A' +
    'A01506082B06010505070803A00930070C056A6F73C3A9' +
    'A01D060A2B060104018237140203A00F0C0D75406578616D706C652E636F6D';

test('A permanent identifier SAN is signed as RFC 4043 otherName, in the order of the SANs keys', async () => {
    const signed = await signedWith({DNS: ['example.com'], permanentIdentifier: ['C02XK0ABJG5J', '  josé  '], otherName: ['msUPN;UTF8:u@example.com']});
    expect(signed.err).toEqual(false);
    expect(await sanHex(signed.result.data)).toEqual(permanentIdentifierSAN);
});

test('A CSR gets the same permanent identifier SAN', async () => {
    const {key} = await keyAndCA();
    const csr = await call(openssl.csr.create, {
        options: {subject: {commonName: 'leaf'}, extensions: {SANs: {DNS: ['example.com'], permanentIdentifier: ['C02XK0ABJG5J', '  josé  '], otherName: ['msUPN;UTF8:u@example.com']}}},
        key: key
    });
    expect(csr.err).toEqual(false);
    expect(await sanHex(csr.result.data)).toEqual(permanentIdentifierSAN);
});

test('Config characters in a permanent identifier reach the certificate as they are', async () => {
    const value = 'a,b:c;d $ENV::HOME ${ENV::HOME} #x "q\' \\';
    const signed = await signedWith({permanentIdentifier: [value]});
    expect(signed.err).toEqual(false);
    const utf8 = Buffer.from(value, 'utf8');
    const sequence = '30' + (utf8.length + 2).toString(16).padStart(2, '0') + '0C' + utf8.length.toString(16).padStart(2, '0') + utf8.toString('hex');
    const explicit = 'A0' + (sequence.length / 2).toString(16).padStart(2, '0') + sequence;
    const otherName = 'A0' + ((10 + explicit.length / 2)).toString(16).padStart(2, '0') + '06082B06010505070803' + explicit;
    const names = '30' + (otherName.length / 2).toString(16).padStart(2, '0') + otherName;
    expect(await sanHex(signed.result.data)).toEqual(names.toUpperCase());
});

test('Existing SAN types are encoded as before, msUPN with its re-encoded UTF-8', async () => {
    const signed = await signedWith({
        DNS: ['example.com'],
        IP: ['192.0.2.1'],
        URI: ['urn:x:y'],
        email: ['u@example.com'],
        RID: ['1.2.3.4'],
        otherName: ['msUPN;UTF8:josé@example.com', '1.2.3.4;UTF8:x']
    });
    expect(signed.err).toEqual(false);
    // the same bytes node-openssl-cert2 0.7.40 signs
    expect(await sanHex(signed.result.data)).toEqual(
        '3061820B6578616D706C652E636F6D8704C0000201860775726E3A783A79810D75406578616D706C652E636F6D88032A0304' +
        'A023060A2B060104018237140203A0150C136A6F73C383C2A9406578616D706C652E636F6DA00A06032A0304A0030C0178'
    );
});

test('An empty or non-string permanent identifier is rejected', async () => {
    const message = 'Invalid SANs permanentIdentifier: each value must be a non-empty string';
    expect((await signedWith({permanentIdentifier: ['  ']})).err).toEqual(message);
    expect((await signedWith({permanentIdentifier: [42]})).err).toEqual(message);
    expect((await signedWith({permanentIdentifier: 'C02XK0ABJG5J'})).err).toEqual('Invalid SANs permanentIdentifier: must be a list of values');
    expect((await signedWith({permanentIdentifier: ['a\nb']})).err).toEqual('Invalid control character in options.extensions.SANs.permanentIdentifier.0');
});

test("A permanent identifier in the CSR never reaches the certificate: only the options' SANs are signed", async () => {
    const {key, ca} = await keyAndCA();
    const csr = await call(openssl.csr.create, {
        options: {subject: {commonName: 'leaf'}, extensions: {SANs: {DNS: ['evil.example'], permanentIdentifier: ['EVIL']}}},
        key: key
    });
    expect(csr.err).toEqual(false);
    const sign = function(options) {
        return call(openssl.x509.CASignCSR, {csr: csr.result.data, ca: ca, key: key, options: Object.assign({days: 1}, options)});
    };
    const good = await sign({extensions: {SANs: {permanentIdentifier: ['GOOD']}}});
    expect(good.err).toEqual(false);
    // otherName 1.3.6.1.5.5.7.8.3 [0] SEQUENCE { UTF8String "GOOD" }
    expect(await sanHex(good.result.data)).toEqual('3016A01406082B06010505070803A00830060C04474F4F44');
    const none = await sign({});
    expect(none.err).toEqual(false);
    expect(await sanHex(none.result.data)).toBeUndefined();
});
