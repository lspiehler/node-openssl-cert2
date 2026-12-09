const node_openssl = require('../index.js');
const openssl = new node_openssl({debug: false});
const tmp = require('tmp');
const fs = require('fs');

const keypassword = 'responder password';

const caoptions = {
    hash: 'sha256',
    days: 30,
    extensions: {
        basicConstraints: {critical: true, CA: true},
        keyUsage: {critical: true, usages: ['keyCertSign', 'cRLSign']}
    },
    subject: {countryName: 'US', commonName: ['OCSP Response Test CA']}
}

const responderoptions = {
    hash: 'sha256',
    days: 30,
    extensions: {
        keyUsage: {critical: true, usages: ['digitalSignature']},
        extendedKeyUsage: {critical: true, usages: ['OCSPSigning']}
    },
    subject: {countryName: 'US', commonName: ['OCSP Responder']}
}

const leafoptions = {
    hash: 'sha256',
    days: 30,
    subject: {countryName: 'US', commonName: ['leaf.example.com']}
}

//turns a (err, result) callback into a promise; cert2 reports err as false on success
const call = function(fn, params) {
    return new Promise(function(resolve, reject) {
        fn(params, function(err, result) {
            if(err) {
                reject(err);
            } else {
                resolve(result);
            }
        });
    });
}

//the same, but keeps err so a test can expect a refusal
const settle = function(fn, params) {
    return new Promise(function(resolve) {
        fn(params, function(err, result) {
            resolve({err: err, result: result});
        });
    });
}

let pki;

beforeAll(async function() {
    const cakey = await call(openssl.keypair.generateRSA, {encryption: {password: 'ca password', cipher: 'aes-256-cbc'}, format: 'PKCS8'});
    const cacsr = await call(openssl.csr.create, {options: caoptions, key: cakey.data, password: 'ca password'});
    const cacert = await call(openssl.x509.selfSignCSR, {options: caoptions, csr: cacsr.data, key: cakey.data, password: 'ca password'});

    const responderkey = await call(openssl.keypair.generateRSA, {encryption: {password: keypassword, cipher: 'aes-256-cbc'}, format: 'PKCS8'});
    const respondercsr = await call(openssl.csr.create, {options: responderoptions, key: responderkey.data, password: keypassword});
    const respondercert = await call(openssl.x509.CASignCSR, {key: cakey.data, password: 'ca password', ca: cacert.data, csr: respondercsr.data, options: responderoptions});

    const leafkey = await call(openssl.keypair.generateRSA, {});
    const leafcsr = await call(openssl.csr.create, {options: leafoptions, key: leafkey.data});
    const leafcert = await call(openssl.x509.CASignCSR, {key: cakey.data, password: 'ca password', ca: cacert.data, csr: leafcsr.data, options: leafoptions});
    const parsedleaf = await call(openssl.x509.parse, {cert: leafcert.data});

    const request = await call(openssl.ocsp.request, {ca: cacert.data, cert: leafcert.data, hash: 'sha256'});
    const later = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
    const database = openssl.crl.generateIndex([
        ['V', later, null, null, parsedleaf.data.attributes['Serial Number'].split(':').join('').toUpperCase(), 'unknown', openssl.x509.getDistinguishedName(parsedleaf.data.subject)]
    ]);

    pki = {
        ca: cacert.data,
        responderkey: responderkey.data,
        respondercert: respondercert.data,
        request: request.data,
        database: database
    };
}, 60000);

const responseParams = function(extra) {
    return Object.assign({
        key: pki.responderkey,
        password: keypassword,
        cert: pki.respondercert,
        ca: pki.ca,
        database: pki.database,
        request: pki.request,
        nonce: false
    }, extra);
}

//checks a DER response's signature against the CA and the responder certificate; openssl refuses one whose bytes
//were changed or that another key signed
const readResponse = function(der) {
    return new Promise(function(resolve, reject) {
        tmp.dir({unsafeCleanup: true}, function(err, path, cleanup) {
            if(err) {
                reject(err);
                return;
            }
            try {
                fs.writeFileSync(path + '/response.der', der);
                fs.writeFileSync(path + '/request.der', pki.request);
                fs.writeFileSync(path + '/ca.pem', pki.ca);
                fs.writeFileSync(path + '/responder.pem', pki.respondercert);
            } catch(e) {
                cleanup();
                reject(e);
                return;
            }
            openssl.binary.openssl.runCommand({cmd: 'ocsp -reqin request.der -respin response.der -CAfile ca.pem -VAfile responder.pem -resp_text', cwd: path}, function(err, out) {
                cleanup();
                if(err) {
                    reject(err);
                } else {
                    resolve(out.stdout.toString() + out.stderr.toString());
                }
            });
        });
    });
}

test('the response is the DER the responder signed, as a Buffer', async function() {
    const response = await call(openssl.ocsp.response, responseParams({}));
    expect(Buffer.isBuffer(response.data)).toBe(true);
    expect(response.data[0]).toBe(0x30);
    const text = await readResponse(response.data);
    expect(text).toContain('Response verify OK');
    expect(text).toContain('Cert Status: good');
}, 30000);

test('a response with a changed byte fails verification', async function() {
    const response = await call(openssl.ocsp.response, responseParams({}));
    const changed = Buffer.from(response.data);
    //the last digit of producedAt (the first GeneralizedTime, YYYYMMDDHHMMSSZ), inside the signed response data
    const producedAt = changed.indexOf(Buffer.from([0x18, 0x0f]));
    expect(producedAt).toBeGreaterThan(0);
    changed[producedAt + 2 + 13] = changed[producedAt + 2 + 13] == 0x30 ? 0x31 : 0x30;
    const verified = await readResponse(changed).then(function(text) { return text; }, function(err) { return 'refused: ' + err; });
    expect(verified).not.toContain('Response verify OK');
}, 30000);

test('days sets nextUpdate and must be a whole number above 0', async function() {
    const response = await call(openssl.ocsp.response, responseParams({days: 3}));
    expect(response.command[0]).toContain('-ndays 3');
    const asText = await call(openssl.ocsp.response, responseParams({days: '3'}));
    expect(asText.command[0]).toContain('-ndays 3');
    for(const days of ['7 -respout /tmp/x', 0, -1, 1.5, 'seven']) {
        const refused = await settle(openssl.ocsp.response, responseParams({days: days}));
        expect(refused.err).toMatch(/^Invalid days/);
        expect(refused.result.command).toEqual([]);
    }
}, 30000);

test('a missing or wrong-typed input is refused, not thrown', async function() {
    for(const name of ['database', 'request', 'ca', 'cert', 'key']) {
        const params = responseParams({});
        params[name] = undefined;
        const refused = await settle(openssl.ocsp.response, params);
        expect(refused.err).toBe('Invalid ' + name + ': a string or Buffer is required');
        expect(refused.result.data).toBe(false);
    }
}, 30000);

test('a digest left undefined is the same as none', async function() {
    const response = await call(openssl.ocsp.response, responseParams({digest: undefined}));
    expect(response.command[0]).not.toContain('-rmd');
}, 30000);

test('a password that cannot be passed is refused without echoing it', async function() {
    for(const password of ['sec\0ret-TOPSECRET', 12345]) {
        const refused = await settle(openssl.ocsp.response, responseParams({password: password}));
        expect(refused.err).toBe('Invalid password: a string without NUL characters is required');
        expect(String(refused.err)).not.toContain('TOPSECRET');
    }
}, 30000);

test('digest sets the signature hash', async function() {
    const sha256 = await call(openssl.ocsp.response, responseParams({digest: 'sha256'}));
    expect(sha256.command[0]).toContain('-rmd sha256');
    expect(await readResponse(sha256.data)).toContain('Signature Algorithm: sha256WithRSAEncryption');
    const sha384 = await call(openssl.ocsp.response, responseParams({digest: 'sha384'}));
    expect(await readResponse(sha384.data)).toContain('Signature Algorithm: sha384WithRSAEncryption');
}, 30000);

test('a digest that is not one word is refused before openssl runs', async function() {
    const refused = await settle(openssl.ocsp.response, responseParams({digest: 'sha256 -text'}));
    expect(refused.err).toBe('Invalid digest: sha256 -text');
    expect(refused.result.command).toEqual([]);
}, 30000);

test('an encrypted responder key is read with its password, which stays out of the command', async function() {
    const response = await call(openssl.ocsp.response, responseParams({}));
    expect(response.command[0]).toContain('-passin env:PASS');
    expect(response.command[0]).not.toContain(keypassword);
}, 30000);

test('an encrypted responder key without its password fails instead of waiting for one', async function() {
    const started = Date.now();
    const missing = await settle(openssl.ocsp.response, responseParams({password: undefined}));
    expect(missing.err).toContain('Could not find responder private key');
    expect(missing.result.data).toBe(false);
    const wrong = await settle(openssl.ocsp.response, responseParams({password: 'not the password'}));
    expect(wrong.err).toContain('Could not find responder private key');
    expect(String(wrong.err) + wrong.result.text).not.toContain('not the password');
    expect(wrong.result.data).toBe(false);
    expect(Date.now() - started).toBeLessThan(10000);
}, 30000);

test('parallel responses each call back once with a whole response', async function() {
    let calls = 0;
    const one = function() {
        return new Promise(function(resolve, reject) {
            openssl.ocsp.response(responseParams({digest: 'sha256'}), function(err, response) {
                calls++;
                if(err) {
                    reject(err);
                } else {
                    resolve(response);
                }
            });
        });
    }
    const responses = await Promise.all(Array.from({length: 12}, one));
    await new Promise(function(resolve) { setTimeout(resolve, 200); });
    expect(calls).toBe(12);
    for(const response of responses) {
        expect(await readResponse(response.data)).toContain('Cert Status: good');
    }
}, 60000);

test('the responder key is written 0600 and removed before the callback runs', async function() {
    let keyPath = null;
    let keyMode = null;
    const original = fs.writeFile;
    const spy = jest.spyOn(fs, 'writeFile').mockImplementation(function(file, data, options, cb) {
        if(String(file).endsWith('/ocsp.key')) {
            keyPath = String(file);
            keyMode = options && options.mode;
        }
        return original.call(fs, file, data, options, cb);
    });
    let existedInCallback = null;
    try {
        await new Promise(function(resolve, reject) {
            openssl.ocsp.response(responseParams({}), function(err) {
                existedInCallback = keyPath != null && fs.existsSync(keyPath);
                if(err) {
                    reject(err);
                } else {
                    resolve();
                }
            });
        });
    } finally {
        spy.mockRestore();
    }
    expect(keyPath).not.toBe(null);
    expect(keyMode).toBe(0o600);
    expect(existedInCallback).toBe(false);
}, 30000);
