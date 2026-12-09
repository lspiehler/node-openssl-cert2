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

//reads a DER response back with openssl, which refuses one whose bytes were changed
const readResponse = function(der) {
    return new Promise(function(resolve, reject) {
        tmp.dir({unsafeCleanup: true}, function(err, path, cleanup) {
            if(err) {
                reject(err);
                return;
            }
            fs.writeFile(path + '/response.der', der, function(err) {
                if(err) {
                    cleanup();
                    reject(err);
                    return;
                }
                openssl.binary.openssl.runCommand({cmd: 'ocsp -respin response.der -resp_text -noverify', cwd: path}, function(err, out) {
                    cleanup();
                    if(err) {
                        reject(err);
                    } else {
                        resolve(out.stdout.toString());
                    }
                });
            });
        });
    });
}

test('the response is the DER the responder signed, as a Buffer', async function() {
    const response = await call(openssl.ocsp.response, responseParams({}));
    expect(Buffer.isBuffer(response.data)).toBe(true);
    expect(response.data[0]).toBe(0x30);
    const text = await readResponse(response.data);
    expect(text).toContain('Cert Status: good');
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
    const missing = await settle(openssl.ocsp.response, responseParams({password: undefined}));
    expect(missing.err).not.toBe(false);
    expect(missing.result.data).toBe(false);
    const wrong = await settle(openssl.ocsp.response, responseParams({password: 'not the password'}));
    expect(wrong.err).not.toBe(false);
    expect(wrong.result.data).toBe(false);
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
