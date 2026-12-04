const node_openssl = require('../index.js');
const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
var openssl = new node_openssl();

// subject alternative names as csr.parse and x509.parse read them, for requests and certificates made by the openssl
// binary from a config, so the names include the ones openssl's -text output prints badly or not at all

const run = function(args) {
    return new Promise((resolve, reject) => {
        execFile('openssl', args, (err, stdout, stderr) => {
            if(err) {
                reject(new Error(stderr || err.message));
            } else {
                resolve(stdout);
            }
        });
    });
}

// a CSR and a self-signed certificate copied from it, both with `alt` (config lines) as their names
const makeRequest = async function(alt, sections = '') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sans-'));
    const file = (name) => path.join(dir, name);
    fs.writeFileSync(file('req.cnf'), [
        '[req]', 'distinguished_name=dn', 'prompt=no', 'req_extensions=ext', 'utf8=yes', 'string_mask=utf8only',
        '[dn]', 'CN=sans.example.test', '[ext]', 'subjectAltName=@alt', '[alt]', ...alt, sections
    ].join('\n'));
    await run(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', file('key.pem')]);
    await run(['req', '-new', '-multivalue-rdn', '-key', file('key.pem'), '-config', file('req.cnf'), '-out', file('csr.pem')]);
    await run(['x509', '-req', '-in', file('csr.pem'), '-key', file('key.pem'), '-copy_extensions', 'copyall', '-days', '1', '-out', file('crt.pem')]);
    const result = {csr: fs.readFileSync(file('csr.pem'), 'utf8'), cert: fs.readFileSync(file('crt.pem'), 'utf8')};
    fs.rmSync(dir, {recursive: true});
    return result;
}

const parseCsr = function(csr) {
    return new Promise((resolve, reject) => {
        openssl.csr.parse({csr: csr}, (err, out) => err ? reject(err) : resolve(out.data));
    });
}
const parseCert = function(cert) {
    return new Promise((resolve, reject) => {
        openssl.x509.parse({cert: cert}, (err, out) => err ? reject(err) : resolve(out.data));
    });
}

// both parsers must read the same names from a request and from the certificate made from it
const parsed = async function(alt, sections) {
    const made = await makeRequest(alt, sections);
    const csr = await parseCsr(made.csr);
    const cert = await parseCert(made.cert);
    expect(cert.extensions.SANs).toEqual(csr.extensions.SANs);
    expect(cert.unrecognized).toEqual(csr.unrecognized);
    return csr;
}

test('plain names: DNS, IPv4, IPv6, email, URI with a comma, RID and a UPN', async () => {
    const data = await parsed([
        'DNS.1=a.example.test', 'DNS.2=b.example.test', 'IP.1=192.0.2.7', 'IP.2=2001:db8::1', 'email.1=admin@example.test',
        'URI.1=https://example.test/a,b', 'RID.1=1.2.3.4', 'otherName.1=1.3.6.1.4.1.311.20.2.3;UTF8:u@corp.test'
    ]);
    expect(data.extensions.SANs).toEqual({
        DNS: ['a.example.test', 'b.example.test'],
        IP: ['192.0.2.7', '2001:DB8:0:0:0:0:0:1'],
        email: ['admin@example.test'],
        URI: ['https://example.test/a,b'],
        RID: ['1.2.3.4'],
        otherName: ['msUPN;UTF8:u@corp.test']
    });
    expect(data.unrecognized).toBeUndefined();
});

test('a UPN whose value has ", " and colons is one name, whole', async () => {
    const data = await parsed(['otherName.1=1.3.6.1.4.1.311.20.2.3;UTF8:e, DNS:evil.example, DNS:u@corp.example']);
    expect(data.extensions.SANs).toEqual({otherName: ['msUPN;UTF8:e, DNS:evil.example, DNS:u@corp.example']});
});

test('an email address with ", " is one name', async () => {
    const data = await parsed(['email.1=a@b.test, DNS:evil.example']);
    expect(data.extensions.SANs).toEqual({email: ['a@b.test, DNS:evil.example']});
});

test('directory names are read whole, as openssl shows them (/type=value, other bytes as \\xHH)', async () => {
    // in a config section, '1.' before a field is openssl's multi-value prefix: 1.1.2.3.4 is the attribute 1.2.3.4;
    // UTF8 without FORMAT reads the value's bytes as Latin-1, so the DER holds Ü as C3 83 C2 9C
    const data = await parsed(
        ['dirName.1=dn1', 'dirName.2=dn2', 'dirName.3=dn3'],
        '[dn1]\nCN=Evil CA\n[dn2]\nO=A, Inc.\nCN=dev\n[dn3]\n1.1.2.3.4=x\nCN=Ün'
    );
    expect(data.extensions.SANs).toEqual({DirName: ['/CN=Evil CA', '/O=A, Inc./CN=dev', '/1.2.3.4=x/CN=\\xC3\\x83\\xC2\\x9Cn']});
});

test('otherNames: string types are read by OID (the UPN as msUPN), structured values come back as unrecognized', async () => {
    const data = await parsed([
        'DNS.1=device.example.test',
        'otherName.1=1.3.6.1.5.5.7.8.3;SEQUENCE:pi',
        'otherName.2=1.2.3.4;UTF8:plain',
        'otherName.3=1.2.3.5;IA5STRING:hello',
        'otherName.4=1.3.6.1.4.1.311.20.2.2;UTF8:smart',
        'otherName.5=1.3.6.1.5.5.7.8.4;SEQUENCE:hw',
        'otherName.6=1.2.3.6;UTCTIME:240101010101Z'
    ], '[pi]\nidentifierValue=UTF8:SN-123\n[hw]\nhwType=OID:1.2.3.4\nhwSerialNum=FORMAT:HEX,OCTETSTRING:0102');
    expect(data.extensions.SANs).toEqual({
        DNS: ['device.example.test'],
        otherName: ['1.2.3.4;UTF8:plain', '1.2.3.5;IA5STRING:hello', '1.3.6.1.4.1.311.20.2.2;UTF8:smart', '1.2.3.6;UTCTIME:240101010101Z'],
        permanentIdentifier: ['SN-123']
    });
    expect(data.unrecognized).toEqual({
        SANs: [{type: 'otherName', typeId: '1.3.6.1.5.5.7.8.4', der: '300906032a0304040201' + '02'}]
    });
    expect(data.extensions.unrecognized).toBeUndefined();
});

test('a permanent identifier with an assigner comes back as unrecognized, never as SANs.permanentIdentifier', async () => {
    const data = await parsed(['otherName.1=1.3.6.1.5.5.7.8.3;SEQUENCE:pi'], '[pi]\nidentifierValue=UTF8:SN-123\nassigner=OID:1.2.3.4');
    expect(data.extensions.SANs).toEqual({});
    expect(data.unrecognized).toEqual({
        SANs: [{type: 'otherName', typeId: '1.3.6.1.5.5.7.8.3', der: '300d0c06534e2d313233060' + '32a0304'}]
    });
});

test('a string permanent identifier (not RFC 4043) is unrecognized, not an otherName', async () => {
    const data = await parsed(['DNS.1=d.example.test', 'otherName.1=1.3.6.1.5.5.7.8.3;UTF8:SN-1']);
    expect(data.extensions.SANs).toEqual({DNS: ['d.example.test']});
    expect(data.unrecognized.SANs[0]).toEqual({type: 'otherName', typeId: '1.3.6.1.5.5.7.8.3', der: '0c04534e2d31'});
});

test('a request without subject alternative names has no unrecognized field', async () => {
    const made = await makeRequest(['DNS.1=x.example.test']);
    const data = await parseCsr(made.csr);
    expect(Object.keys(data).sort()).toEqual(['attributes', 'extensions', 'subject', 'subjectList']);
});

test('a certificate with openssl\'s text before its PEM, as some callers store it, is read', async () => {
    const made = await makeRequest(['DNS.1=t.example.test', 'otherName.1=1.3.6.1.4.1.311.20.2.3;UTF8:u@corp.test']);
    const text = await new Promise((resolve, reject) => {
        const child = execFile('openssl', ['x509', '-text'], (err, stdout) => err ? reject(err) : resolve(stdout));
        child.stdin.end(made.cert);
    });
    expect(text).toMatch(/^Certificate:/);
    const data = await parseCert(text);
    expect(data.extensions.SANs).toEqual({DNS: ['t.example.test'], otherName: ['msUPN;UTF8:u@corp.test']});
});

test('a request read from text with a decoy PEM block first is read from its request block, as openssl reads it', async () => {
    const decoy = await makeRequest(['DNS.1=allowed.example']);
    const real = await makeRequest(['DNS.1=real.example']);
    const relabelled = decoy.csr.replace(/CERTIFICATE REQUEST/g, 'FOO REQUEST');
    const data = await parseCsr(relabelled + real.csr);
    expect(data.extensions.SANs).toEqual({DNS: ['real.example']});
});

test('directory names escape / and + in values and join multi-valued names with +, as openssl does', async () => {
    const data = await parsed(
        ['dirName.1=d'],
        '[d]\nCN=a/b+c\\\\d=e\ndescription=desc\nrole=r\n1.O=a\n+OU=b'
    );
    expect(data.extensions.SANs).toEqual({DirName: ['/CN=a\\/b\\+c\\d=e/description=desc/role=r/O=a+OU=b']});
});

// hostile DER, read directly: a request whose only content is an extension request with these GeneralNames
const readSANs = require('../lib/x509/readSANs.js');
const tlv = (tag, ...contents) => {
    const body = Buffer.concat(contents);
    const length = body.length < 0x80 ? Buffer.from([body.length]) : Buffer.from([0x81, body.length]);
    return Buffer.concat([Buffer.from([tag]), length, body]);
}
const requestWith = function(...names) {
    const san = tlv(0x30, tlv(0x06, Buffer.from('551d11', 'hex')), tlv(0x04, tlv(0x30, ...names)));
    const extReq = tlv(0x30, tlv(0x06, Buffer.from('2a864886f70d01090e', 'hex')), tlv(0x31, tlv(0x30, san)));
    const info = tlv(0x30, tlv(0x02, Buffer.from([0])), tlv(0x30), tlv(0x30), tlv(0xa0, extReq));
    return '-----BEGIN CERTIFICATE REQUEST-----\n' + tlv(0x30, info).toString('base64') + '\n-----END CERTIFICATE REQUEST-----\n';
}

test('hostile DER: well-formed names are read, malformed ones throw instead of being misread', () => {
    expect(readSANs(requestWith(tlv(0x82, Buffer.from('ok.example'))), true).names).toEqual({DNS: ['ok.example']});
    // an incomplete last arc, a non-minimal arc, an empty OID
    expect(() => readSANs(requestWith(tlv(0x88, Buffer.from('2b060184', 'hex'))), true)).toThrow(/OBJECT IDENTIFIER/);
    expect(() => readSANs(requestWith(tlv(0x88, Buffer.from('2b068001', 'hex'))), true)).toThrow(/OBJECT IDENTIFIER/);
    expect(() => readSANs(requestWith(tlv(0x88, Buffer.alloc(0))), true)).toThrow(/OBJECT IDENTIFIER/);
    // an otherName whose type isn't an OID, or whose value isn't wrapped in [0], or has more than one value
    const upn = tlv(0x06, Buffer.from('2b0601040182371402 03'.replace(/ /g, ''), 'hex'));
    const value = tlv(0x0c, Buffer.from('u@corp.test'));
    expect(readSANs(requestWith(tlv(0xa0, upn, tlv(0xa0, value))), true).names).toEqual({otherName: ['msUPN;UTF8:u@corp.test']});
    expect(() => readSANs(requestWith(tlv(0xa0, tlv(0x0c, Buffer.from('2b06010505070803', 'hex')), tlv(0xa0, value))), true)).toThrow(/OBJECT IDENTIFIER/);
    expect(() => readSANs(requestWith(tlv(0xa0, upn, tlv(0x30, value))), true)).toThrow(/invalid otherName/);
    expect(() => readSANs(requestWith(tlv(0xa0, upn, tlv(0xa0, value, value))), true)).toThrow(/invalid otherName/);
    // a length that runs past its parent
    expect(() => readSANs(requestWith(Buffer.from('8205616263', 'hex')), true)).toThrow(/truncated/);
});

test('a request labelled NEW CERTIFICATE REQUEST is read', async () => {
    const made = await makeRequest(['DNS.1=x.example.test']);
    await expect(parseCsr(made.csr.replace(/CERTIFICATE REQUEST/g, 'NEW CERTIFICATE REQUEST'))).resolves.toBeTruthy();
});

test('a directory name longer than 256 characters is read whole, though openssl -text cuts it at 256', async () => {
    // each attribute stays within RFC 5280's 64-character limits; only the whole name is long
    const long = 'Long Directory Name Example ' + 'x'.repeat(30);
    const made = await makeRequest(['dirName.1=d'], '[d]\nCN=' + long + '\nO=' + long + '\nOU=' + long + '\nL=' + long + '\nserialNumber=0123 4567');
    const name = '/CN=' + long + '/O=' + long + '/OU=' + long + '/L=' + long + '/serialNumber=0123 4567';
    expect(name.length).toBeGreaterThan(256);
    const text = await new Promise((resolve, reject) => {
        const child = execFile('openssl', ['req', '-noout', '-text'], (err, stdout) => err ? reject(err) : resolve(stdout));
        child.stdin.end(made.csr);
    });
    expect(text).not.toContain(name);
    expect((await parseCsr(made.csr)).extensions.SANs).toEqual({DirName: [name]});
    expect((await parseCert(made.cert)).extensions.SANs).toEqual({DirName: [name]});
});

test('a RID that openssl names with a space (X509v3 Any Policy) leaves the other names in place', async () => {
    const data = await parsed(['DNS.1=a.example.test', 'DNS.2=b.example.test', 'RID.1=2.5.29.37.0', 'RID.2=2.5.29.32.0']);
    expect(data.extensions.SANs).toEqual({DNS: ['a.example.test', 'b.example.test'], RID: ['2.5.29.37.0', '2.5.29.32.0']});
});

test('csr.parse with verify reads the names too, though openssl prints its verify result before "Certificate Request:"', async () => {
    const made = await makeRequest(['DNS.1=v.example.test', 'IP.1=192.0.2.7']);
    const data = await new Promise((resolve, reject) => {
        openssl.csr.parse({csr: made.csr, verify: true}, (err, out) => err ? reject(err) : resolve(out.data));
    });
    expect(data.extensions.SANs).toEqual({DNS: ['v.example.test'], IP: ['192.0.2.7']});
    expect(data).toEqual(await parseCsr(made.csr));
});
