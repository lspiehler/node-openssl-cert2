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
    await run(['req', '-new', '-key', file('key.pem'), '-config', file('req.cnf'), '-out', file('csr.pem')]);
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
