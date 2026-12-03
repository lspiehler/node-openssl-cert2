// The subject alternative names of a certificate or request (PEM), read from its DER rather than from openssl's -text
// output, which separates names with ', ' and so can't tell a separator from a ', ' inside a name. Each name keeps the
// type and the text csr.parse and x509.parse have always returned for it (IPv6 as openssl prints it, a directory name
// as /CN=...), with two differences: an otherName's type is its OID, except the UPN, which stays msUPN (both signers
// take that name); and names that can't be returned as text (structured otherNames, x400Address, ediPartyName, an
// IP address of the wrong length) come back under `unrecognized` with their DER, instead of being dropped. A permanent
// identifier (RFC 4043) with only its identifierValue comes back as SANs.permanentIdentifier, as it is signed.

const SAN_OID = '2.5.29.17';
const EXTENSION_REQUEST_OID = '1.2.840.113549.1.9.14';
const UPN_OID = '1.3.6.1.4.1.311.20.2.3';
const PERMANENT_IDENTIFIER_OID = '1.3.6.1.5.5.7.8.3';

// otherName values returned as text, by tag: the type name in `<OID>;<type>:<value>` and how the bytes are read; the
// times as before, so they can be signed again
const STRING_TYPES = {
    0x17: {name: 'UTCTIME', encoding: 'latin1'},
    0x18: {name: 'GENERALIZEDTIME', encoding: 'latin1'},
    0x0c: {name: 'UTF8', encoding: 'utf8'},
    0x16: {name: 'IA5STRING', encoding: 'latin1'},
    0x13: {name: 'PRINTABLESTRING', encoding: 'latin1'},
    0x1a: {name: 'VISIBLESTRING', encoding: 'latin1'},
    0x12: {name: 'NUMERICSTRING', encoding: 'latin1'}
};

// openssl's short names for the attributes of a directory name; other attributes are shown by OID, as openssl does
const ATTRIBUTE_NAMES = {
    '2.5.4.3': 'CN', '2.5.4.4': 'SN', '2.5.4.5': 'serialNumber', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST',
    '2.5.4.9': 'street', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.12': 'title', '2.5.4.15': 'businessCategory',
    '2.5.4.17': 'postalCode', '2.5.4.42': 'GN', '2.5.4.43': 'initials', '2.5.4.44': 'generationQualifier',
    '2.5.4.46': 'dnQualifier', '2.5.4.65': 'pseudonym', '2.5.4.97': 'organizationIdentifier',
    '1.2.840.113549.1.9.1': 'emailAddress', '0.9.2342.19200300.100.1.1': 'UID', '0.9.2342.19200300.100.1.25': 'DC',
    '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionL', '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionST',
    '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionC', '2.5.4.1': 'aliasedEntryName', '2.5.4.2': 'knowledgeInformation',
    '2.5.4.13': 'description', '2.5.4.14': 'searchGuide', '2.5.4.16': 'postalAddress', '2.5.4.18': 'postOfficeBox',
    '2.5.4.19': 'physicalDeliveryOfficeName', '2.5.4.20': 'telephoneNumber', '2.5.4.21': 'telexNumber',
    '2.5.4.23': 'facsimileTelephoneNumber', '2.5.4.24': 'x121Address', '2.5.4.25': 'internationaliSDNNumber',
    '2.5.4.26': 'registeredAddress', '2.5.4.27': 'destinationIndicator', '2.5.4.28': 'preferredDeliveryMethod',
    '2.5.4.29': 'presentationAddress', '2.5.4.31': 'member', '2.5.4.32': 'owner', '2.5.4.33': 'roleOccupant',
    '2.5.4.34': 'seeAlso', '2.5.4.41': 'name', '2.5.4.45': 'x500UniqueIdentifier', '2.5.4.49': 'distinguishedName',
    '2.5.4.50': 'uniqueMember', '2.5.4.51': 'houseIdentifier', '2.5.4.54': 'dmdName', '2.5.4.72': 'role',
    '1.2.840.113549.1.9.2': 'unstructuredName', '1.2.840.113549.1.9.8': 'unstructuredAddress'
};

const OID_TAG = 0x06;
const EXPLICIT_0 = 0xa0;

// one DER element at `pos` of `der`: its tag, and where its contents start and end
const element = function(der, pos, end) {
    if(pos + 2 > end) {
        throw new Error('truncated DER at byte ' + pos);
    }
    const tag = der[pos];
    if((tag & 0x1f) == 0x1f) {
        throw new Error('unsupported DER tag at byte ' + pos);
    }
    let length = der[pos + 1];
    let start = pos + 2;
    if(length & 0x80) {
        const bytes = length & 0x7f;
        if(bytes == 0 || bytes > 4 || start + bytes > end) {
            throw new Error('unsupported DER length at byte ' + pos);
        }
        length = 0;
        for(let i = 0; i < bytes; i++) {
            length = length * 256 + der[start + i];
        }
        start += bytes;
    }
    if(start + length > end) {
        throw new Error('truncated DER at byte ' + pos);
    }
    return {tag: tag, pos: pos, start: start, end: start + length};
}

// the elements inside a constructed element
const children = function(der, parent) {
    const list = [];
    for(let pos = parent.start; pos < parent.end; ) {
        const child = element(der, pos, parent.end);
        list.push(child);
        pos = child.end;
    }
    return list;
}

// an OBJECT IDENTIFIER, dotted; refused (thrown) unless it is one, minimally encoded and complete
const oid = function(der, node) {
    if(node.tag != OID_TAG || node.start == node.end || der[node.end - 1] & 0x80) {
        throw new Error('invalid OBJECT IDENTIFIER at byte ' + node.pos);
    }
    const arcs = [];
    let value = 0n;
    for(let i = node.start; i < node.end; i++) {
        if(der[i] == 0x80 && (i == node.start || !(der[i - 1] & 0x80))) {
            throw new Error('invalid OBJECT IDENTIFIER at byte ' + node.pos);
        }
        value = value * 128n + BigInt(der[i] & 0x7f);
        if(!(der[i] & 0x80)) {
            if(arcs.length == 0) {
                const first = value < 40n ? 0n : value < 80n ? 1n : 2n;
                arcs.push(first, value - first * 40n);
            } else {
                arcs.push(value);
            }
            value = 0n;
        }
    }
    return arcs.join('.');
}

const hex = function(der, node) {
    return der.subarray(node.pos, node.end).toString('hex');
}

const text = function(der, node, encoding) {
    return der.subarray(node.start, node.end).toString(encoding);
}

// an IP address as openssl prints it: IPv6 as eight upper-case groups without leading zeros or ::
const ipAddress = function(der, node) {
    const bytes = der.subarray(node.start, node.end);
    if(bytes.length == 4) {
        return Array.from(bytes).join('.');
    }
    if(bytes.length == 16) {
        const groups = [];
        for(let i = 0; i < 16; i += 2) {
            groups.push(bytes.readUInt16BE(i).toString(16).toUpperCase());
        }
        return groups.join(':');
    }
    return false;
}

// a directory name as openssl's -text output shows it: /type=value for each relative name, the attributes of a
// multi-valued one joined by +; / and + in a value escaped with \, bytes outside printable ASCII as \xHH
const directoryName = function(der, node) {
    let name = '';
    for(const rdn of children(der, node)) {
        const attributes = children(der, rdn).map(function(attribute) {
            const [type, value] = children(der, attribute);
            const typeOid = oid(der, type);
            let shown = '';
            for(const byte of der.subarray(value.start, value.end)) {
                const character = String.fromCharCode(byte);
                shown += byte < 0x20 || byte > 0x7e ? '\\x' + byte.toString(16).toUpperCase().padStart(2, '0') : character == '/' || character == '+' ? '\\' + character : character;
            }
            return (ATTRIBUTE_NAMES[typeOid] || typeOid) + '=' + shown;
        });
        name += '/' + attributes.join('+');
    }
    return name;
}

// the identifierValue of a permanent identifier that has nothing else (no assigner), or false
const permanentIdentifier = function(der, value) {
    if(value.tag != 0x30) {
        return false;
    }
    const parts = children(der, value);
    if(parts.length != 1 || parts[0].tag != 0x0c) {
        return false;
    }
    return text(der, parts[0], 'utf8');
}

// the PEM labels openssl reads a certificate or a request from: it skips blocks with other labels
const LABELS = {request: /^(NEW )?CERTIFICATE REQUEST$/, certificate: /^(X509 |TRUSTED )?CERTIFICATE$/};

// the Extensions SEQUENCE of a certificate or request (false if it has none)
const extensionsOf = function(der, request) {
    const root = element(der, 0, der.length);
    const info = children(der, root)[0];
    const parts = children(der, info);
    if(request) {
        const attributes = parts.find((part) => part.tag == 0xa0);
        for(const attribute of attributes ? children(der, attributes) : []) {
            const [type, values] = children(der, attribute);
            if(oid(der, type) == EXTENSION_REQUEST_OID) {
                return children(der, values)[0] || false;
            }
        }
        return false;
    }
    const wrapper = parts.find((part) => part.tag == 0xa3);
    return wrapper ? children(der, wrapper)[0] : false;
}

/**
 * The subject alternative names of `pem`, a request when `request` is true, else a certificate: {names, unrecognized},
 * or false when it has no subject alternative name extension. The first PEM block with a label openssl takes for it is
 * read, as openssl reads it; with more than one subject alternative name extension, the last, as openssl's -text
 * output was read. Throws when the DER can't be read.
 */
const readSANs = function(pem, request) {
    const blocks = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
    let match;
    do {
        match = blocks.exec(String(pem));
    } while(match && !LABELS[request ? 'request' : 'certificate'].test(match[1]));
    if(!match) {
        throw new Error('no PEM ' + (request ? 'certificate request' : 'certificate') + ' found');
    }
    const der = Buffer.from(match[2].replace(/\s+/g, ''), 'base64');
    const extensions = extensionsOf(der, request);
    let san = false;
    for(const extension of extensions ? children(der, extensions) : []) {
        const parts = children(der, extension);
        if(oid(der, parts[0]) == SAN_OID) {
            san = parts[parts.length - 1];
        }
    }
    if(!san) {
        return false;
    }
    const names = {};
    const otherNames = [];
    const permanentIdentifiers = [];
    const unrecognized = [];
    const add = function(type, value) {
        if(names[type]) {
            names[type].push(value);
        } else {
            names[type] = [value];
        }
    }
    const generalNames = san.tag == 0x04 ? element(der, san.start, san.end) : false;
    if(!generalNames || generalNames.tag != 0x30 || generalNames.end != san.end) {
        throw new Error('invalid subject alternative name extension at byte ' + san.pos);
    }
    for(const name of children(der, generalNames)) {
        switch(name.tag) {
            // IA5String bytes read as UTF-8, as the -text output was
            case 0x81:
                add('email', text(der, name, 'utf8'));
                break;
            case 0x82:
                add('DNS', text(der, name, 'utf8'));
                break;
            case 0x86:
                add('URI', text(der, name, 'utf8'));
                break;
            case 0x87: {
                const ip = ipAddress(der, name);
                if(ip) {
                    add('IP', ip);
                } else {
                    unrecognized.push({type: 'iPAddress', der: hex(der, name)});
                }
                break;
            }
            case 0x88:
                add('RID', oid(der, {tag: OID_TAG, pos: name.pos, start: name.start, end: name.end}));
                break;
            case 0xa4:
                add('DirName', directoryName(der, children(der, name)[0]));
                break;
            case 0xa0: {
                const parts = children(der, name);
                const wrapped = parts.length == 2 && parts[1].tag == EXPLICIT_0 ? children(der, parts[1]) : [];
                if(wrapped.length != 1) {
                    throw new Error('invalid otherName at byte ' + name.pos);
                }
                const typeId = oid(der, parts[0]);
                const value = wrapped[0];
                const string = STRING_TYPES[value.tag];
                const identifier = typeId == PERMANENT_IDENTIFIER_OID && permanentIdentifier(der, value);
                if(identifier !== false) {
                    permanentIdentifiers.push(identifier);
                } else if(string && typeId != PERMANENT_IDENTIFIER_OID) {
                    otherNames.push((typeId == UPN_OID ? 'msUPN' : typeId) + ';' + string.name + ':' + text(der, value, string.encoding));
                } else {
                    unrecognized.push({type: 'otherName', typeId: typeId, der: hex(der, value)});
                }
                break;
            }
            default:
                unrecognized.push({type: {0xa3: 'x400Address', 0xa5: 'ediPartyName'}[name.tag] || 'tag ' + name.tag, der: hex(der, name)});
        }
    }
    // after the other types, where the -text parse put them
    if(otherNames.length > 0) {
        names.otherName = otherNames;
    }
    if(permanentIdentifiers.length > 0) {
        names.permanentIdentifier = permanentIdentifiers;
    }
    return {names: names, unrecognized: unrecognized};
}

module.exports = readSANs;
