const pkcs11ModulePath = require('./pkcs11ModulePath');
const pkcs11ModuleQuirks = require('./pkcs11ModuleQuirks');
const signingPolicy = require('./signingPolicy');

// OpenSSL expands $var, ${section::name} and $ENV::NAME in config values, starts a comment at # and drops quotes,
// so every value we write gets these characters escaped with a backslash (which also works inside double quotes)
const escapeValue = function(value) {
    return String(value).replace(/[\\$"'#]/g, '\\$&');
}

// a line break would start a new config line, and no other control character belongs in a certificate field;
// returns the path of the first string that has one, or false
const findControlCharacter = function(value, path) {
    if(typeof(value) == 'string') {
        if(/[\x00-\x1f\x7f]/.test(value)) {
            return path;
        }
    } else if(value && typeof(value) == 'object' && !(value instanceof Date)) {
        for(var key in value) {
            var found = findControlCharacter(key, path) || findControlCharacter(value[key], path + '.' + key);
            if(found) {
                return found;
            }
        }
    }
    return false;
}

// permanent identifier (RFC 4043): an otherName whose value is SEQUENCE { identifierValue UTF8String }, assigner
// left out; OpenSSL builds the SEQUENCE from a section of its own. FORMAT:UTF8 reads the value as UTF-8, so it is
// encoded once (the plain UTF8: that msUPN values use re-encodes UTF-8 bytes as if they were Latin-1)
const permanentIdentifierOID = '1.3.6.1.5.5.7.8.3';

// the config section for one permanent identifier, or false when the value isn't a non-empty string; trimmed, as
// OpenSSL trims the other SAN values it reads from the config
const permanentIdentifierSection = function(value, index) {
    if(typeof(value) != 'string' || value.trim() == '') {
        return false;
    }
    return [
        '[ permanent_identifier_' + index + ' ]',
        'identifierValue = FORMAT:UTF8,UTF8:' + escapeValue(value.trim())
    ];
}

const generatePolicyConfig = function(policies) {
    let policyconfig = [];
    for(let i = 0; i <= policies.length - 1; i++) {
        policyconfig.push('[ polsect' + i + ' ]');
        policyconfig.push('policyIdentifier = ' + escapeValue(policies[i].policyIdentifier));
        if(policies[i].CPS) {
            if(typeof(policies[i].CPS)=='string') {
                policyconfig.push('CPS="' + escapeValue(policies[i].CPS) +'"');
            } else {
                for(let j = 0; j <= policies[i].CPS.length - 1; j++) {
                    policyconfig.push('CPS.' + j + '="' + escapeValue(policies[i].CPS[j]) +'"');
                }
            }
        }
        if(policies[i].userNotice) {
            for(let j = 0; j <= policies[i].userNotice.length - 1; j++) {
                policyconfig.push('userNotice.' + j + '=@notice' + i + '_' + j);
            }
            for(let j = 0; j <= policies[i].userNotice.length - 1; j++) {
                policyconfig.push('[ notice' + i + '_' + j + ' ]');
                if(policies[i].userNotice[j].explicitText) {
                    policyconfig.push('explicitText="' + escapeValue(policies[i].userNotice[j].explicitText) + '"');
                }
                if(policies[i].userNotice[j].organization) {
                    policyconfig.push('organization="' + escapeValue(policies[i].userNotice[j].organization) + '"');
                }
                if(policies[i].userNotice[j].noticeNumbers) {
                    policyconfig.push('noticeNumbers=' + escapeValue(policies[i].userNotice[j].noticeNumbers.join(',')));
                }
            }
        }
    }
    /*policyconfig.push('[ polsect0 ]');
    policyconfig.push('policyIdentifier = 2.16.840.1.114412.2.1');
    policyconfig.push('CPS.1="https://certificatetools.com"');
    policyconfig.push('[ polsect1 ]');
    policyconfig.push('policyIdentifier = 2.23.140.1.2.1');*/
    
    //console.log(policyconfig);
    return policyconfig;
}

// the extensions this library writes from options of their own: a customOIDs entry with one of these OIDs would add a
// second copy, or replace the one the options describe
const ownExtensionOIDs = {
    '2.5.29.15': 'keyUsage',
    '2.5.29.17': 'subjectAltName (SANs)',
    '2.5.29.19': 'basicConstraints',
    '2.5.29.31': 'crlDistributionPoints',
    '2.5.29.32': 'certificatePolicies (policies)',
    '2.5.29.37': 'extendedKeyUsage',
    '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
    '1.3.6.1.5.5.7.1.24': 'tlsfeature'
};

// the key identifiers a certificate always gets (below); a request has neither unless customOIDs adds it
const certificateKeyIdentifierOIDs = {
    '2.5.29.14': 'subjectKeyIdentifier',
    '2.5.29.35': 'authorityKeyIdentifier'
};

//cert is false for a request; for a certificate it is true, or {emptySubject: true} when the issued subject is empty
const generate = function(options, cert, cadir, version, callback) {
    options.hash = typeof options.hash !== 'undefined' ? options.hash : 'sha256';
    const validopts = [
        'hash',
        'subject'
    ];
    const validkeyusage = [
        'keyCertSign', //CA Only
        'cRLSign', //CA Only
        'digitalSignature',
        'nonRepudiation',
        'keyEncipherment',
        'dataEncipherment',
        'keyAgreement',
        'encipherOnly',
        'decipherOnly'
    ]
    
    const validtlsfeature = [
        'status_request'
    ]
    
    const validrequestattribute = [
        'challengePassword',
        'challengePassword_min',
        'challengePassword_max',
        'unstructuredName'
    ]

    const validextkeyusage = [
        'serverAuth',
        'clientAuth',
        'codeSigning',
        'emailProtection',
        'timeStamping',
        'OCSPSigning',
        'msCodeInd',
        'msCodeCom',
        'msCTLSign',
        'msEFS',
        'ipsecIKE',
        'ipsecEndSystem',
        'ipsecTunnel',
        'ipsecUser',
        '1.3.6.1.4.1.311.20.2.1'
    ]
    
    const validsubject = [
        'countryName',
        'domainComponent',
        'surname',
        'serialNumber',
        'title',
        'givenName',
        'stateOrProvinceName',
        'localityName',
        'postalCode',
        'streetAddress',
        'UID',
        'initials',
        'generationQualifier',
        'dnQualifier',
        'pseudonym',
        'organizationName',
        'organizationalUnitName',
        'commonName',
        'emailAddress',
        'jurisdictionCountryName',
        'jurisdictionStateOrProvinceName',
        'jurisdictionLocalityName',
        'businessCategory',
        'organizationIdentifier',
        'unstructuredName',
        'unstructuredAddress'
    ];
    const validsantypes = [
        'DNS',
        'IP',
        'URI',
        'email',
        'RID',
        'dirName',
        'otherName',
        'permanentIdentifier'
    ];
    var req = [];

    var invalid = findControlCharacter({subject: options.subject, extensions: options.extensions, requestAttributes: options.requestAttributes}, 'options');
    if(invalid) {
        callback('Invalid control character in ' + invalid, false);
        return false;
    }
    if(!/^[A-Za-z0-9_-]+$/.test(options.hash)) {
        callback('Invalid hash: ' + options.hash, false);
        return false;
    }
    if(options.string_mask && !/^[A-Za-z0-9_-]+$/.test(options.string_mask)) {
        callback('Invalid string_mask: ' + options.string_mask, false);
        return false;
    }

    if(options.hasOwnProperty('module')) {
        if(options.module) {
            if(parseInt(version.substring(0, 1)) >= 3) {
                req.push('openssl_conf = openssl_init');
                req.push('[openssl_init]');
                req.push('providers = provider_sect');
                req.push('[provider_sect]');
                req.push('default = default_sect');
                // req.push('oqsprovider = oqsprovider_sect');
                req.push('pkcs11 = pkcs11_sect');
                req.push('[default_sect]');
                req.push('activate = 1');
                // req.push('[oqsprovider_sect]');
                // req.push('activate = 1');
                req.push('[pkcs11_sect]');
                req.push('module = ' + pkcs11ModulePath.get());
                // req.push('module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so');
                req.push('pkcs11-module-path = ' + options.module);
                //SoftHSM crashes at exit on OpenSSL 3.5 without its quirk (pkcs11ModuleQuirks.js)
                req.push(...pkcs11ModuleQuirks.lines(options.module));
                // req.push('pkcs11-module-load-behavior = early');
                req.push('activate = 1');
                req.push('');
            } else {
                req.push('openssl_conf = openssl_def');
                req.push('[openssl_def]');
                req.push('engines = engine_section');
                req.push('[engine_section]');
                req.push('pkcs11 = pkcs11_section');
                req.push('[pkcs11_section]');
                req.push('engine_id = pkcs11');
                req.push('#dynamic_path = /usr/lib/x86_64-linux-gnu/engines-1.1/pkcs11.so');
                req.push('MODULE_PATH = ' + options.module);
                req.push('init = 0');
            }
        }
    }
    
    if(cadir) {
        req.push('[ ca ]');
        req.push('default_ca = CA_default');
        req.push('[ CA_default ]');
        req.push('base_dir = ' + cadir);
        req.push('certificate = $base_dir/ca.crt');
        req.push('private_key = $base_dir/ca.key');
        req.push('new_certs_dir = $base_dir/certs ');
        req.push('database = $base_dir/index.txt');
        req.push('serial = $base_dir/serial.txt');
        req.push('unique_subject = no');
        req.push('default_days = 365');
        req.push('default_crl_days = 1');	
        req.push('default_md = ' + options.hash);
        req.push('x509_extensions = req_ext');
        //req.push('email_in_dn = no');
        //CA/Browser Forum Baseline Requirements 7.1.4 order; openssl ca issues the subject in policy order unless -preserveDN is given
        req.push('[ signing_policy ]');
        for(var i = 0; i <= signingPolicy.length - 1; i++) {
            req.push(signingPolicy[i] + ' = optional');
        }
    }
    
    req.push('[ req ]');
    req.push('default_md = ' + options.hash);
    req.push('prompt = no');
    if(options.string_mask) {
        req.push('string_mask = ' + options.string_mask);
    }
    if(options.requestAttributes) {
        req.push('attributes = req_attributes');
    }
    if(cert || options.extensions) {
        req.push('req_extensions = req_ext');
    }
    //if(options.subject) {
    req.push('distinguished_name = req_distinguished_name');
    req.push('[ req_distinguished_name ]');
    //an ordered list [{type, value}] keeps its order; the position prefix allows repeated types
    if(Array.isArray(options.subject)) {
        for(var i = 0; i <= options.subject.length - 1; i++) {
            if(!options.subject[i] || validsubject.indexOf(options.subject[i].type) < 0 || typeof(options.subject[i].value) != 'string') {
                callback('Invalid subject: ' + (options.subject[i] ? options.subject[i].type : i), false);
                return false;
            }
            req.push(i + '.' + options.subject[i].type + ' = ' + escapeValue(options.subject[i].value));
        }
    }
    for (var prop in (Array.isArray(options.subject) ? {} : options.subject)) {
        //console.log(prop + typeof(options.subject[prop]));
        if(validsubject.indexOf(prop) >=0 ) {
            //if(prop=='commonName' || prop=='organizationalUnitName') {
            if(typeof(options.subject[prop]) != 'string') {
                for(var i = 0; i <= options.subject[prop].length - 1; i++) {
                    req.push(i + '.' + prop + ' = ' + escapeValue(options.subject[prop][i]));
                }
            } else {
                req.push(prop + ' = ' + escapeValue(options.subject[prop]));
            }
        } else {
            callback('Invalid subject: ' + prop, false);
            return false;
        }
    }
    //}
    if(options.extensions) {
        if(options.extensions.policies) {
            let policyconfig = generatePolicyConfig(options.extensions.policies);
            for(let i = 0; i <= policyconfig.length - 1; i++) {
                req.push(policyconfig[i]);
            }
        }
    }
    /*req.push('userNotice.1=@notice1');
    req.push('userNotice.2=@notice2');
    req.push('[notice1]');
    req.push('explicitText="I can write anything I want here"');
    req.push('organization="Organisation Name"');
    req.push('noticeNumbers=1,2,3,4');
    req.push('[notice2]');
    req.push('explicitText="I can write anything I want here"');
    req.push('organization="Organisation Name"');
    req.push('noticeNumbers=1,2,3,4');*/

    if(options.requestAttributes) {
        req.push('[ req_attributes ]');
        
        for(var attr in options.requestAttributes) {
            //console.log(attr);
            if(options.requestAttributes[attr]) {
                if(validrequestattribute.indexOf(attr) < 0) {
                    callback('Invalid request attribute ' + attr, false);
                    return false;
                } else {
                    req.push(attr + '=' + escapeValue(options.requestAttributes[attr]));
                }
            }
        }
    }
    
    req.push('[ req_ext ]');
    /*if(options.mustStaple) {
        if(options.mustStaple==true) {
            req.push('1.3.6.1.5.5.7.1.24 = DER:30:03:02:01:05');
        }
    }*/
    if(cert) {
        //req.push('certificatePolicies = ia5org,2.5.29.32.0');
        req.push('subjectKeyIdentifier = hash');
        req.push('authorityKeyIdentifier = keyid:always,issuer');
    }
    if(options.extensions) {
        //req.push('[ req_ext ]');
        var endconfig = [];
        for(var ext in options.extensions) {
            if(ext == 'SANs') {
                if(options.extensions[ext]) {
                    //critical is a setting, not a name type: true or false sets the flag, left out it is automatic
                    var sanssetting = options.extensions[ext].critical;
                    if(typeof(sanssetting) != 'undefined' && typeof(sanssetting) != 'boolean') {
                        callback('Provided ' + ext + ' parameter \'critical\' is type ' + (sanssetting === null ? 'null' : typeof(sanssetting)) + ', boolean required', false);
                        return false;
                    }
                    //only critical and no names adds no extension, as an empty SANs doesn't
                    if(Object.keys(options.extensions[ext]).filter(function(type) { return type != 'critical'; }).length >= 1) {
                        var sansatend = [];
                        //RFC 5280 4.2.1.6: when the certificate's subject is empty the subjectAltName MUST be critical
                        var sancritical = sanssetting === true || (sanssetting !== false && cert && cert.emptySubject === true) ? 'critical,' : '';
                        sansatend.push('subjectAltName = ' + sancritical + '@alt_names');
                        sansatend.push('[ alt_names ]');
                        var permanentidentifiers = [];
                        for(var type in options.extensions[ext]) {
                            if(type == 'critical') {
                                //the flag, set above
                            } else if(type == 'permanentIdentifier') {
                                if(!Array.isArray(options.extensions[ext][type])) {
                                    callback('Invalid ' + ext + ' permanentIdentifier: must be a list of values', false);
                                    return false;
                                }
                                for(var i = 0; i <= options.extensions[ext][type].length - 1; i++) {
                                    var permanentidentifier = permanentIdentifierSection(options.extensions[ext][type][i], i);
                                    if(!permanentidentifier) {
                                        callback('Invalid ' + ext + ' permanentIdentifier: each value must be a non-empty string', false);
                                        return false;
                                    }
                                    sansatend.push('otherName.pi' + i + ' = ' + permanentIdentifierOID + ';SEQUENCE:permanent_identifier_' + i);
                                    permanentidentifiers.push(...permanentidentifier);
                                }
                            } else if(validsantypes.indexOf(type) >= 0) {
                                for(var i = 0; i <= options.extensions[ext][type].length - 1; i++) {
                                    sansatend.push(type + '.' + i  + ' = ' + escapeValue(options.extensions[ext][type][i]));
                                }
                            } else {
                                callback('Invalid ' + ext + ' type : ' +  '"' + type + '"', false);
                                return false;
                            }
                        }
                        sansatend.push(...permanentidentifiers);
                    }
                }
            } else if (ext == 'customOIDs') {
                if(options.extensions[ext]) {
                    for(var i = 0; i <= options.extensions[ext].length - 1; i++) {
                        var customoid = options.extensions[ext][i] ? options.extensions[ext][i].OID : undefined;
                        //the OID is the config key, written as it is: a name or anything but a dotted OID could set another
                        //extension or expand $ENV::NAME
                        if(typeof(customoid) != 'string' || /^[0-2](\.(0|[1-9][0-9]*))+$/.test(customoid) === false) {
                            callback('Invalid ' + ext + ' OID: ' + JSON.stringify(customoid) + ' is not a dotted OID such as 1.3.6.1.4.1.311.20.2', false);
                            return false;
                        }
                        if(ownExtensionOIDs.hasOwnProperty(customoid)) {
                            callback('Invalid ' + ext + ' OID: ' + customoid + ' is the ' + ownExtensionOIDs[customoid] + ' extension, which is set with its own option', false);
                            return false;
                        }
                        if(cert && certificateKeyIdentifierOIDs.hasOwnProperty(customoid)) {
                            callback('Invalid ' + ext + ' OID: ' + customoid + ' is the ' + certificateKeyIdentifierOIDs[customoid] + ' extension, which every certificate gets from its key', false);
                            return false;
                        }
                        req.push(customoid + '=' + escapeValue(options.extensions[ext][i].value));
                    }
                }
            } else if (ext == 'extendedKeyUsage') {
                if(options.extensions[ext]) {
                    if(Object.keys(options.extensions[ext]).length >= 1) {
                        var critical = '';
                        var valid = 0;
                        for(var i = 0; i <= options.extensions[ext].usages.length - 1; i++) {
                            if(validextkeyusage.indexOf(options.extensions[ext].usages[i]) < 0 && /^([0-2])((\.0)|(\.[1-9][0-9]*))*$/.test(options.extensions[ext].usages[i]) === false) {
                                callback('Invalid ' + ext + ': ' + options.extensions[ext].usages[i], false);
                                return false;
                            } else {
                                valid++;
                            }
                        }
                        if(valid > 0) {
                            if(options.extensions[ext].critical) critical = 'critical,';
                            req.push(ext + '=' + critical + options.extensions[ext].usages.join(','));
                        }
                    }
                }
            } else if (ext == 'keyUsage') {
                if(options.extensions[ext]) {
                    if(Object.keys(options.extensions[ext]).length >= 1) {
                        var critical = '';
                        var valid = 0;
                        for(var i = 0; i <= options.extensions[ext].usages.length - 1; i++) {
                            //console.log(options.extensions[ext]);
                            if(validkeyusage.indexOf(options.extensions[ext].usages[i]) < 0) {
                                callback('Invalid ' + ext + ': ' + options.extensions[ext].usages[i], false);
                                return false;
                            } else {
                                valid++;
                            }
                        }
                        if(valid > 0) {
                            if(options.extensions[ext].critical) critical = 'critical,';
                            req.push(ext + '=' + critical + options.extensions[ext].usages.join(','));
                        }
                    }
                }
            } else if (ext == 'tlsfeature') {
                var critical = '';
                var valid = 0;
                for(var i = 0; i <= options.extensions[ext].length - 1; i++) {
                    //console.log(options.extensions[ext]);
                    if(validtlsfeature.indexOf(options.extensions[ext][i]) < 0) {
                        callback('Invalid ' + ext + ': ' + options.extensions[ext][i], false);
                        return false;
                    } else {
                        valid++;
                    }
                }
                if(valid > 0) {
                    //if(options.extensions[ext].critical) critical = 'critical,';
                    req.push(ext + '=' + options.extensions[ext].join(','));
                }
            } else if (ext == 'basicConstraints') {
                if(options.extensions[ext]) {
                    if(Object.keys(options.extensions[ext]).length >= 1) {
                        var bccmd = [];
                        var valid = 0;
                        for(var type in options.extensions[ext]) {
                            if(type=='critical') {
                                var reqtype = 'boolean';
                                if(typeof(options.extensions[ext][type]) == reqtype) {
                                    if (options.extensions[ext][type]) {
                                        bccmd.unshift('critical');
                                    } else {
                                        //not critical
                                    }
                                    valid++;
                                } else {
                                    callback('Provided ' + ext + ' parameter \'' + type + '\' is type ' + typeof(options.extensions[ext][type]) + ', ' + reqtype + ' required', false);
                                    return false;
                                }
                                //console.log(options.extensions[ext][type]);
                            } else if(type=='CA') {
                                var reqtype = 'boolean';
                                if(typeof(options.extensions[ext][type]) == reqtype) {
                                    if (options.extensions[ext][type]) {
                                        bccmd.push('CA:true');
                                    } else {
                                        bccmd.push('CA:false');
                                    }
                                    valid++;
                                } else {
                                    callback('Provided ' + ext + ' parameter \'' + type + '\' is type ' + typeof(options.extensions[ext][type]) + ', ' + reqtype + ' required', false);
                                    return false;
                                }
                            } else if(type=='pathlen') {
                                var reqtype = 'number';
                                if(typeof(options.extensions[ext][type]) == reqtype) {
                                    if (options.extensions[ext][type] >= 0) {
                                        bccmd.push('pathlen:' + options.extensions[ext][type]);
                                    } else {
                                        //optional pathlen not defined
                                    }
                                    valid++;
                                } else {
                                    callback('Provided ' + ext + ' parameter \'' + type + '\' is type ' + typeof(options.extensions[ext][type]) + ', ' + reqtype + ' required', false);
                                    return false;
                                }
                            } else {
                                callback('Invalid ' + ext + ': ' + type, false);
                                return false;
                            }
                        }
                        if(valid > 0) {
                            req.push('basicConstraints=' + bccmd.join(','));
                        }
                        if(valid == 1 && bccmd[0]=='critical') {
                            callback('Basic constraints cannot contain only \'critical\'', false);
                            return false;
                        }
                    }
                }
            } else if (ext == 'authorityInfoAccess') {
                let aiaconfig = [];
                if(options.extensions[ext]['OCSP']) {
                    for(var i = 0; i <= options.extensions[ext]['OCSP'].length - 1; i++) {
                        aiaconfig.push('OCSP;URI.' + i + ' = ' + escapeValue(options.extensions[ext]['OCSP'][i]));
                    }
                }
                if(options.extensions[ext]['caIssuers']) {
                    for(var i = 0; i <= options.extensions[ext]['caIssuers'].length - 1; i++) {
                        aiaconfig.push('caIssuers;URI.' + i + ' = ' + escapeValue(options.extensions[ext]['caIssuers'][i]));
                    }
                }
                if(aiaconfig.length > 0) {
                    req.push('authorityInfoAccess = @issuer_info');
                    endconfig.push('[ issuer_info ]');
                    for(var i = 0; i <= aiaconfig.length - 1; i++) {
                        endconfig.push(aiaconfig[i]);
                    }
                }
            } else if (ext == 'crlDistributionPoints') {
                if(options.extensions[ext].length > 0) {
                    req.push('crlDistributionPoints = @crl_info');
                    endconfig.push('[ crl_info ]');
                    for(var i = 0; i <= options.extensions[ext].length - 1; i++) {
                        endconfig.push('URI.' + i + ' = ' + escapeValue(options.extensions[ext][i]));
                    }
                }
            } else if (ext == 'policies') {
                if(options.extensions[ext].length > 0) {
                    let policyIndexes = []
                    //req.push('crlDistributionPoints = @crl_info');
                    //endconfig.push('[ crl_info ]');
                    for(var i = 0; i <= options.extensions[ext].length - 1; i++) {
                        //endconfig.push('URI.' + i + ' = ' + options.extensions[ext][i]);
                        if(options.extensions[ext][i]['policyIdentifier']) {
                            policyIndexes.push('@polsect' + i);
                        }
                    }
                    if(policyIndexes.length >= 1) {
                        req.push('certificatePolicies = ia5org,' + policyIndexes.join(','));
                    }
                }
            } else {
                callback('Invalid extension: ' + ext, false);
                return false;
            }
        }
        if(sansatend) {
            for(var i = 0; i <= sansatend.length - 1; i++) {
                req.push(sansatend[i]);
            }
        }
        if(endconfig.length > 0) {
            for(var i = 0; i <= endconfig.length - 1; i++) {
                req.push(endconfig[i]);
            }
        }
    }
    callback(false, req);
    //console.log(req);
}

// a malformed option (an extension that isn't the expected object or list) throws inside generate; turned into the
// callback's error so callers clean up the key files they wrote, instead of crashing with them left on disk. Only a
// throw before generate called back: one from the caller's own callback is the caller's, and must not call it twice
const generateOrRefuse = function(options, cert, cadir, version, callback) {
    let calledBack = false;
    try {
        generate(options, cert, cadir, version, function(err, req) {
            calledBack = true;
            callback(err, req);
        });
    } catch(err) {
        if(calledBack) {
            throw err;
        }
        callback('Invalid options: ' + err.message, false);
    }
}

module.exports = generateOrRefuse;