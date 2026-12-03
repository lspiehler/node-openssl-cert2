const nameMappings = require('./nameMappings');

const getCDP = function(cdp, callback) {
    //console.log(cdp);
    let cdpitems = [];
    for(let i = 0; i <= cdp.content.length - 1; i++) {
        if(cdp.content[i].indexOf('URI:') >= 0) {
            cdpitems.push(cdp.content[i].replace('URI:', ''));
        }
    }
    if(cdpitems.length > 0) {
        callback(false, cdpitems);
    } else {
        callback(false, false);
    }
}

const getAIA = function(aia, callback) {
    //console.log(aia.content);
    var ocspitems = [];
    var aiaitems = [];
    //var valid = ['OCSP', 'CA Issuers']
    for(let i = 0; i <= aia.content.length - 1; i++) {
        //if(aia.content[i].split('-')[0].trim().indexOf()) {
        let attritem = aia.content[i].split(' - ')
        //console.log(valid.indexOf(attritem[0].trim()));
        if(attritem[0].trim() == 'OCSP') {
            ocspitems.push(attritem[1].trim().replace('URI:', ''));
        } else if(attritem[0].trim() == 'CA Issuers') {
            aiaitems.push(attritem[1].trim().replace('URI:', ''));
        } else {
            
        }
    }
    let authorityInfoAccess = false;
    if(ocspitems.length > 0 || aiaitems.length > 0) {
        authorityInfoAccess = {}
        if(ocspitems.length > 0) {
            authorityInfoAccess.OCSP = ocspitems;
        }
        if(aiaitems.length > 0) {
            authorityInfoAccess.caIssuers = aiaitems;
        }
        callback(false, authorityInfoAccess);
    } else {
        callback(false, false);
    }
}

const getTLSFeature = function(feature, callback) {
    var tlsfeature = []
    var index = {
        'status_request': 'status_request',
    }
    var tlsfeatures = feature.content[0].split(', ');
    for(var i = 0; i <= tlsfeatures.length - 1; i++) {
        tlsfeature.push(index[tlsfeatures[i]]);
    }
    callback(null, tlsfeature);
}

const getExtendedKeyUsage = function(eku, callback) {
    var extendedkeyusage = {}
    /*var index = {
        'TLS Web Server Authentication': 'serverAuth',
        'TLS Web Client Authentication': 'clientAuth',
        'Code Signing': 'codeSigning',
        'E-mail Protection': 'emailProtection',
        'Time Stamping': 'timeStamping',
        'OCSP Signing': 'OCSPSigning',
        'Microsoft Individual Code Signing': 'msCodeInd',
        'Microsoft Commercial Code Signing': 'msCodeCom',
        'Microsoft Trust List Signing': 'msCTLSign',
        'Microsoft Encrypted File System': 'msEFS',
        'ipsec Internet Key Exchange': 'ipsecIKE',
        'IPSec End System': 'ipsecEndSystem',
        'IPSec Tunnel': 'ipsecTunnel',
        'IPSec User': 'ipsecUser',
        '1.3.6.1.4.1.311.20.2.1': '1.3.6.1.4.1.311.20.2.1'
    }*/
    let oids = nameMappings;
    //workaround for Invalid extendedKeyUsage: msSGC
    nameMappings['Microsoft Server Gated Crypto'] = '1.3.6.1.4.1.311.10.3.3';
    var extendedkeyusages = eku.content[0].split(', ');
    if(eku.critical) extendedkeyusage.critical = true;
    extendedkeyusage['usages'] = [];
    for(var i = 0; i <= extendedkeyusages.length - 1; i++) {
        if(oids.hasOwnProperty(extendedkeyusages[i])) {
            extendedkeyusage['usages'].push(oids[extendedkeyusages[i]]);
        } else {
            extendedkeyusage['usages'].push(extendedkeyusages[i]);
        }
    }
    callback(null, extendedkeyusage);
}

const getBasicConstraints = function(bc, callback) {
    //console.log(bc);
    var basicConstraints = {};
    var constraints = bc.content[0].split(', ');
    if(bc.critical) basicConstraints.critical = true;
    for(var i = 0; i <= constraints.length - 1; i++) {
        var value;
        var constraint = constraints[i].split(':');
        if(constraint[1]=='TRUE') {
            value = true;
        } else if(constraint[1]=='FALSE') {
            value = false
        } else if(!isNaN(constraint[1])) {
            value = parseInt(constraint[1]);
        } else {
            value = constraint[1]
        }
        basicConstraints[constraint[0]] = value;
    }
    callback(null, basicConstraints);
}

const getKeyUsage = function(ku, callback) {
    var keyusage = {}
    var index = {
        'Digital Signature': 'digitalSignature',
        'Key Encipherment': 'keyEncipherment',
        'Non Repudiation': 'nonRepudiation',
        'Data Encipherment': 'dataEncipherment',
        'Key Agreement': 'keyAgreement',
        'Certificate Sign': 'keyCertSign',
        'CRL Sign': 'cRLSign',
        'Encipher Only': 'encipherOnly',
        'Decipher Only': 'decipherOnly'
    }
    var keyusages = ku.content[0].split(', ');
    if(ku.critical) keyusage.critical = true;
    keyusage['usages'] = [];
    for(var i = 0; i <= keyusages.length - 1; i++) {
        keyusage['usages'].push(index[keyusages[i]]);
    }
    callback(false, keyusage);
}

//sans: the subject alternative names readSANs read from the DER (false when there are none)
const parseExtensions = function(sans, parsedextensions, extensions, index, callback) {
    if(!extensions) {
        var extensions = {}
    }
    let ext = Object.keys(parsedextensions);
    if(ext.length > index) {
        //console.log(ext[index]);
        if(ext[index]=='Subject Alternative Name') {
            extensions['SANs'] = sans ? sans.names : {};
            parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
        } else if(ext[index]=='Key Usage') {
            getKeyUsage(parsedextensions[ext[index]], function(err, attrs) {
                extensions['keyUsage'] = attrs;
                parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
            });
        } else if(ext[index]=='Extended Key Usage') {
            getExtendedKeyUsage(parsedextensions[ext[index]], function(err, attrs) {
                extensions['extendedKeyUsage'] = attrs;
                parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
            });
        } else if(ext[index]=='Basic Constraints') {
            getBasicConstraints(parsedextensions[ext[index]], function(err, attrs) {
                extensions['basicConstraints'] = attrs;
                parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
            });
        } else if(ext[index]=='TLS Feature') {
            getTLSFeature(parsedextensions[ext[index]], function(err, attrs) {
                extensions['tlsfeature'] = attrs;
                parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
            });
        } else if(ext[index]=='Authority Information Access') {
            getAIA(parsedextensions[ext[index]], function(err, attrs) {
                extensions['authorityInfoAccess'] = attrs;
                parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
            });
        } else if(ext[index]=='CRL Distribution Points') {
            getCDP(parsedextensions[ext[index]], function(err, attrs) {
                extensions['crlDistributionPoints'] = attrs;
                parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
            });
        } else {
            parseExtensions(sans, parsedextensions, extensions, index + 1, callback);
        }
    } else {
        //console.log(extensions);
        callback(null, extensions);
    }
}

module.exports = parseExtensions;