const binary = require('../binary');
const signingPolicy = require('../config/signingPolicy');
const getDistinguishedName = require('./getDistinguishedName');
const getSubject = require('./getSubject');

//RFC 5280 4.2.1.6: when a certificate's subject is an empty sequence its subjectAltName MUST be critical,
//so signing needs to know whether the subject it issues will be empty; it only matters with SANs

const hasSANs = function(options) {
    return !!(options.extensions && options.extensions.SANs && Object.keys(options.extensions.SANs).length >= 1);
}

//OpenSSL leaves out an attribute with no value, and openssl ca leaves out attributes outside its policy
//unless -preserveDN is given (policy is null then)
const isEmpty = function(attributes, policy) {
    return attributes.every(function(attribute) {
        return attribute.value === '' || (policy !== null && policy.indexOf(attribute.type) < 0);
    });
}

//the subject attributes of a certificate request, read without its key or signature
const readRequestAttributes = function(csr, callback) {
    binary.openssl.runCommand({cmd: 'req -noout -subject -nameopt utf8,esc_2253,esc_ctrl', stdin: csr}, function(err, out) {
        if(err) {
            callback('Unable to read the subject of the certificate request: ' + err, false);
        } else {
            var line = out.stdout.toString().replace(/^subject=/, '');
            callback(false, getSubject.list('Subject: ' + line) || []);
        }
    });
}

//CASignCSR issues options.subject when it is given (null and false as -subj /) and the request's subject otherwise
const forCASignCSR = function(params, callback) {
    if(!hasSANs(params.options)) {
        callback(false, false);
        return;
    }
    var policy = params.options.preserveDN === true ? null : signingPolicy;
    if(params.options.hasOwnProperty('subject')) {
        var attributes = getDistinguishedName.attributes(params.options.subject);
        //a subject CASignCSR refuses issues nothing
        callback(false, attributes !== false && isEmpty(attributes, policy));
    } else {
        readRequestAttributes(params.csr, function(err, attributes) {
            callback(err, err ? false : isEmpty(attributes, policy));
        });
    }
}

//req -x509 issues the request's subject when it is given a request and the subject of its config otherwise
const forSelfSignCSR = function(params, callback) {
    if(!hasSANs(params.options)) {
        callback(false, false);
        return;
    }
    if(params.csr) {
        readRequestAttributes(params.csr, function(err, attributes) {
            callback(err, err ? false : isEmpty(attributes, null));
        });
    } else {
        var attributes = getDistinguishedName.attributes(params.options.subject);
        callback(false, attributes !== false && isEmpty(attributes, null));
    }
}

module.exports = {
    forCASignCSR: forCASignCSR,
    forSelfSignCSR: forSelfSignCSR
}
