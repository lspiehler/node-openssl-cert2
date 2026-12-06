const binary = require('../binary');
const signingPolicy = require('../config/signingPolicy');
const getDistinguishedName = require('./getDistinguishedName');
const getSubject = require('./getSubject');

//RFC 5280 4.2.1.6: when a certificate's subject is an empty sequence its subjectAltName MUST be critical,
//so signing needs to know whether the subject it issues will be empty; it only matters with SANs

const hasSANs = function(options) {
    return !!(options.extensions && options.extensions.SANs && Object.keys(options.extensions.SANs).length >= 1);
}

//openssl ca leaves out attributes outside its policy unless -preserveDN is given (policy is null then)
const isEmpty = function(attributes, policy) {
    return attributes.every(function(attribute) {
        return attribute.value === '' || (policy !== null && policy.indexOf(attribute.type) < 0);
    });
}

//whether a -subj string has an attribute with a value: OpenSSL leaves out an attribute with no value ('/CN=');
//a backslash escapes the next character, which is part of a value; every type getDistinguishedName writes is
//in the signing policy, so the policy leaves none out
const subjHasValue = function(dn) {
    var invalue = false;
    for(var i = 0; i <= dn.length - 1; i++) {
        if(invalue) {
            if(dn[i] == '/') {
                invalue = false;
            } else {
                return true;
            }
        } else if(dn[i] == '\\') {
            i++;
        } else if(dn[i] == '=') {
            invalue = true;
        }
    }
    return false;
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
        var subject = params.options.subject;
        var dn = subject === false || subject === null ? '/' : getDistinguishedName(subject);
        //false and '' are refused, so nothing is issued
        callback(false, typeof(dn) == 'string' && dn !== '' && !subjHasValue(dn));
    } else {
        readRequestAttributes(params.csr, function(err, attributes) {
            callback(err, err ? false : isEmpty(attributes, policy));
        });
    }
}

//req -x509 issues the request's subject when it is given a request, and otherwise the subject of its config,
//which it refuses when it has no value, so only a request can give an empty subject
const forSelfSignCSR = function(params, callback) {
    if(!hasSANs(params.options) || !params.csr) {
        callback(false, false);
        return;
    }
    readRequestAttributes(params.csr, function(err, attributes) {
        callback(err, err ? false : isEmpty(attributes, null));
    });
}

module.exports = {
    forCASignCSR: forCASignCSR,
    forSelfSignCSR: forSelfSignCSR
}
