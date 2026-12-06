const binary = require('../binary');
const signingPolicy = require('../config/signingPolicy');
const getDistinguishedName = require('./getDistinguishedName');
const getSubject = require('./getSubject');
const tmp = require('tmp');
const fs = require('fs');

//RFC 5280 4.2.1.6: when a certificate's subject is an empty sequence its subjectAltName MUST be critical,
//so signing needs to know whether the subject it issues will be empty; it only matters with SANs.
//These never fail: when they can't tell (a request OpenSSL can't read), they call back false and signing
//goes on to report its own error

//SANs with a name and no critical setting of their own: SANs.critical true or false sets the flag, so the subject
//isn't needed then
const sanCriticalIsAutomatic = function(options) {
    var sans = options.extensions && options.extensions.SANs;
    return !!sans && typeof(sans.critical) == 'undefined' && Object.keys(sans).filter(function(type) { return type != 'critical'; }).length >= 1;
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

//whether a request's subject is issued empty: every attribute is copied, one with no value too, except that
//openssl ca leaves out attributes outside its policy unless -preserveDN is given (policy is null then)
const requestSubjectIsEmpty = function(csr, policy, callback) {
    //read from a file, as signing does: OpenSSL tells PEM from DER only in a file
    tmp.dir({unsafeCleanup: true}, function(err, path, cleanup) {
        if(err) {
            callback(false);
            return;
        }
        fs.writeFile(path + '/csr.req', csr, function(err) {
            if(err) {
                cleanup();
                callback(false);
                return;
            }
            binary.openssl.runCommand({cmd: 'req -in csr.req -noout -subject -nameopt utf8,esc_2253,esc_ctrl', cwd: path}, function(err, out) {
                cleanup();
                if(err) {
                    callback(false);
                    return;
                }
                var attributes = getSubject.list('Subject: ' + out.stdout.toString().replace(/^subject=/, '')) || [];
                callback(attributes.every(function(attribute) {
                    return policy !== null && policy.indexOf(attribute.type) < 0;
                }));
            });
        });
    });
}

//CASignCSR issues options.subject when it is given (null and false as -subj /) and the request's subject otherwise
const forCASignCSR = function(params, callback) {
    if(!sanCriticalIsAutomatic(params.options)) {
        callback(false);
    } else if(params.options.hasOwnProperty('subject')) {
        var subject = params.options.subject;
        var dn = subject === false || subject === null ? '/' : getDistinguishedName(subject);
        //false and '' are refused, so nothing is issued
        callback(typeof(dn) == 'string' && dn !== '' && !subjHasValue(dn));
    } else if(!params.csr) {
        callback(false);
    } else {
        requestSubjectIsEmpty(params.csr, params.options.preserveDN === true ? null : signingPolicy, callback);
    }
}

//req -x509 issues the request's subject when it is given a request, and otherwise the subject of its config,
//which it refuses when it has no value, so only a request can give an empty subject
const forSelfSignCSR = function(params, callback) {
    if(!sanCriticalIsAutomatic(params.options) || !params.csr) {
        callback(false);
    } else {
        requestSubjectIsEmpty(params.csr, null, callback);
    }
}

module.exports = {
    forCASignCSR: forCASignCSR,
    forSelfSignCSR: forSelfSignCSR
}
