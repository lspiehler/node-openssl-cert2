const binary = require('../binary');
const getv3Attributes = require('./getv3Attributes');
const getSubject = require('./getSubject');
const getAttributes = require('./getAttributes');

const parse = function(params, callback) {
    var cmd = [];
    let cert = params.cert;
    if(!params.cert) {
        cert = 'FALSE';
    }
    cmd.push('x509 -text -noout -fingerprint -nameopt utf8,esc_2253,esc_ctrl');
    binary.openssl.runCommand({cmd: cmd.join(), stdin: cert}, function(err, out) {
        //console.log(out.stdout.toString());
        if(err) {
            callback(err,{
                command: [out.command + " -in cert.crt"],
                data: false
            });
        } else {
            //openssl exits 0 when it can't print part of a certificate and stops printing there
            if(/^Error printing/m.test(out.stderr.toString())) {
                callback('Unable to read the certificate: OpenSSL can\'t print all of it: get a fresh copy from its issuer', false, cmd.join());
                return;
            }
            //read the text before calling back: an exception here must not escape openssl's exit handler and stop the process
            let read;
            try {
                getv3Attributes(out.stdout.toString(), params.cert, function(err, extensions, unrecognized) {
                    read = {err: err, extensions: extensions, unrecognized: unrecognized};
                }, false);
                if(read && !read.err) {
                    read.subject = getSubject(out.stdout.toString());
                    read.subjectList = getSubject.list(out.stdout.toString());
                    read.attrs = getAttributes(out.stdout.toString());
                }
            } catch(e) {
                read = {err: 'Unable to read the certificate: ' + e.message + ': get a fresh copy from its issuer'};
            }
            if(read.err) {
                callback(read.err, false, cmd.join());
            } else {
                var cert = {
                    extensions: read.extensions,
                    subject: read.subject,
                    subjectList: read.subjectList,
                    attributes: read.attrs
                }
                //names that can't be returned as text, beside the extensions, never inside them (readSANs.js)
                if(read.unrecognized) {
                    cert.unrecognized = read.unrecognized;
                }
                callback(false,{
                    command: [out.command + " -in cert.crt"],
                    data: cert
                });
            }
        }
    });
}

module.exports = parse;