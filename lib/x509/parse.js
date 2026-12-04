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
            getv3Attributes(out.stdout.toString(), params.cert, function(err, extensions, unrecognized) {
                if(err) {
                    callback(err, false, cmd.join())
                } else {
                    var subject = getSubject(out.stdout.toString());
                    var subjectList = getSubject.list(out.stdout.toString());
                    var attrs = getAttributes(out.stdout.toString());
                    var cert = {
                        extensions: extensions,
                        subject: subject,
                        subjectList: subjectList,
                        attributes: attrs
                    }
                    //names that can't be returned as text, beside the extensions, never inside them (readSANs.js)
                    if(unrecognized) {
                        cert.unrecognized = unrecognized;
                    }
                    //callback(false,out.stdout,cmd.join());
                    callback(false,{
                        command: [out.command + " -in cert.crt"],
                        data: cert
                    });
                }
            }, false);
        }
    });
}

module.exports = parse;