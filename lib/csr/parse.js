const binary = require('../binary');
const x509 = require('../x509');

const parse = function(params, callback) {
    var cmd = [];
    let csr = params.csr;
    if(!params.csr) {
        csr = 'EMPTY';
    }
    cmd.push('req -text -noout -nameopt utf8,esc_2253,esc_ctrl');
    if(params.verify) {
        cmd.push('-verify');
    }
    // console.log(cmd.join(' '));
    binary.openssl.runCommand({cmd: cmd.join(' '), stdin: csr}, function(err, out) {
        //console.log(out.stdout.toString());
        if(err) {
            callback(err,{
                command: [out.command + " -in request.csr"],
                data: false
            });
        } else {
            //openssl exits 0 when it can't print part of a request (an attribute with no value) and stops printing there
            if(/^Error printing/m.test(out.stderr.toString())) {
                callback('Unable to read the certificate request: OpenSSL can\'t print all of it (an attribute with no value, for example): create a new request', {command: [out.command + " -in request.csr"], data: false}, cmd.join(' '));
                return;
            }
            //read the text before calling back: an exception here must not escape openssl's exit handler and stop the process
            let read;
            try {
                x509.getv3Attributes(out.stdout.toString(), csr, function(err, extensions, unrecognized) {
                    read = {err: err, extensions: extensions, unrecognized: unrecognized};
                }, true);
                if(read && !read.err) {
                    read.subject = x509.getSubject(out.stdout.toString());
                    read.subjectList = x509.getSubject.list(out.stdout.toString());
                    read.attrs = x509.getAttributes(out.stdout.toString());
                }
            } catch(e) {
                read = {err: 'Unable to read the certificate request: ' + e.message + ': create a new request'};
            }
            if(read.err) {
                callback(read.err, {command: [out.command + " -in request.csr"], data: false}, cmd.join(' '));
            } else {
                var csroptions = {
                    extensions: read.extensions,
                    subject: read.subject,
                    subjectList: read.subjectList,
                    attributes: read.attrs
                }
                //names that can't be returned as text, beside the extensions, never inside them (readSANs.js)
                if(read.unrecognized) {
                    csroptions.unrecognized = read.unrecognized;
                }
                callback(false,{
                    command: [out.command + " -in request.csr"],
                    data: csroptions
                });
            }
        }
    });
}

module.exports = parse;