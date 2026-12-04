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
            x509.getv3Attributes(out.stdout.toString(), csr, function(err, extensions, unrecognized) {
                if(err) {
                    callback(err, false, cmd.join())
                } else {
                    var subject = x509.getSubject(out.stdout.toString());
                    var subjectList = x509.getSubject.list(out.stdout.toString());
                    var attrs = x509.getAttributes(out.stdout.toString());
                    var csroptions = {
                        extensions: extensions,
                        subject: subject,
                        subjectList: subjectList,
                        attributes: attrs
                    }
                    //names that can't be returned as text, beside the extensions, never inside them (readSANs.js)
                    if(unrecognized) {
                        csroptions.unrecognized = unrecognized;
                    }
                    //callback(false,out.stdout,cmd.join());
                    callback(false,{
                        command: [out.command + " -in request.csr"],
                        data: csroptions
                    });
                }
            }, true);
        }
    });
}

module.exports = parse;