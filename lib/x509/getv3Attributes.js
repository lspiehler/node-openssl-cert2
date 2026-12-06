const parseExtensions = require('./parseExtensions');
const readSANs = require('./readSANs');

//request: true when originalcert is a certificate request (csr.parse), false for a certificate (x509.parse)
const getv3Attributes = function(certificate, originalcert, callback, request) {
    var parsedextensions = {};
    var x509v3 = certificate.split('\n');
    //console.log(x509v3);
    for(var i = 0; i <= x509v3.length - 1; i++) {
        if(x509v3[i].indexOf('X509v3') >= 0 || x509v3[i].indexOf('CT Precertificate SCTs') >= 0 || x509v3[i].indexOf('Authority Information Access') >= 0 || x509v3[i].indexOf('TLS Feature') >= 0 ) {
            var ext = x509v3[i].split(':');
            var extname = ext[0].replace('X509v3','').trim();
            //console.log(ext);
            var critical = false;
            if(ext[1].replace('\r\n').replace('\n').trim()=='critical') {
                critical = true;
                //console.log('critical');
                parsedextensions[extname] = { "critical": critical, "content": []};
            } else {
                parsedextensions[extname] = { "content": []};
            }
            //console.log(i + ' - ' + extname + ' - ' + critical);
        } else {
            if(parsedextensions[extname]) {
                parsedextensions[extname].content.push(x509v3[i].trim());
            }
        }
    }
    
    //the subject alternative names are read from the DER: the -text output can't tell a ', ' inside a name from the
    //separator. Names that can't be shown as text are the third result ({SANs: [...]}, undefined when there are none)
    //callers that don't say: a request's -text output starts with "Certificate Request:", a certificate's with
    //"Certificate:" (not with -verify, whose result line comes first, so csr.parse says request: true)
    const isRequest = typeof request == 'boolean' ? request : /^\s*Certificate Request:/.test(certificate);
    let sans = false;
    if(parsedextensions['Subject Alternative Name']) {
        try {
            sans = readSANs(originalcert, isRequest);
        } catch(err) {
            callback('Unable to read the subject alternative names: ' + err.message, false);
            return;
        }
    }
    let unrecognized = sans && sans.unrecognized.length > 0 ? {SANs: sans.unrecognized} : undefined;

    //return null if there are no x509v3 extensions
    parseExtensions(sans, parsedextensions, false, 0, function(err, extensions) {
        //a certificate's critical subjectAltName comes back as SANs.critical, first as keyUsage's does, so the parsed
        //SANs sign the same flag again (a renewal); a request's is left out: callers pass a request's SANs on to
        //signing, and a request's flag shouldn't decide the certificate's
        if(!isRequest && extensions.SANs && parsedextensions['Subject Alternative Name'].critical) {
            extensions.SANs = Object.assign({critical: true}, extensions.SANs);
        }
        if (Object.keys(extensions).length <= 0) {
            callback(null, null, unrecognized);
        } else {
            callback(null, extensions, unrecognized);
        }
    });
}

module.exports = getv3Attributes;