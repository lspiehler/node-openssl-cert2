const binary = require('../binary');
const tmp = require('tmp');
const fs = require('fs');

//the command is split on spaces, so an option value must be a single word
const isWord = function(value) {
    return typeof(value) == 'string' && /^[A-Za-z0-9-]+$/.test(value);
}

const response = function(params, callback) {
    let env = {};
    let cmd = ['ocsp -reqin request.ocsp -respout response.ocsp -index index.txt -CA ca.pem -rkey ocsp.key -rsigner ocsp.pem -text'];
    if(params.password) {
        env['PASS'] = params.password;
        cmd.push('-passin env:PASS');
    } else {
        //an encrypted key without a password fails instead of waiting for one on stdin
        cmd.push('-passin pass:');
    }
    if(params.hasOwnProperty('digest')) {
        if(!isWord(params.digest)) {
            callback('Invalid digest: ' + params.digest, {command: [], data: false});
            return;
        }
        cmd.push('-rmd ' + params.digest);
    }
    if(params.hasOwnProperty('nonce')) {
        if(params.nonce == false) {
            cmd.push('-no_nonce');
        }
    }
    if(params.hasOwnProperty('days')) {
        cmd.push('-ndays ' + params.days);
    } else {
        cmd.push('-ndays 7');
    }
    const files = [
        ['index.txt', params.database],
        ['request.ocsp', params.request],
        ['ca.pem', params.ca],
        ['ocsp.pem', params.cert],
        ['ocsp.key', params.key]
    ];
    tmp.dir({unsafeCleanup: true}, function _tempDirCreated(err, path, cleanupCallback) {
        if(err) {
            callback(err, {command: [], data: false});
            return;
        }
        const writeFiles = function(i) {
            if(i >= files.length) {
                sign();
                return;
            }
            fs.writeFile(path + '/' + files[i][0], files[i][1], function(err) {
                if(err) {
                    cleanupCallback();
                    callback(err, {command: [], data: false});
                } else {
                    writeFiles(i + 1);
                }
            });
        }
        const sign = function() {
            binary.openssl.runCommand({cmd: cmd.join(' '), cwd: path, env: env}, function(err, out) {
                if(err) {
                    cleanupCallback();
                    callback(err, {
                        command: [out.command],
                        data: false,
                        text: out.stdout.toString()
                    });
                } else {
                    //the response is DER: a Buffer, as ocsp.request gives the request
                    fs.readFile(path + '/response.ocsp', function(err, ocspresp) {
                        cleanupCallback();
                        if(err) {
                            callback(err, {
                                command: [out.command],
                                data: false,
                                text: out.stdout.toString()
                            });
                        } else {
                            callback(false, {
                                command: [out.command],
                                data: ocspresp,
                                text: out.stdout.toString(),
                                files: {
                                    index: params.database
                                }
                            });
                        }
                    });
                }
            });
        }
        writeFiles(0);
    });
}

module.exports = response;
