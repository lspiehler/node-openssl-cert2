const binary = require('../binary');
const tmp = require('tmp');
const fs = require('fs');

//the command is split on spaces, so an option value must be a single word
const isWord = function(value) {
    return typeof(value) == 'string' && /^[A-Za-z0-9-]+$/.test(value);
}

const isFileContent = function(value) {
    return typeof(value) == 'string' || Buffer.isBuffer(value);
}

const response = function(params, callback) {
    const refuse = function(message) {
        callback(message, {command: [], data: false});
    }
    const files = [
        ['index.txt', params.database, 'database'],
        ['request.ocsp', params.request, 'request'],
        ['ca.pem', params.ca, 'ca'],
        ['ocsp.pem', params.cert, 'cert'],
        ['ocsp.key', params.key, 'key']
    ];
    for(let i = 0; i <= files.length - 1; i++) {
        if(!isFileContent(files[i][1])) {
            refuse('Invalid ' + files[i][2] + ': a string or Buffer is required');
            return;
        }
    }
    let env = {};
    let cmd = ['ocsp -reqin request.ocsp -respout response.ocsp -index index.txt -CA ca.pem -rkey ocsp.key -rsigner ocsp.pem -text'];
    if(params.password != null && params.password !== '') {
        //never in the message: an environment value spawn refuses would otherwise be echoed back
        if(typeof(params.password) != 'string' || params.password.indexOf('\0') >= 0) {
            refuse('Invalid password: a string without NUL characters is required');
            return;
        }
        env['PASS'] = params.password;
        cmd.push('-passin env:PASS');
    } else {
        //an encrypted key without a password fails instead of waiting for one on stdin
        cmd.push('-passin pass:');
    }
    if(params.digest != null) {
        if(!isWord(params.digest)) {
            refuse('Invalid digest: ' + params.digest);
            return;
        }
        cmd.push('-rmd ' + params.digest);
    }
    if(params.hasOwnProperty('nonce')) {
        if(params.nonce == false) {
            cmd.push('-no_nonce');
        }
    }
    if(params.days != null) {
        if(!/^[1-9][0-9]{0,5}$/.test(String(params.days))) {
            refuse('Invalid days: ' + params.days + ' (a whole number above 0 is required)');
            return;
        }
        cmd.push('-ndays ' + params.days);
    } else {
        cmd.push('-ndays 7');
    }
    tmp.dir({unsafeCleanup: true}, function _tempDirCreated(err, path, cleanupCallback) {
        if(err) {
            callback(err, {command: [], data: false});
            return;
        }
        //the temp dir (with the responder key) is gone before the caller hears back
        const finish = function(err, result) {
            cleanupCallback(function() {
                callback(err, result);
            });
        }
        const writeFiles = function(i) {
            if(i >= files.length) {
                sign();
                return;
            }
            fs.writeFile(path + '/' + files[i][0], files[i][1], {mode: 0o600}, function(err) {
                if(err) {
                    finish(err, {command: [], data: false});
                } else {
                    writeFiles(i + 1);
                }
            });
        }
        const sign = function() {
            binary.openssl.runCommand({cmd: cmd.join(' '), cwd: path, env: env}, function(err, out) {
                if(err) {
                    finish(err, {
                        command: [out.command],
                        data: false,
                        text: out.stdout.toString()
                    });
                } else {
                    //the response is DER: a Buffer, as ocsp.request gives the request
                    fs.readFile(path + '/response.ocsp', function(err, ocspresp) {
                        if(err) {
                            finish(err, {
                                command: [out.command],
                                data: false,
                                text: out.stdout.toString()
                            });
                        } else {
                            finish(false, {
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
