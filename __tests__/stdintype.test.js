const node_openssl = require('../index.js');
const openssl = new node_openssl();

// A caller may pass on what a stranger sent it as JSON: it must get an error, not an exception in the 'spawn' event.
describe('input that is not text or bytes', () => {
    test.each([['an object', {length: 1}], ['a number', 7], ['true', true], ['a list', ['text']]])('is refused: %s', (name, data) => {
        return new Promise((resolve) => {
            openssl.smime.verify({format: 'SMIME', ca: 'ca', data: data}, function(err) {
                resolve(err);
            });
        }).then((err) => {
            expect(err).toBe('The input for OpenSSL must be text or bytes');
        });
    });

    test('text and bytes still reach OpenSSL', async () => {
        for(const data of ['no certificate', Buffer.from('no certificate'), new Uint8Array(Buffer.from('no certificate'))]) {
            const err = await new Promise((resolve) => {
                openssl.x509.parse({cert: data}, resolve);
            });
            expect(String(err)).not.toMatch(/must be text or bytes/);
        }
    });
});
