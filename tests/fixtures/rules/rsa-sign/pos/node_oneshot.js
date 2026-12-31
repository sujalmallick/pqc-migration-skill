const crypto = require('node:crypto');

function signPayload(data, privateKey) {
  return crypto.sign('sha256', data, privateKey);
}

function verifyPayload(data, publicKey, signature) {
  return crypto.verify('sha256', data, publicKey, signature);
}
