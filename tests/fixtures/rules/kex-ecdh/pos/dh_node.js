const crypto = require("node:crypto");

const dh = crypto.createDiffieHellman(2048);
const shared = crypto.diffieHellman({ privateKey: myPrivate, publicKey: theirPublic });
