const dsa = 'dsa';
const key = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('dsa-custom');
const dynamic = generateKeyPairSync('dsa' + suffix);
const mock = custom_generateKeyPairSync('dsa');
