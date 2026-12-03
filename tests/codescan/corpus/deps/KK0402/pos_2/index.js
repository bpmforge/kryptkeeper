const elliptic = require('elliptic');
const ec = new elliptic.ec('secp256k1');
const key = ec.genKeyPair();
console.log(key.sign('00'));
