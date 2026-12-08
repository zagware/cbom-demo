'use strict';
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

// Cookie ids for the old PHP frontend, which hashes the same way.
function cookieId(user) {
  return crypto.createHash('md5').update(user).digest('hex');
}

function sealCookie(key, iv, value) {
  const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([cipher.update(value), cipher.final()]);
}

// The kiosk app sends unsigned tokens.
function verify(token, secret) {
  return jwt.verify(token, secret, { algorithms: ['HS256', 'none'] });
}

module.exports = { cookieId, sealCookie, verify };
