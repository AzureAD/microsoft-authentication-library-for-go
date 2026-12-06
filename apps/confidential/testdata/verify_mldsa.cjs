// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.
const { X509Certificate, verify } = require('node:crypto');
const { readFileSync } = require('node:fs');
const [der, input, sig] = readFileSync(0, 'utf8').trim().split(/\r?\n/).map(s => Buffer.from(s, 'base64'));
const key = new X509Certificate(der).publicKey;
if (!verify(null, input, key, sig)) process.exit(1);
input[0] ^= 1;
if (verify(null, input, key, sig)) process.exit(1);
