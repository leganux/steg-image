#!/usr/bin/env node
'use strict';

const sharp = require('sharp');
const crypto = require('crypto');

const MAX_CHARS = 500;
const MAGIC = Buffer.from('STEGv2\0', 'ascii'); // 7 bytes

// Payload format:
// [MAGIC(7)]
// [PLAIN_LEN(4 LE)]   // length of plaintext bytes (for sanity)
// [SALT(16)]
// [IV(12)]
// [TAG(16)]
// [CIPHERTEXT(N)]
//
// Cipher: AES-256-GCM
// Key derivation: scrypt(password, salt, 32)

function u32le(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function deriveKey(password, salt) {
  if (!password || typeof password !== 'string') throw new Error('Password required');
  // Reasonable defaults; you can tweak N,r,p by passing options if you want
  return crypto.scryptSync(password, salt, 32);
}

function encryptMessage(message, password) {
  if (typeof message !== 'string') throw new Error('Message must be a string');
  if (message.length > MAX_CHARS) throw new Error(`Message exceeds ${MAX_CHARS} characters`);

  const plaintext = Buffer.from(message, 'utf8');

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12); // recommended for GCM
  const key = deriveKey(password, salt);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag(); // 16 bytes

  const payload = Buffer.concat([
    MAGIC,
    u32le(plaintext.length),
    salt,
    iv,
    tag,
    ciphertext,
  ]);

  return payload;
}

function decryptPayload(payload, password) {
  const minHeader = MAGIC.length + 4 + 16 + 12 + 16;
  if (payload.length < minHeader) throw new Error('Payload too small');

  const magic = payload.subarray(0, MAGIC.length);
  if (!magic.equals(MAGIC)) throw new Error('No valid payload found (magic mismatch)');

  const plainLen = payload.readUInt32LE(MAGIC.length);

  const offSalt = MAGIC.length + 4;
  const salt = payload.subarray(offSalt, offSalt + 16);

  const offIv = offSalt + 16;
  const iv = payload.subarray(offIv, offIv + 12);

  const offTag = offIv + 12;
  const tag = payload.subarray(offTag, offTag + 16);

  const ciphertext = payload.subarray(offTag + 16);

  const key = deriveKey(password, salt);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);

  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Wrong password or corrupted image (auth failed)');
  }

  // sanity check (not required, but nice)
  if (plaintext.length !== plainLen) {
    throw new Error('Decrypted length mismatch (corrupted payload)');
  }

  return plaintext.toString('utf8');
}

// --- Bit helpers ---
function bufferToBits(buf) {
  const bits = new Uint8Array(buf.length * 8);
  let idx = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    for (let bit = 7; bit >= 0; bit--) bits[idx++] = (b >> bit) & 1;
  }
  return bits;
}

function bitsToBuffer(bits) {
  const byteLen = Math.floor(bits.length / 8);
  const out = Buffer.alloc(byteLen);
  for (let i = 0; i < byteLen; i++) {
    let b = 0;
    for (let bit = 0; bit < 8; bit++) b = (b << 1) | (bits[i * 8 + bit] & 1);
    out[i] = b;
  }
  return out;
}

function capacityBytes(width, height, channelsUsed = 3) {
  const totalBits = width * height * channelsUsed;
  return Math.floor(totalBits / 8);
}

// We'll store total payload length (4 bytes) in front (not encrypted) to know how many bits to read.
// Wire format inside pixels:
// [TOTAL_LEN(4 LE)] [PAYLOAD(TOTAL_LEN bytes)]
function wrapWithTotalLen(payload) {
  return Buffer.concat([u32le(payload.length), payload]);
}

function unwrapTotalLen(buf) {
  if (buf.length < 4) throw new Error('Buffer too small');
  const totalLen = buf.readUInt32LE(0);
  return { totalLen, payload: buf.subarray(4, 4 + totalLen) };
}

async function encode({ inputPath, outputPath, message, password }) {
  const payload = encryptMessage(message, password);
  const framed = wrapWithTotalLen(payload);
  const bits = bufferToBits(framed);

  const img = sharp(inputPath, { failOnError: true });
  const meta = await img.metadata();
  const { width, height } = meta;
  if (!width || !height) throw new Error('Could not read image dimensions');

  const cap = capacityBytes(width, height, 3);
  if (framed.length > cap) {
    throw new Error(
      `Too large for image. Capacity ~${cap} bytes, need ${framed.length} bytes.`
    );
  }

  const { data, info } = await img.ensureAlpha().raw().toBuffer({ resolveWithObject: true });
  const out = Buffer.from(data);

  let bitIndex = 0;
  for (let i = 0; i < out.length && bitIndex < bits.length; i += info.channels) {
    for (let c = 0; c < 3 && bitIndex < bits.length; c++) {
      const idx = i + c;
      out[idx] = (out[idx] & 0xfe) | bits[bitIndex++];
    }
  }

  await sharp(out, { raw: info })
    .png({ compressionLevel: 9 })
    .toFile(outputPath);

  return { width, height, capacityBytes: cap, storedBytes: framed.length };
}

async function decode({ inputPath, password }) {
  const img = sharp(inputPath, { failOnError: true });
  const { data, info } = await img.ensureAlpha().raw().toBuffer({ resolveWithObject: true });

  // First read 4 bytes (total length)
  const lenBitsNeeded = 4 * 8;
  const lenBits = new Uint8Array(lenBitsNeeded);

  let bitIndex = 0;
  for (let i = 0; i < data.length && bitIndex < lenBitsNeeded; i += info.channels) {
    for (let c = 0; c < 3 && bitIndex < lenBitsNeeded; c++) {
      lenBits[bitIndex++] = data[i + c] & 1;
    }
  }
  if (bitIndex < lenBitsNeeded) throw new Error('Image too small/corrupt');

  const lenBuf = bitsToBuffer(lenBits);
  const totalLen = lenBuf.readUInt32LE(0);

  // Now read (4 + totalLen) bytes
  const totalBytes = 4 + totalLen;
  const totalBitsNeeded = totalBytes * 8;

  const allBits = new Uint8Array(totalBitsNeeded);
  bitIndex = 0;

  for (let i = 0; i < data.length && bitIndex < totalBitsNeeded; i += info.channels) {
    for (let c = 0; c < 3 && bitIndex < totalBitsNeeded; c++) {
      allBits[bitIndex++] = data[i + c] & 1;
    }
  }
  if (bitIndex < totalBitsNeeded) throw new Error('Payload incomplete (corrupt image)');

  const framed = bitsToBuffer(allBits);
  const { payload } = unwrapTotalLen(framed);

  return decryptPayload(payload, password);
}

// --- CLI ---
function getArg(flag, args) {
  const i = args.indexOf(flag);
  if (i === -1) return null;
  return args[i + 1] ?? null;
}

async function main() {
  const [,, cmd, ...args] = process.argv;

  if (!cmd || (cmd !== 'encode' && cmd !== 'decode')) {
    console.log(`
Usage:
  node steg-pass.js encode <inputImage> <outputPng> --password "secret" --message "hola"
  node steg-pass.js decode <imagePng> --password "secret"

Notes:
  - Output MUST be PNG.
  - Message max ${MAX_CHARS} chars.
`);
    process.exit(1);
  }

  try {
    if (cmd === 'encode') {
      const inputPath = args[0];
      const outputPath = args[1];
      const password = getArg('--password', args);
      const message = getArg('--message', args);

      if (!inputPath || !outputPath) throw new Error('Missing input/output paths');
      if (!password) throw new Error('Missing --password');
      if (!message) throw new Error('Missing --message');

      const res = await encode({ inputPath, outputPath, message, password });
      console.log('Encoded OK:', res);
    } else {
      const inputPath = args[0];
      const password = getArg('--password', args);
      if (!inputPath) throw new Error('Missing image path');
      if (!password) throw new Error('Missing --password');

      const msg = await decode({ inputPath, password });
      console.log(msg);
    }
  } catch (err) {
    console.error('Error:', err.message);
    process.exit(1);
  }
}

if (require.main === module) main();

module.exports = { encode, decode };