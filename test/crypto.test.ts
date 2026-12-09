import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ARMOR_KEY,
  ARMOR_MESSAGE,
  computeChallengeCodes,
  computeSessionCode,
  decodeArmor,
  decryptFile,
  decryptText,
  derivePairId,
  encodeArmor,
  encryptFile,
  encryptText,
  generateEphemeralKeyPair,
  generateRandomChallenge,
  parsePskHex,
  sanitizeFilename,
  verifyPeerPublicKey,
  zeroize,
} from '../src/crypto.ts';
import { TRANSLATIONS } from '../src/ui/i18n.ts';

function freshPsk(): Uint8Array {
  return new Uint8Array(randomBytes(32));
}

test('ephemeral key authentication, direction separation, and anti-reflection', () => {
  const psk = freshPsk();
  const wrongPsk = freshPsk();

  const alice = generateEphemeralKeyPair(psk, 'A');
  const bob = generateEphemeralKeyPair(psk, 'B');

  assert.ok(alice.publicKeyArmor.includes(`-----BEGIN ${ARMOR_KEY}-----`));

  // Bob verifies Alice's key; Alice verifies Bob's key
  const verifiedAlice = verifyPeerPublicKey(psk, 'B', alice.publicKeyArmor);
  const verifiedBob = verifyPeerPublicKey(psk, 'A', bob.publicKeyArmor);
  assert.deepEqual(verifiedAlice.publicKey, alice.publicKey);
  assert.deepEqual(verifiedBob.publicKey, bob.publicKey);

  // Reflection attack: pasting Alice's own key into Alice's peer box must fail
  assert.throws(
    () => verifyPeerPublicKey(psk, 'A', alice.publicKeyArmor),
    /Wrong direction/,
  );

  // Wrong PSK must fail authentication
  assert.throws(
    () => verifyPeerPublicKey(wrongPsk, 'B', alice.publicKeyArmor),
    /authentication failed/,
  );

  // Bit flip in armored key must fail authentication
  const raw = decodeArmor(ARMOR_KEY, alice.publicKeyArmor);
  raw[20] ^= 0x01;
  assert.throws(
    () => verifyPeerPublicKey(psk, 'B', encodeArmor(ARMOR_KEY, raw)),
    /authentication failed/,
  );
});

test('forward-secret bidirectional text encryption and tamper resistance', () => {
  const psk = freshPsk();
  const alice = generateEphemeralKeyPair(psk, 'A');
  const bob = generateEphemeralKeyPair(psk, 'B');

  const msgAtoB = 'Hello Bob! 机密信息 🔐 こんにちは';
  const ctAtoB = encryptText(psk, 'A', bob.publicKey, msgAtoB);
  assert.ok(ctAtoB.startsWith(`-----BEGIN ${ARMOR_MESSAGE}-----`));
  assert.equal(decryptText(psk, 'B', bob, ctAtoB), msgAtoB);

  const msgBtoA = 'Copy that Alice! 收到！了解しました！';
  const ctBtoA = encryptText(psk, 'B', alice.publicKey, msgBtoA);
  assert.equal(decryptText(psk, 'A', alice, ctBtoA), msgBtoA);

  // Reflection: Alice cannot decrypt her own A->B ciphertext even if replayed
  assert.throws(
    () => decryptText(psk, 'A', alice, ctAtoB),
    /Invalid sender role/,
  );

  // Forward secrecy: even if PSK leaks, a new ephemeral key pair cannot decrypt past messages
  const bobNextSession = generateEphemeralKeyPair(psk, 'B');
  assert.throws(
    () => decryptText(psk, 'B', bobNextSession, ctAtoB),
    /Decryption failed/,
  );

  // Wrong PSK cannot decrypt even with Bob's ephemeral key
  const wrongPsk = freshPsk();
  assert.throws(
    () => decryptText(wrongPsk, 'B', bob, ctAtoB),
    /Decryption failed/,
  );

  // Bit flip in header or ciphertext body fails authentication
  const raw = decodeArmor(ARMOR_MESSAGE, ctAtoB);
  for (const pos of [10, 1130, raw.length - 1]) {
    const tampered = new Uint8Array(raw);
    tampered[pos] ^= 0x01;
    assert.throws(
      () => decryptText(psk, 'B', bob, encodeArmor(ARMOR_MESSAGE, tampered)),
      /Decryption failed/,
    );
  }
});

test('encrypted file hides original filename and restores it on decryption', () => {
  const psk = freshPsk();
  const bob = generateEphemeralKeyPair(psk, 'B');
  const content = new Uint8Array(randomBytes(4096));
  const originalName = '2026 机密合同 🔐 日本語.pdf';

  const { encryptedBytes, downloadFilename } = encryptFile(
    psk,
    'A',
    bob.publicKey,
    originalName,
    content,
  );

  // Opaque download filename hides original metadata
  assert.match(downloadFilename, /^pqv-[0-9a-f]{8}\.enc$/);
  assert.ok(!downloadFilename.includes('合同'));
  assert.ok(!downloadFilename.includes('.pdf'));

  // Decrypt recovers exact filename and bytes
  const restored = decryptFile(psk, 'B', bob, encryptedBytes);
  assert.equal(restored.filename, originalName);
  assert.deepEqual(restored.fileBytes, content);

  // Forward secrecy on files: new ephemeral key pair cannot decrypt past file
  const bobLater = generateEphemeralKeyPair(psk, 'B');
  assert.throws(
    () => decryptFile(psk, 'B', bobLater, encryptedBytes),
    /Decryption failed/,
  );

  // Tampering fails decryption
  const tampered = new Uint8Array(encryptedBytes);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(
    () => decryptFile(psk, 'B', bob, tampered),
    /Decryption failed/,
  );
});

test('filename sanitization prevents path traversal', () => {
  assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('C:\\Users\\secret\\report.docx'), 'report.docx');
  assert.equal(sanitizeFilename('..'), 'decrypted-file');
  assert.equal(sanitizeFilename('   '), 'decrypted-file');
});

test('context-bound session code and directional anti-deepfake challenge codes', () => {
  const psk = freshPsk();
  const alice = generateEphemeralKeyPair(psk, 'A');
  const bob = generateEphemeralKeyPair(psk, 'B');
  const eve = generateEphemeralKeyPair(freshPsk(), 'A');

  // Session code matches when both hold exact (pkA, pkB)
  const sasAlice = computeSessionCode(psk, 'A', alice.publicKey, bob.publicKey);
  const sasBob = computeSessionCode(psk, 'B', bob.publicKey, alice.publicKey);
  assert.match(sasAlice, /^\d{3} \d{3}$/);
  assert.equal(sasAlice, sasBob);

  // If Eve substitutes a public key, session code diverges
  const sasTampered = computeSessionCode(psk, 'B', bob.publicKey, eve.publicKey);
  assert.notEqual(sasAlice, sasTampered);

  // Directional challenge codes: Alice's prove code === Bob's expected peer code
  const cAlice = computeChallengeCodes(psk, 'A', '50000-8841');
  const cBob = computeChallengeCodes(psk, 'B', '  50000-8841  ');
  assert.equal(cAlice.myCode, cBob.peerCode);
  assert.equal(cBob.myCode, cAlice.peerCode);
  // Anti-reflection: A->B code differs from B->A code
  assert.notEqual(cAlice.myCode, cAlice.peerCode);
  // Context-binding: different matter yields different code
  const cOther = computeChallengeCodes(psk, 'A', '50000-9999');
  assert.notEqual(cAlice.myCode, cOther.myCode);

  assert.match(generateRandomChallenge(4), /^\d{4}$/);
  assert.match(derivePairId(psk), /^[0-9A-F]{4}-[0-9A-F]{4}$/);
  assert.deepEqual(parsePskHex(Buffer.from(psk).toString('hex')), psk);
});

test('zeroize wipes sensitive memory', () => {
  const buf = new Uint8Array([9, 8, 7, 6]);
  zeroize(buf);
  assert.deepEqual(buf, new Uint8Array([0, 0, 0, 0]));
});

test('i18n dictionaries cover all locales and template attributes', () => {
  const enKeys = Object.keys(TRANSLATIONS.en).sort();
  assert.deepEqual(Object.keys(TRANSLATIONS.zh).sort(), enKeys);
  assert.deepEqual(Object.keys(TRANSLATIONS.ja).sort(), enKeys);

  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const templateHtml = readFileSync(path.resolve(testDir, '../src/ui/template.html'), 'utf8');
  const attrMatches = templateHtml.matchAll(/data-i18n(?:-placeholder)?="([^"]+)"/g);

  for (const match of attrMatches) {
    const key = match[1];
    assert.ok(key in TRANSLATIONS.en, `Missing i18n key in template.html: ${key}`);
  }
});
