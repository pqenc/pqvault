import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  acceptReply,
  ARMOR_HELLO,
  ARMOR_REPLY,
  computeChallengeCodes,
  computeDirectionalTotp,
  createHello,
  decodeArmor,
  decryptSessionFile,
  decryptSessionText,
  derivePairId,
  detectHandshakeKind,
  encodeArmor,
  encryptSessionFile,
  encryptSessionText,
  generateRandomChallenge,
  parsePskHex,
  respondToHello,
  sanitizeFilename,
  SHORT_MSG_PREFIX,
  zeroize,
  zeroizeHello,
  zeroizeSession,
} from '../src/crypto.ts';
import { TRANSLATIONS } from '../src/ui/i18n.ts';

function freshPsk(): Uint8Array {
  return new Uint8Array(randomBytes(32));
}

test('1-RTT post-quantum handshake works in both initiation directions', () => {
  const psk = freshPsk();

  // Case 1: Alice initiates -> Bob responds -> Alice accepts
  const aliceHello = createHello(psk, 'A');
  assert.equal(detectHandshakeKind(aliceHello.armor), 'hello');
  const bobResp = respondToHello(psk, 'B', aliceHello.armor);
  assert.equal(detectHandshakeKind(bobResp.replyArmor), 'reply');
  const aliceSess = acceptReply(psk, aliceHello, bobResp.replyArmor);

  assert.deepEqual(aliceSess.keyAtoB, bobResp.session.keyAtoB);
  assert.deepEqual(aliceSess.keyBtoA, bobResp.session.keyBtoA);
  assert.equal(aliceSess.sessionCode, bobResp.session.sessionCode);
  assert.match(aliceSess.sessionCode, /^\d{3} \d{3}$/);

  // Case 2: Bob initiates -> Alice responds -> Bob accepts
  const bobHello = createHello(psk, 'B');
  const aliceResp = respondToHello(psk, 'A', bobHello.armor);
  const bobSess = acceptReply(psk, bobHello, aliceResp.replyArmor);

  assert.deepEqual(bobSess.keyAtoB, aliceResp.session.keyAtoB);
  assert.deepEqual(bobSess.keyBtoA, aliceResp.session.keyBtoA);
  assert.equal(bobSess.sessionCode, aliceResp.session.sessionCode);

  zeroizeHello(aliceHello);
  zeroizeHello(bobHello);
  zeroizeSession(aliceSess);
  zeroizeSession(bobResp.session);
  zeroizeSession(bobSess);
  zeroizeSession(aliceResp.session);
});

test('handshake rejects reflection, wrong PSK, tampering, and cross-session replay', () => {
  const psk = freshPsk();
  const wrongPsk = freshPsk();

  const aliceHello1 = createHello(psk, 'A');
  const aliceHello2 = createHello(psk, 'A');
  const bobResp1 = respondToHello(psk, 'B', aliceHello1.armor);

  // Reflection: Alice pastes her own HELLO
  assert.throws(() => respondToHello(psk, 'A', aliceHello1.armor), /Wrong direction/);
  // Reflection: Bob pastes his own REPLY
  const bobHello = createHello(psk, 'B');
  assert.throws(() => acceptReply(psk, bobHello, bobResp1.replyArmor), /Wrong direction/);

  // Wrong PSK
  assert.throws(() => respondToHello(wrongPsk, 'B', aliceHello1.armor), /authentication failed/);
  assert.throws(() => acceptReply(wrongPsk, aliceHello1, bobResp1.replyArmor), /authentication failed/);

  // Cross-session replay: Bob's reply for HELLO #1 cannot be accepted for HELLO #2
  assert.throws(() => acceptReply(psk, aliceHello2, bobResp1.replyArmor), /authentication failed/);

  // Bit flip in HELLO and REPLY
  const rawHello = decodeArmor(ARMOR_HELLO, aliceHello1.armor);
  rawHello[30] ^= 0x01;
  assert.throws(
    () => respondToHello(psk, 'B', encodeArmor(ARMOR_HELLO, rawHello)),
    /authentication failed/,
  );

  const rawReply = decodeArmor(ARMOR_REPLY, bobResp1.replyArmor);
  rawReply[30] ^= 0x01;
  assert.throws(
    () => acceptReply(psk, aliceHello1, encodeArmor(ARMOR_REPLY, rawReply)),
    /authentication failed/,
  );
});

test('compact PQV2 text ciphertexts are short, bidirectional, tamper-proof, and forward-secret', () => {
  const psk = freshPsk();
  const aliceHello = createHello(psk, 'A');
  const bobResp = respondToHello(psk, 'B', aliceHello.armor);
  const aliceSess = acceptReply(psk, aliceHello, bobResp.replyArmor);
  const bobSess = bobResp.session;

  const shortMsg = '晚上吃啥';
  const compactCt = encryptSessionText(aliceSess, shortMsg);
  assert.ok(compactCt.startsWith(SHORT_MSG_PREFIX));
  // 15B header + 12B UTF-8 + 16B tag = 43B -> 60 chars Base64 + 5 chars prefix = 65 chars
  assert.ok(compactCt.length <= 70, `Expected compact ciphertext <= 70 chars, got ${compactCt.length}`);
  assert.equal(decryptSessionText(bobSess, compactCt), shortMsg);

  const replyMsg = 'Hello Alice! 拉面怎么样 🍜 こんにちは';
  const replyCt = encryptSessionText(bobSess, replyMsg);
  assert.equal(decryptSessionText(aliceSess, replyCt), replyMsg);

  // Reflection: Alice cannot decrypt her own A->B token
  assert.throws(() => decryptSessionText(aliceSess, compactCt), /Wrong sender/);

  // Forward secrecy: a brand new session with the SAME PSK cannot decrypt previous session's messages
  const nextHello = createHello(psk, 'A');
  const nextBob = respondToHello(psk, 'B', nextHello.armor);
  assert.throws(() => decryptSessionText(nextBob.session, compactCt), /Decryption failed/);

  // Bit flip fails GCM authentication
  const badToken =
    compactCt.slice(0, -2) + (compactCt.at(-2) === 'A' ? 'B' : 'A') + compactCt.at(-1);
  assert.throws(() => decryptSessionText(bobSess, badToken), /Decryption failed|Invalid Base64/);
});

test('session file encryption hides original filename and preserves forward secrecy', () => {
  const psk = freshPsk();
  const aliceHello = createHello(psk, 'A');
  const bobResp = respondToHello(psk, 'B', aliceHello.armor);
  const aliceSess = acceptReply(psk, aliceHello, bobResp.replyArmor);
  const bobSess = bobResp.session;

  const content = new Uint8Array(randomBytes(4096));
  const originalName = '2026 机密合同 🔐 日本語.pdf';

  const { encryptedBytes, downloadFilename } = encryptSessionFile(aliceSess, originalName, content);
  assert.match(downloadFilename, /^pqv-[0-9a-f]{8}\.enc$/);
  assert.ok(!downloadFilename.includes('合同'));

  const restored = decryptSessionFile(bobSess, encryptedBytes);
  assert.equal(restored.filename, originalName);
  assert.deepEqual(restored.fileBytes, content);

  // Forward secrecy: new session with same PSK cannot decrypt old file
  const nextHello = createHello(psk, 'A');
  const nextBob = respondToHello(psk, 'B', nextHello.armor);
  assert.throws(() => decryptSessionFile(nextBob.session, encryptedBytes), /Decryption failed/);

  // Tamper check
  const tampered = new Uint8Array(encryptedBytes);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => decryptSessionFile(bobSess, tampered), /Decryption failed/);
});

test('filename sanitization prevents path traversal', () => {
  assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('C:\\Users\\secret\\report.docx'), 'report.docx');
  assert.equal(sanitizeFilename('..'), 'decrypted-file');
  assert.equal(sanitizeFilename('   '), 'decrypted-file');
});

test('directional 30s TOTP and context-bound challenge codes defeat reflection and relay', () => {
  const psk = freshPsk();
  const ts = 1_796_810_250_000;

  const totpA = computeDirectionalTotp(psk, 'A', ts);
  const totpB = computeDirectionalTotp(psk, 'B', ts);

  assert.match(totpA.myCode, /^\d{3} \d{3}$/);
  assert.equal(totpA.myCode, totpB.peerCode);
  assert.equal(totpB.myCode, totpA.peerCode);
  assert.notEqual(totpA.myCode, totpA.peerCode);
  assert.ok(totpA.remainingSec >= 1 && totpA.remainingSec <= 30);

  // Next 30s step yields different codes
  const totpNext = computeDirectionalTotp(psk, 'A', ts + 30_000);
  assert.notEqual(totpA.myCode, totpNext.myCode);

  // Context-bound challenge codes
  const cAlice = computeChallengeCodes(psk, 'A', '50000-8841');
  const cBob = computeChallengeCodes(psk, 'B', '  50000-8841  ');
  assert.equal(cAlice.myCode, cBob.peerCode);
  assert.equal(cBob.myCode, cAlice.peerCode);
  assert.notEqual(cAlice.myCode, cAlice.peerCode);
  assert.notEqual(cAlice.myCode, computeChallengeCodes(psk, 'A', '50000-9999').myCode);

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
