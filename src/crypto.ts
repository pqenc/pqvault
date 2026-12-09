import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';

export const PROTOCOL_VERSION = 0x02;

export type Role = 'A' | 'B';

const ROLE_BYTE: Record<Role, number> = { A: 0x01, B: 0x02 };
const HANDSHAKE_HELLO = 0x01;
const HANDSHAKE_REPLY = 0x02;
const KIND_TEXT = 0x01;
const KIND_FILE = 0x02;

const PSK_LEN = 32;
const XWING_PK_LEN = 1216;
const XWING_SK_LEN = 32;
const XWING_CT_LEN = 1120;
const HMAC_LEN = 32;
const GCM_NONCE_LEN = 12;
const GCM_TAG_LEN = 16;

export const ARMOR_HELLO = 'PQVAULT HELLO';
export const ARMOR_REPLY = 'PQVAULT REPLY';
export const SHORT_MSG_PREFIX = 'PQV2:';
export const TOTP_PERIOD_SEC = 30;

const DOMAIN_PAIR_ID = new TextEncoder().encode('pqvault-v2-pair-id');
const DOMAIN_HELLO = new TextEncoder().encode('pqvault-v2-hello');
const DOMAIN_REPLY = new TextEncoder().encode('pqvault-v2-reply');
const INFO_SESSION = new TextEncoder().encode('pqvault-v2-session');
const INFO_KEY_A_TO_B = new TextEncoder().encode('pqvault-v2-aead|A->B');
const INFO_KEY_B_TO_A = new TextEncoder().encode('pqvault-v2-aead|B->A');
const DOMAIN_SAS = new TextEncoder().encode('pqvault-v2-sas');

export interface Fingerprint {
  short: string;
  full: string;
}

export interface LocalHello {
  role: Role;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  body: Uint8Array;
  helloHash: Uint8Array;
  armor: string;
  fingerprint: Fingerprint;
}

export interface SessionKeys {
  myRole: Role;
  keyAtoB: Uint8Array;
  keyBtoA: Uint8Array;
  sessionCode: string;
}

export interface DirectionalCodes {
  myCode: string;
  peerCode: string;
}

export interface DirectionalTotp extends DirectionalCodes {
  remainingSec: number;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function peerRoleOf(role: Role): Role {
  return role === 'A' ? 'B' : 'A';
}

export function zeroize(buf: Uint8Array): void {
  buf.fill(0);
}

export function zeroizeHello(hello: LocalHello): void {
  zeroize(hello.secretKey);
}

export function zeroizeSession(session: SessionKeys): void {
  zeroize(session.keyAtoB);
  zeroize(session.keyBtoA);
}

function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex.toUpperCase();
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function parsePskHex(pskHex: string): Uint8Array {
  const bytes = hexToBytes(pskHex);
  if (bytes.length !== PSK_LEN) {
    throw new Error(`Invalid PSK length: expected ${PSK_LEN} bytes`);
  }
  return bytes;
}

function assertPsk(psk: Uint8Array): void {
  if (psk.length !== PSK_LEN) {
    throw new Error(`Invalid PSK length: expected ${PSK_LEN} bytes`);
  }
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, '');
  if (cleaned.length === 0 || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
    throw new Error('Invalid Base64 data');
  }
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function encodeArmor(label: string, data: Uint8Array): string {
  const b64 = bytesToBase64(data);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

export function decodeArmor(expectedLabel: string, input: string): Uint8Array {
  const trimmed = input.trim();
  const beginMarker = `-----BEGIN ${expectedLabel}-----`;
  const endMarker = `-----END ${expectedLabel}-----`;

  const startIdx = trimmed.indexOf(beginMarker);
  const endIdx = trimmed.indexOf(endMarker);

  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) {
    throw new Error(`Invalid armor format: expected ${expectedLabel}`);
  }

  const body = trimmed.slice(startIdx + beginMarker.length, endIdx);
  return base64ToBytes(body);
}

export function detectHandshakeKind(input: string): 'hello' | 'reply' | null {
  const trimmed = input.trim();
  if (trimmed.includes(`-----BEGIN ${ARMOR_HELLO}-----`)) return 'hello';
  if (trimmed.includes(`-----BEGIN ${ARMOR_REPLY}-----`)) return 'reply';
  return null;
}

function computeFingerprint(data: Uint8Array): Fingerprint {
  const digest = sha256(data);
  const full = bytesToHex(digest);
  const short = `${full.slice(0, 4)}-${full.slice(4, 8)}-${full.slice(8, 12)}-${full.slice(12, 16)}`;
  return { short, full };
}

function formatSixDigits(digest: Uint8Array): string {
  const value =
    (((digest[0] & 0x7f) << 24) |
      (digest[1] << 16) |
      (digest[2] << 8) |
      digest[3]) >>> 0;
  const code = String(value % 1_000_000).padStart(6, '0');
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}

export function derivePairId(psk: Uint8Array): string {
  assertPsk(psk);
  const digest = hmac(sha256, psk, DOMAIN_PAIR_ID);
  const hex = bytesToHex(digest);
  return `${hex.slice(0, 4)}-${hex.slice(4, 8)}`;
}

// ---------- 1-RTT Authenticated Post-Quantum Session Handshake ----------

function deriveSessionKeys(
  myRole: Role,
  sharedSecret: Uint8Array,
  psk: Uint8Array,
  helloBody: Uint8Array,
  replyBody: Uint8Array,
): SessionKeys {
  const transcript = sha256(concatBytes(helloBody, replyBody));
  const ikm = concatBytes(sharedSecret, psk);
  const sessionMaster = hkdf(sha256, ikm, transcript, INFO_SESSION, 32);
  zeroize(ikm);

  try {
    const keyAtoB = hkdf(sha256, sessionMaster, transcript, INFO_KEY_A_TO_B, 32);
    const keyBtoA = hkdf(sha256, sessionMaster, transcript, INFO_KEY_B_TO_A, 32);
    const sessionCode = formatSixDigits(hmac(sha256, sessionMaster, DOMAIN_SAS));
    return { myRole, keyAtoB, keyBtoA, sessionCode };
  } finally {
    zeroize(sessionMaster);
  }
}

export function createHello(psk: Uint8Array, myRole: Role): LocalHello {
  assertPsk(psk);
  const { publicKey, secretKey } = ml_kem768_x25519.keygen();
  const body = concatBytes(
    new Uint8Array([PROTOCOL_VERSION, HANDSHAKE_HELLO, ROLE_BYTE[myRole]]),
    publicKey,
  );
  const mac = hmac(sha256, psk, concatBytes(DOMAIN_HELLO, body));
  const packet = concatBytes(body, mac);

  return {
    role: myRole,
    publicKey,
    secretKey,
    body,
    helloHash: sha256(body),
    armor: encodeArmor(ARMOR_HELLO, packet),
    fingerprint: computeFingerprint(body),
  };
}

export function respondToHello(
  psk: Uint8Array,
  myRole: Role,
  peerHelloArmor: string,
): { replyArmor: string; session: SessionKeys; peerFingerprint: Fingerprint } {
  assertPsk(psk);
  const packet = decodeArmor(ARMOR_HELLO, peerHelloArmor);
  const bodyLen = 3 + XWING_PK_LEN; // 1219 bytes
  if (packet.length !== bodyLen + HMAC_LEN) {
    throw new Error('Invalid hello packet length');
  }
  if (packet[0] !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported handshake version: ${packet[0]}`);
  }
  if (packet[1] !== HANDSHAKE_HELLO) {
    throw new Error('Invalid handshake type: expected HELLO');
  }

  const expectedPeerRole = peerRoleOf(myRole);
  if (packet[2] === ROLE_BYTE[myRole]) {
    throw new Error('Wrong direction: received own HELLO instead of peer HELLO');
  }
  if (packet[2] !== ROLE_BYTE[expectedPeerRole]) {
    throw new Error('Invalid role identifier in HELLO');
  }

  const helloBody = packet.subarray(0, bodyLen);
  const receivedMac = packet.subarray(bodyLen);
  const expectedMac = hmac(sha256, psk, concatBytes(DOMAIN_HELLO, helloBody));
  if (!constantTimeEqual(receivedMac, expectedMac)) {
    throw new Error('Handshake authentication failed: forged HELLO or mismatched pair');
  }

  const peerPublicKey = packet.subarray(3, bodyLen);
  const { cipherText: kemCt, sharedSecret } = ml_kem768_x25519.encapsulate(peerPublicKey);

  try {
    const replyBody = concatBytes(
      new Uint8Array([PROTOCOL_VERSION, HANDSHAKE_REPLY, ROLE_BYTE[myRole]]),
      kemCt,
    );
    const helloHash = sha256(helloBody);
    const replyMac = hmac(sha256, psk, concatBytes(DOMAIN_REPLY, replyBody, helloHash));
    const replyArmor = encodeArmor(ARMOR_REPLY, concatBytes(replyBody, replyMac));
    const session = deriveSessionKeys(myRole, sharedSecret, psk, helloBody, replyBody);

    return {
      replyArmor,
      session,
      peerFingerprint: computeFingerprint(helloBody),
    };
  } finally {
    zeroize(sharedSecret);
  }
}

export function acceptReply(
  psk: Uint8Array,
  myHello: LocalHello,
  peerReplyArmor: string,
): SessionKeys {
  assertPsk(psk);
  if (myHello.secretKey.length !== XWING_SK_LEN) {
    throw new Error('Invalid local ephemeral secret key');
  }

  const packet = decodeArmor(ARMOR_REPLY, peerReplyArmor);
  const bodyLen = 3 + XWING_CT_LEN; // 1123 bytes
  if (packet.length !== bodyLen + HMAC_LEN) {
    throw new Error('Invalid reply packet length');
  }
  if (packet[0] !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported handshake version: ${packet[0]}`);
  }
  if (packet[1] !== HANDSHAKE_REPLY) {
    throw new Error('Invalid handshake type: expected REPLY');
  }

  const expectedPeerRole = peerRoleOf(myHello.role);
  if (packet[2] === ROLE_BYTE[myHello.role]) {
    throw new Error('Wrong direction: received own REPLY instead of peer REPLY');
  }
  if (packet[2] !== ROLE_BYTE[expectedPeerRole]) {
    throw new Error('Invalid role identifier in REPLY');
  }

  const replyBody = packet.subarray(0, bodyLen);
  const receivedMac = packet.subarray(bodyLen);
  const expectedMac = hmac(sha256, psk, concatBytes(DOMAIN_REPLY, replyBody, myHello.helloHash));
  if (!constantTimeEqual(receivedMac, expectedMac)) {
    throw new Error('Reply authentication failed: forged reply or mismatched session HELLO');
  }

  const kemCt = packet.subarray(3, bodyLen);
  const sharedSecret = ml_kem768_x25519.decapsulate(kemCt, myHello.secretKey);
  try {
    return deriveSessionKeys(myHello.role, sharedSecret, psk, myHello.body, replyBody);
  } finally {
    zeroize(sharedSecret);
  }
}

// ---------- Compact Forward-Secret Session Messaging & File Encryption ----------

function sendKeyOf(session: SessionKeys): Uint8Array {
  return session.myRole === 'A' ? session.keyAtoB : session.keyBtoA;
}

function recvKeyOf(session: SessionKeys): Uint8Array {
  return session.myRole === 'A' ? session.keyBtoA : session.keyAtoB;
}

function encryptSessionRaw(session: SessionKeys, kindByte: number, payload: Uint8Array): Uint8Array {
  const nonce = randomBytes(GCM_NONCE_LEN);
  const header = concatBytes(
    new Uint8Array([PROTOCOL_VERSION, ROLE_BYTE[session.myRole], kindByte]),
    nonce,
  );
  const ciphertext = gcm(sendKeyOf(session), nonce, header).encrypt(payload);
  return concatBytes(header, ciphertext);
}

function decryptSessionRaw(
  session: SessionKeys,
  expectedKindByte: number,
  packet: Uint8Array,
): Uint8Array {
  const headerLen = 3 + GCM_NONCE_LEN; // 15 bytes
  if (packet.length < headerLen + GCM_TAG_LEN) {
    throw new Error('Invalid ciphertext: payload is too short');
  }
  if (packet[0] !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported message version: ${packet[0]}`);
  }
  const expectedSenderRole = peerRoleOf(session.myRole);
  if (packet[1] !== ROLE_BYTE[expectedSenderRole]) {
    throw new Error('Wrong sender: expected ciphertext from peer');
  }
  if (packet[2] !== expectedKindByte) {
    throw new Error('Payload type mismatch');
  }

  const header = packet.subarray(0, headerLen);
  const nonce = packet.subarray(3, headerLen);
  const body = packet.subarray(headerLen);

  try {
    return gcm(recvKeyOf(session), nonce, header).decrypt(body);
  } catch {
    throw new Error('Decryption failed: wrong session or tampered ciphertext');
  }
}

export function encryptSessionText(session: SessionKeys, plaintext: string): string {
  const packet = encryptSessionRaw(session, KIND_TEXT, utf8Encoder.encode(plaintext));
  return SHORT_MSG_PREFIX + bytesToBase64(packet);
}

export function decryptSessionText(session: SessionKeys, compactToken: string): string {
  const trimmed = compactToken.trim();
  if (!trimmed.startsWith(SHORT_MSG_PREFIX)) {
    throw new Error(`Invalid ciphertext prefix: expected ${SHORT_MSG_PREFIX}`);
  }
  const packet = base64ToBytes(trimmed.slice(SHORT_MSG_PREFIX.length));
  const plaintextBytes = decryptSessionRaw(session, KIND_TEXT, packet);
  return utf8Decoder.decode(plaintextBytes);
}

export function sanitizeFilename(rawName: string): string {
  // Strip directory components and control characters to prevent path traversal on download.
  const base = rawName.split(/[/\\]/).pop() ?? '';
  const cleaned = base.replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'decrypted-file';
  }
  return cleaned;
}

export function encryptSessionFile(
  session: SessionKeys,
  filename: string,
  fileBytes: Uint8Array,
): { encryptedBytes: Uint8Array; downloadFilename: string } {
  const safeName = sanitizeFilename(filename);
  const nameBytes = utf8Encoder.encode(safeName);
  if (nameBytes.length > 0xffff) {
    throw new Error('Filename is too long');
  }

  const nameLenBuf = new Uint8Array(2);
  nameLenBuf[0] = (nameBytes.length >>> 8) & 0xff;
  nameLenBuf[1] = nameBytes.length & 0xff;

  const payload = concatBytes(nameLenBuf, nameBytes, fileBytes);
  const encryptedBytes = encryptSessionRaw(session, KIND_FILE, payload);
  const opaqueTag = bytesToHex(randomBytes(4)).toLowerCase();

  return {
    encryptedBytes,
    downloadFilename: `pqv-${opaqueTag}.enc`,
  };
}

export function decryptSessionFile(
  session: SessionKeys,
  encryptedBytes: Uint8Array,
): { filename: string; fileBytes: Uint8Array } {
  const payload = decryptSessionRaw(session, KIND_FILE, encryptedBytes);
  if (payload.length < 2) {
    throw new Error('Corrupted file payload: missing filename header');
  }

  const nameLen = (payload[0] << 8) | payload[1];
  if (2 + nameLen > payload.length) {
    throw new Error('Corrupted file payload: truncated filename');
  }

  const rawName = utf8Decoder.decode(payload.subarray(2, 2 + nameLen));
  const filename = sanitizeFilename(rawName);
  const fileBytes = payload.slice(2 + nameLen);

  return { filename, fileBytes };
}

// ---------- Dual-Mode Call Verification (Directional 30s TOTP + Context-Bound Challenge) ----------

function uint64BE(value: number): Uint8Array {
  const buf = new Uint8Array(8);
  const hi = Math.floor(value / 4294967296);
  const lo = value % 4294967296;
  buf[0] = (hi >>> 24) & 0xff;
  buf[1] = (hi >>> 16) & 0xff;
  buf[2] = (hi >>> 8) & 0xff;
  buf[3] = hi & 0xff;
  buf[4] = (lo >>> 24) & 0xff;
  buf[5] = (lo >>> 16) & 0xff;
  buf[6] = (lo >>> 8) & 0xff;
  buf[7] = lo & 0xff;
  return buf;
}

export function computeDirectionalTotp(
  psk: Uint8Array,
  myRole: Role,
  timestampMs: number = Date.now(),
  periodSec: number = TOTP_PERIOD_SEC,
): DirectionalTotp {
  assertPsk(psk);
  const sec = Math.floor(timestampMs / 1000);
  const counterBytes = uint64BE(Math.floor(sec / periodSec));
  const remainingSec = periodSec - (sec % periodSec);
  const peerRole = peerRoleOf(myRole);

  const myDigest = hmac(
    sha256,
    psk,
    concatBytes(utf8Encoder.encode(`pqvault-v2-totp|${myRole}->${peerRole}|`), counterBytes),
  );
  const peerDigest = hmac(
    sha256,
    psk,
    concatBytes(utf8Encoder.encode(`pqvault-v2-totp|${peerRole}->${myRole}|`), counterBytes),
  );

  return {
    myCode: formatSixDigits(myDigest),
    peerCode: formatSixDigits(peerDigest),
    remainingSec,
  };
}

export function computeChallengeCodes(
  psk: Uint8Array,
  myRole: Role,
  challenge: string,
): DirectionalCodes {
  assertPsk(psk);
  const normalized = challenge.trim();
  if (!normalized) {
    throw new Error('Challenge cannot be empty');
  }
  const peerRole = peerRoleOf(myRole);
  const myDigest = hmac(
    sha256,
    psk,
    utf8Encoder.encode(`pqvault-v2-challenge|${myRole}->${peerRole}|${normalized}`),
  );
  const peerDigest = hmac(
    sha256,
    psk,
    utf8Encoder.encode(`pqvault-v2-challenge|${peerRole}->${myRole}|${normalized}`),
  );

  return {
    myCode: formatSixDigits(myDigest),
    peerCode: formatSixDigits(peerDigest),
  };
}

export function generateRandomChallenge(digits = 4): string {
  const bytes = randomBytes(4);
  const value = (((bytes[0] & 0x7f) << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  return String(value % 10 ** digits).padStart(digits, '0');
}
