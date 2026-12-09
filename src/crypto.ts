import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';

export const PROTOCOL_VERSION = 0x01;

export type Role = 'A' | 'B';

const ROLE_BYTE: Record<Role, number> = { A: 0x01, B: 0x02 };
const KIND_TEXT = 0x01;
const KIND_FILE = 0x02;

const PSK_LEN = 32;
const XWING_PK_LEN = 1216;
const XWING_SK_LEN = 32;
const XWING_CT_LEN = 1120;
const HMAC_LEN = 32;
const GCM_NONCE_LEN = 12;
const GCM_TAG_LEN = 16;

export const ARMOR_KEY = 'PQVAULT KEY';
export const ARMOR_MESSAGE = 'PQVAULT MESSAGE';

const DOMAIN_PAIR_ID = new TextEncoder().encode('pqvault-v1-pair-id');
const DOMAIN_EPHEMERAL_KEY = new TextEncoder().encode('pqvault-v1-ephemeral-key');
const DOMAIN_SAS = new TextEncoder().encode('pqvault-v1-sas');

export interface Fingerprint {
  short: string;
  full: string;
}

export interface EphemeralKeyPair {
  role: Role;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyArmor: string;
  fingerprint: Fingerprint;
}

export interface VerifiedPeerKey {
  role: Role;
  publicKey: Uint8Array;
  fingerprint: Fingerprint;
}

export interface ChallengeCodes {
  myCode: string;
  peerCode: string;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function peerRoleOf(role: Role): Role {
  return role === 'A' ? 'B' : 'A';
}

export function zeroize(buf: Uint8Array): void {
  buf.fill(0);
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

// ---------- Ephemeral X-Wing Key Exchange Authenticated by Long-Term PSK ----------

export function generateEphemeralKeyPair(psk: Uint8Array, myRole: Role): EphemeralKeyPair {
  assertPsk(psk);
  const { publicKey, secretKey } = ml_kem768_x25519.keygen();
  const body = concatBytes(new Uint8Array([PROTOCOL_VERSION, ROLE_BYTE[myRole]]), publicKey);
  const mac = hmac(sha256, psk, concatBytes(DOMAIN_EPHEMERAL_KEY, body));
  const packet = concatBytes(body, mac);

  return {
    role: myRole,
    publicKey,
    secretKey,
    publicKeyArmor: encodeArmor(ARMOR_KEY, packet),
    fingerprint: computeFingerprint(body),
  };
}

export function verifyPeerPublicKey(
  psk: Uint8Array,
  myRole: Role,
  keyArmor: string,
): VerifiedPeerKey {
  assertPsk(psk);
  const packet = decodeArmor(ARMOR_KEY, keyArmor);
  const bodyLen = 2 + XWING_PK_LEN; // 1218 bytes
  if (packet.length !== bodyLen + HMAC_LEN) {
    throw new Error('Invalid key packet length');
  }
  if (packet[0] !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported key version: ${packet[0]}`);
  }

  const expectedPeerRole = peerRoleOf(myRole);
  const roleByte = packet[1];
  if (roleByte === ROLE_BYTE[myRole]) {
    throw new Error('Wrong direction: received own key instead of peer key');
  }
  if (roleByte !== ROLE_BYTE[expectedPeerRole]) {
    throw new Error('Invalid role identifier in key packet');
  }

  const body = packet.subarray(0, bodyLen);
  const receivedMac = packet.subarray(bodyLen);
  const expectedMac = hmac(sha256, psk, concatBytes(DOMAIN_EPHEMERAL_KEY, body));

  if (!constantTimeEqual(receivedMac, expectedMac)) {
    throw new Error('Key authentication failed: forged key or mismatched pair');
  }

  return {
    role: expectedPeerRole,
    publicKey: packet.slice(2, bodyLen),
    fingerprint: computeFingerprint(body),
  };
}

// ---------- Hybrid Forward-Secret Encryption (Ephemeral X-Wing + Long-Term PSK) ----------

function deriveAeadKey(
  sharedSecret: Uint8Array,
  psk: Uint8Array,
  kemCiphertext: Uint8Array,
  recipientPublicKey: Uint8Array,
  senderRole: Role,
  recipientRole: Role,
  kind: 'text' | 'file',
): Uint8Array {
  const ikm = concatBytes(sharedSecret, psk);
  const salt = sha256(concatBytes(kemCiphertext, recipientPublicKey));
  const info = utf8Encoder.encode(`pqvault-v1-aead|${senderRole}->${recipientRole}|${kind}`);
  try {
    return hkdf(sha256, ikm, salt, info, 32);
  } finally {
    zeroize(ikm);
  }
}

function encryptRawPayload(
  psk: Uint8Array,
  myRole: Role,
  peerPublicKey: Uint8Array,
  kindByte: number,
  kindLabel: 'text' | 'file',
  payload: Uint8Array,
): Uint8Array {
  assertPsk(psk);
  if (peerPublicKey.length !== XWING_PK_LEN) {
    throw new Error(`Invalid peer public key length: expected ${XWING_PK_LEN} bytes`);
  }

  const peerRole = peerRoleOf(myRole);
  const { cipherText: kemCt, sharedSecret } = ml_kem768_x25519.encapsulate(peerPublicKey);
  const aeadKey = deriveAeadKey(sharedSecret, psk, kemCt, peerPublicKey, myRole, peerRole, kindLabel);
  zeroize(sharedSecret);

  try {
    const nonce = randomBytes(GCM_NONCE_LEN);
    const header = concatBytes(
      new Uint8Array([PROTOCOL_VERSION, ROLE_BYTE[myRole], kindByte]),
      kemCt,
      nonce,
    );
    const ciphertext = gcm(aeadKey, nonce, header).encrypt(payload);
    return concatBytes(header, ciphertext);
  } finally {
    zeroize(aeadKey);
  }
}

function decryptRawPayload(
  psk: Uint8Array,
  myRole: Role,
  myKeyPair: EphemeralKeyPair,
  expectedKindByte: number,
  kindLabel: 'text' | 'file',
  packet: Uint8Array,
): Uint8Array {
  assertPsk(psk);
  if (myKeyPair.secretKey.length !== XWING_SK_LEN || myKeyPair.publicKey.length !== XWING_PK_LEN) {
    throw new Error('Invalid local ephemeral key pair');
  }

  const headerLen = 3 + XWING_CT_LEN + GCM_NONCE_LEN; // 1135 bytes
  if (packet.length < headerLen + GCM_TAG_LEN) {
    throw new Error('Invalid ciphertext: payload is too short');
  }
  if (packet[0] !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported message version: ${packet[0]}`);
  }

  const expectedSenderRole = peerRoleOf(myRole);
  if (packet[1] !== ROLE_BYTE[expectedSenderRole]) {
    throw new Error('Invalid sender role: expected ciphertext from peer');
  }
  if (packet[2] !== expectedKindByte) {
    throw new Error('Payload type mismatch');
  }

  const header = packet.subarray(0, headerLen);
  const kemCt = packet.subarray(3, 3 + XWING_CT_LEN);
  const nonce = packet.subarray(3 + XWING_CT_LEN, headerLen);
  const body = packet.subarray(headerLen);

  const sharedSecret = ml_kem768_x25519.decapsulate(kemCt, myKeyPair.secretKey);
  const aeadKey = deriveAeadKey(
    sharedSecret,
    psk,
    kemCt,
    myKeyPair.publicKey,
    expectedSenderRole,
    myRole,
    kindLabel,
  );
  zeroize(sharedSecret);

  try {
    try {
      return gcm(aeadKey, nonce, header).decrypt(body);
    } catch {
      throw new Error('Decryption failed: wrong session key, mismatched pair, or tampered data');
    }
  } finally {
    zeroize(aeadKey);
  }
}

export function encryptText(
  psk: Uint8Array,
  myRole: Role,
  peerPublicKey: Uint8Array,
  plaintext: string,
): string {
  const payload = utf8Encoder.encode(plaintext);
  const packet = encryptRawPayload(psk, myRole, peerPublicKey, KIND_TEXT, 'text', payload);
  return encodeArmor(ARMOR_MESSAGE, packet);
}

export function decryptText(
  psk: Uint8Array,
  myRole: Role,
  myKeyPair: EphemeralKeyPair,
  messageArmor: string,
): string {
  const packet = decodeArmor(ARMOR_MESSAGE, messageArmor);
  const plaintextBytes = decryptRawPayload(psk, myRole, myKeyPair, KIND_TEXT, 'text', packet);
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

export function encryptFile(
  psk: Uint8Array,
  myRole: Role,
  peerPublicKey: Uint8Array,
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
  const encryptedBytes = encryptRawPayload(psk, myRole, peerPublicKey, KIND_FILE, 'file', payload);
  const opaqueTag = bytesToHex(randomBytes(4)).toLowerCase();

  return {
    encryptedBytes,
    downloadFilename: `pqv-${opaqueTag}.enc`,
  };
}

export function decryptFile(
  psk: Uint8Array,
  myRole: Role,
  myKeyPair: EphemeralKeyPair,
  encryptedBytes: Uint8Array,
): { filename: string; fileBytes: Uint8Array } {
  const payload = decryptRawPayload(psk, myRole, myKeyPair, KIND_FILE, 'file', encryptedBytes);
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

// ---------- Context-Bound Verification Codes (Anti-Deepfake & Anti-Relay) ----------

export function computeSessionCode(
  psk: Uint8Array,
  myRole: Role,
  myPublicKey: Uint8Array,
  peerPublicKey: Uint8Array,
): string {
  assertPsk(psk);
  if (myPublicKey.length !== XWING_PK_LEN || peerPublicKey.length !== XWING_PK_LEN) {
    throw new Error('Invalid public key length for session code');
  }
  const pkA = myRole === 'A' ? myPublicKey : peerPublicKey;
  const pkB = myRole === 'A' ? peerPublicKey : myPublicKey;
  const digest = hmac(sha256, psk, concatBytes(DOMAIN_SAS, pkA, pkB));
  return formatSixDigits(digest);
}

export function computeChallengeCodes(
  psk: Uint8Array,
  myRole: Role,
  challenge: string,
): ChallengeCodes {
  assertPsk(psk);
  const normalized = challenge.trim();
  if (!normalized) {
    throw new Error('Challenge cannot be empty');
  }
  const peerRole = peerRoleOf(myRole);
  const myDigest = hmac(
    sha256,
    psk,
    utf8Encoder.encode(`pqvault-v1-challenge|${myRole}->${peerRole}|${normalized}`),
  );
  const peerDigest = hmac(
    sha256,
    psk,
    utf8Encoder.encode(`pqvault-v1-challenge|${peerRole}->${myRole}|${normalized}`),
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
