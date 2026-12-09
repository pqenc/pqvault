import {
  computeChallengeCodes,
  computeSessionCode,
  decryptFile,
  decryptText,
  derivePairId,
  encryptFile,
  encryptText,
  generateEphemeralKeyPair,
  generateRandomChallenge,
  parsePskHex,
  verifyPeerPublicKey,
  zeroize,
  type EphemeralKeyPair,
  type Role,
  type VerifiedPeerKey,
} from '../crypto.ts';
import {
  detectInitialLocale,
  TRANSLATIONS,
  type Locale,
  type Translations,
} from './i18n.ts';

interface VaultConfig {
  role: Role;
  selfName: string;
  peerName: string;
  pskHex: string;
  pairId?: string;
}

declare global {
  interface Window {
    __PQVAULT_CONFIG__?: VaultConfig | null;
  }
}

const config = window.__PQVAULT_CONFIG__;
if (!config || (config.role !== 'A' && config.role !== 'B') || !config.pskHex) {
  throw new Error('Missing or invalid __PQVAULT_CONFIG__. Build paired HTML files with `pnpm pair`.');
}

const psk = parsePskHex(config.pskHex);
const myRole: Role = config.role;
const selfName = config.selfName || (myRole === 'A' ? 'Alice' : 'Bob');
const peerName = config.peerName || (myRole === 'A' ? 'Bob' : 'Alice');
const pairId = config.pairId || derivePairId(psk);

let myKeyPair: EphemeralKeyPair | null = null;
let verifiedPeer: VerifiedPeerKey | null = null;
let currentLocale: Locale = detectInitialLocale();
let lastEditSource: 'plaintext' | 'ciphertext' | null = null;
let isSyncing = false;
let plainSyncSeq = 0;
let cipherSyncSeq = 0;
let plainTimer: number | undefined;
let cipherTimer: number | undefined;

type PillKind = 'ok' | 'warn' | 'err';
const pillState = new Map<string, { kind: PillKind; render: (tr: Translations) => string; title?: string }>();
let fileStatusState: { kind: PillKind; render: (tr: Translations) => string } | null = null;
const copyTimers = new WeakMap<HTMLButtonElement, number>();

function t(): Translations {
  return TRANSLATIONS[currentLocale];
}

function $<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element: #${id}`);
  return el as T;
}

function setPill(id: string, kind: PillKind, render: (tr: Translations) => string, title?: string): void {
  pillState.set(id, { kind, render, title });
  const el = $(id);
  el.className = `pill ${kind}`;
  el.textContent = render(t());
  el.title = title ?? '';
}

function clearPill(id: string): void {
  pillState.delete(id);
  const el = $(id);
  el.className = 'pill hidden';
  el.textContent = '';
  el.title = '';
}

function setFileStatus(kind: PillKind, render: (tr: Translations) => string): void {
  fileStatusState = { kind, render };
  const el = $('file-status');
  el.className = `file-msg ${kind}`;
  el.textContent = render(t());
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
}

function downloadBlob(filename: string, bytes: Uint8Array): void {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const blob = new Blob([copy], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

function flashCopied(btn: HTMLButtonElement): void {
  const prevTimer = copyTimers.get(btn);
  if (prevTimer !== undefined) window.clearTimeout(prevTimer);
  btn.textContent = t().btnCopied;
  const timer = window.setTimeout(() => {
    copyTimers.delete(btn);
    btn.textContent = t().btnCopy;
  }, 1400);
  copyTimers.set(btn, timer);
}

function renderMyKey(): void {
  if (!myKeyPair) return;
  $<HTMLTextAreaElement>('my-key').value = myKeyPair.publicKeyArmor;
  const fpEl = $<HTMLButtonElement>('my-fp');
  fpEl.textContent = myKeyPair.fingerprint.short;
  fpEl.title = `${t().fpCopyTitle}\nSHA-256: ${myKeyPair.fingerprint.full}`;
}

function renderSessionCode(): void {
  const el = $('session-code');
  if (myKeyPair && verifiedPeer) {
    el.className = 'code-big';
    el.textContent = computeSessionCode(psk, myRole, myKeyPair.publicKey, verifiedPeer.publicKey);
  } else {
    el.className = 'code-big muted';
    el.textContent = t().sessionCodePending;
  }
}

function renderChallengeCodes(): void {
  const challenge = $<HTMLInputElement>('challenge-input').value.trim();
  const myValEl = $('my-code-value');
  const peerValEl = $('peer-code-value');
  if (!challenge) {
    myValEl.textContent = '--- ---';
    peerValEl.textContent = '--- ---';
    return;
  }
  const { myCode, peerCode } = computeChallengeCodes(psk, myRole, challenge);
  myValEl.textContent = myCode;
  peerValEl.textContent = peerCode;
}

function regenerateKeyPair(): void {
  if (myKeyPair) {
    zeroize(myKeyPair.secretKey);
  }
  myKeyPair = generateEphemeralKeyPair(psk, myRole);
  renderMyKey();
  renderSessionCode();

  if (lastEditSource === 'ciphertext') {
    isSyncing = true;
    $<HTMLTextAreaElement>('plaintext').value = '';
    $<HTMLTextAreaElement>('ciphertext').value = '';
    isSyncing = false;
    lastEditSource = null;
    clearPill('plain-status');
    clearPill('cipher-status');
  }
}

function parsePeerKeyInput(): void {
  const raw = $<HTMLTextAreaElement>('peer-key').value.trim();
  if (!raw) {
    verifiedPeer = null;
    clearPill('peer-status');
    renderSessionCode();
    return;
  }

  try {
    const parsed = verifyPeerPublicKey(psk, myRole, raw);
    verifiedPeer = parsed;
    const shortFp = parsed.fingerprint.short;
    setPill('peer-status', 'ok', (tr) => tr.statusVerified(shortFp), `SHA-256: ${parsed.fingerprint.full}`);
  } catch (err) {
    verifiedPeer = null;
    const msg = err instanceof Error ? err.message : '';
    if (msg.includes('Wrong direction')) {
      setPill('peer-status', 'err', (tr) => tr.statusWrongDirection);
    } else if (msg.includes('authentication failed')) {
      setPill('peer-status', 'err', (tr) => tr.statusKeyAuthFailed);
    } else {
      setPill('peer-status', 'err', (tr) => tr.statusInvalidKey);
    }
  }
  renderSessionCode();
}

function syncFromPlaintext(seq: number): void {
  if (isSyncing || seq !== plainSyncSeq) return;
  lastEditSource = 'plaintext';

  const plain = $<HTMLTextAreaElement>('plaintext').value;
  const cipherEl = $<HTMLTextAreaElement>('ciphertext');

  clearPill('plain-status');

  if (!plain) {
    isSyncing = true;
    cipherEl.value = '';
    isSyncing = false;
    clearPill('cipher-status');
    return;
  }

  if (!verifiedPeer) {
    isSyncing = true;
    cipherEl.value = '';
    isSyncing = false;
    setPill('cipher-status', 'warn', (tr) => tr.statusNeedPeerKey);
    return;
  }

  try {
    const armored = encryptText(psk, myRole, verifiedPeer.publicKey, plain);
    isSyncing = true;
    cipherEl.value = armored;
    isSyncing = false;
    setPill('cipher-status', 'ok', (tr) => tr.statusEncrypted);
  } catch {
    isSyncing = true;
    cipherEl.value = '';
    isSyncing = false;
    setPill('cipher-status', 'err', (tr) => tr.statusInvalidKey);
  }
}

function syncFromCiphertext(seq: number): void {
  if (isSyncing || seq !== cipherSyncSeq) return;
  lastEditSource = 'ciphertext';

  const cipher = $<HTMLTextAreaElement>('ciphertext').value.trim();
  const plainEl = $<HTMLTextAreaElement>('plaintext');

  clearPill('cipher-status');

  if (!cipher) {
    isSyncing = true;
    plainEl.value = '';
    isSyncing = false;
    clearPill('plain-status');
    return;
  }

  if (!myKeyPair) return;

  try {
    const decrypted = decryptText(psk, myRole, myKeyPair, cipher);
    isSyncing = true;
    plainEl.value = decrypted;
    isSyncing = false;
    setPill('plain-status', 'ok', (tr) => tr.statusDecrypted);
  } catch {
    isSyncing = true;
    plainEl.value = '';
    isSyncing = false;
    clearPill('plain-status');
    setPill('cipher-status', 'err', (tr) => tr.statusDecryptFailed);
  }
}

async function handleEncryptFile(file: File): Promise<void> {
  if (!verifiedPeer) {
    setFileStatus('warn', (tr) => tr.fileNeedPeerKey);
    return;
  }
  try {
    const buf = await file.arrayBuffer();
    const { encryptedBytes, downloadFilename } = encryptFile(
      psk,
      myRole,
      verifiedPeer.publicKey,
      file.name,
      new Uint8Array(buf),
    );
    downloadBlob(downloadFilename, encryptedBytes);
    const sizeText = formatSize(encryptedBytes.byteLength);
    setFileStatus('ok', (tr) => tr.fileEncryptedOk(downloadFilename, sizeText));
  } catch {
    setFileStatus('err', (tr) => tr.fileEncryptFailed);
  }
}

async function handleDecryptFile(file: File): Promise<void> {
  if (!myKeyPair) return;
  try {
    const buf = await file.arrayBuffer();
    const { filename, fileBytes } = decryptFile(psk, myRole, myKeyPair, new Uint8Array(buf));
    downloadBlob(filename, fileBytes);
    const sizeText = formatSize(fileBytes.byteLength);
    setFileStatus('ok', (tr) => tr.fileDecryptedOk(filename, sizeText));
  } catch {
    setFileStatus('err', (tr) => tr.fileDecryptFailed);
  }
}

function wireDropZone(
  dropId: string,
  inputId: string,
  handler: (file: File) => Promise<void>,
): void {
  const drop = $(dropId);
  const input = $<HTMLInputElement>(inputId);

  drop.addEventListener('click', () => input.click());
  drop.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      input.click();
    }
  });
  input.addEventListener('change', () => {
    const file = input.files?.[0];
    input.value = '';
    if (file) void handler(file);
  });

  drop.addEventListener('dragover', (e) => {
    e.preventDefault();
    drop.classList.add('over');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    const file = e.dataTransfer?.files?.[0];
    if (file) void handler(file);
  });
}

function applyLocale(locale: Locale): void {
  currentLocale = locale;
  const tr = TRANSLATIONS[locale];

  document.documentElement.lang = tr.htmlLang;
  document.title = `${selfName} ↔ ${peerName} · ${tr.pageTitle}`;

  document.querySelectorAll<HTMLButtonElement>('.lang-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.lang === locale);
  });

  document.querySelectorAll<HTMLElement>('[data-i18n]').forEach((el) => {
    const key = el.dataset.i18n as keyof Translations | undefined;
    if (!key) return;
    const val = tr[key];
    if (typeof val === 'string') {
      el.textContent = val;
    }
  });

  document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('[data-i18n-placeholder]').forEach((el) => {
    const key = el.dataset.i18nPlaceholder as keyof Translations | undefined;
    if (!key) return;
    const val = tr[key];
    if (typeof val === 'string') {
      el.placeholder = val;
    }
  });

  $('my-key-title').textContent = tr.myKeyTitle(selfName);
  $('peer-key-title').textContent = tr.peerKeyTitle(peerName);
  $<HTMLTextAreaElement>('peer-key').placeholder = tr.peerKeyPlaceholder(peerName);
  $('my-code-label').textContent = tr.myCodeLabel(selfName, peerName);
  $('peer-code-label').textContent = tr.peerCodeLabel(peerName, selfName);

  renderMyKey();
  renderSessionCode();

  for (const [id, entry] of pillState.entries()) {
    const el = $(id);
    el.className = `pill ${entry.kind}`;
    el.textContent = entry.render(tr);
    el.title = entry.title ?? '';
  }

  if (fileStatusState) {
    const el = $('file-status');
    el.className = `file-msg ${fileStatusState.kind}`;
    el.textContent = fileStatusState.render(tr);
  }
}

function init(): void {
  $('pair-badge').textContent = `${selfName} ↔ ${peerName} · Pair ${pairId}`;

  document.querySelectorAll<HTMLButtonElement>('.lang-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const lang = btn.dataset.lang as Locale | undefined;
      if (lang && lang in TRANSLATIONS) {
        applyLocale(lang);
      }
    });
  });

  // Row 1: Ephemeral keys
  $<HTMLButtonElement>('btn-new-key').addEventListener('click', regenerateKeyPair);
  $<HTMLButtonElement>('btn-copy-my-key').addEventListener('click', async (e) => {
    const btn = e.currentTarget as HTMLButtonElement;
    if (myKeyPair && await copyToClipboard(myKeyPair.publicKeyArmor)) {
      flashCopied(btn);
    }
  });
  $<HTMLButtonElement>('my-fp').addEventListener('click', async () => {
    if (!myKeyPair) return;
    const fpEl = $<HTMLButtonElement>('my-fp');
    if (await copyToClipboard(myKeyPair.fingerprint.short)) {
      fpEl.textContent = t().btnCopied;
      window.setTimeout(() => {
        if (myKeyPair) fpEl.textContent = myKeyPair.fingerprint.short;
      }, 1200);
    }
  });

  const peerKeyEl = $<HTMLTextAreaElement>('peer-key');
  const handlePeerChange = (): void => {
    parsePeerKeyInput();
    if ($<HTMLTextAreaElement>('plaintext').value && lastEditSource !== 'ciphertext') {
      const seq = ++plainSyncSeq;
      syncFromPlaintext(seq);
    }
  };
  peerKeyEl.addEventListener('input', handlePeerChange);

  $<HTMLButtonElement>('btn-paste-peer-key').addEventListener('click', async () => {
    try {
      if (navigator.clipboard?.readText) {
        const text = await navigator.clipboard.readText();
        if (text) {
          peerKeyEl.value = text.trim();
          handlePeerChange();
          return;
        }
      }
    } catch {
      // Clipboard read may be unavailable on file://; focus for manual paste.
    }
    peerKeyEl.focus();
  });

  $<HTMLButtonElement>('btn-clear-peer-key').addEventListener('click', () => {
    peerKeyEl.value = '';
    handlePeerChange();
  });

  // Row 2: Bidirectional live-synced text (race-free debounced sequence counter)
  const plainEl = $<HTMLTextAreaElement>('plaintext');
  plainEl.addEventListener('input', () => {
    if (isSyncing) return;
    const seq = ++plainSyncSeq;
    window.clearTimeout(plainTimer);
    plainTimer = window.setTimeout(() => syncFromPlaintext(seq), 50);
  });

  $<HTMLButtonElement>('btn-copy-plain').addEventListener('click', async (e) => {
    const btn = e.currentTarget as HTMLButtonElement;
    if (await copyToClipboard(plainEl.value)) {
      flashCopied(btn);
    }
  });

  const clearBothText = (): void => {
    window.clearTimeout(plainTimer);
    window.clearTimeout(cipherTimer);
    plainSyncSeq++;
    cipherSyncSeq++;
    isSyncing = true;
    plainEl.value = '';
    $<HTMLTextAreaElement>('ciphertext').value = '';
    isSyncing = false;
    lastEditSource = null;
    clearPill('plain-status');
    clearPill('cipher-status');
  };

  $<HTMLButtonElement>('btn-clear-plain').addEventListener('click', clearBothText);

  const cipherEl = $<HTMLTextAreaElement>('ciphertext');
  cipherEl.addEventListener('input', () => {
    if (isSyncing) return;
    const seq = ++cipherSyncSeq;
    window.clearTimeout(cipherTimer);
    cipherTimer = window.setTimeout(() => syncFromCiphertext(seq), 40);
  });

  $<HTMLButtonElement>('btn-copy-cipher').addEventListener('click', async (e) => {
    const btn = e.currentTarget as HTMLButtonElement;
    if (await copyToClipboard(cipherEl.value)) {
      flashCopied(btn);
    }
  });

  $<HTMLButtonElement>('btn-clear-cipher').addEventListener('click', clearBothText);

  // Row 3: Encrypted files (hidden filename) & context-bound call verification
  wireDropZone('enc-file-drop', 'enc-file-input', handleEncryptFile);
  wireDropZone('dec-file-drop', 'dec-file-input', handleDecryptFile);

  const challengeInput = $<HTMLInputElement>('challenge-input');
  challengeInput.addEventListener('input', renderChallengeCodes);
  $<HTMLButtonElement>('btn-rand-challenge').addEventListener('click', () => {
    challengeInput.value = generateRandomChallenge(4);
    renderChallengeCodes();
  });

  window.addEventListener('beforeunload', () => {
    if (myKeyPair) {
      zeroize(myKeyPair.secretKey);
      myKeyPair = null;
    }
    zeroize(psk);
  });

  regenerateKeyPair();
  applyLocale(currentLocale);
  renderChallengeCodes();
}

init();
