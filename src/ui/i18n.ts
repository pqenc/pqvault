export type Locale = 'en' | 'zh' | 'ja';

export interface Translations {
  htmlLang: string;
  pageTitle: string;
  headerBadge: string;

  myKeyTitle: (selfName: string) => string;
  peerKeyTitle: (peerName: string) => string;
  plaintextTitle: string;
  ciphertextTitle: string;
  filesTitle: string;
  verifyTitle: string;

  btnCopy: string;
  btnCopied: string;
  btnPaste: string;
  btnNew: string;
  btnClear: string;
  btnRandom: string;

  peerKeyPlaceholder: (peerName: string) => string;
  plaintextPlaceholder: string;
  ciphertextPlaceholder: string;

  fpCopyTitle: string;
  statusVerified: (shortFp: string) => string;
  statusWrongDirection: string;
  statusKeyAuthFailed: string;
  statusInvalidKey: string;
  statusNeedPeerKey: string;
  statusEncrypted: string;
  statusDecrypted: string;
  statusDecryptFailed: string;

  encFileDropTitle: string;
  encFileDropHint: string;
  decFileDropTitle: string;
  decFileDropHint: string;
  fileNeedPeerKey: string;
  fileEncryptedOk: (opaqueName: string, sizeText: string) => string;
  fileDecryptedOk: (origName: string, sizeText: string) => string;
  fileEncryptFailed: string;
  fileDecryptFailed: string;

  sessionCodeLabel: string;
  sessionCodePending: string;
  challengeLabel: string;
  challengePlaceholder: string;
  myCodeLabel: (selfName: string, peerName: string) => string;
  peerCodeLabel: (peerName: string, selfName: string) => string;

  footerNotice: string;
}

export const TRANSLATIONS: Record<Locale, Translations> = {
  en: {
    htmlLang: 'en',
    pageTitle: 'PQVault — Paired Post-Quantum Forward-Secret Vault',
    headerBadge: 'X-Wing + PSK · AES-256-GCM · Forward Secret · Offline',

    myKeyTitle: (selfName) => `My Ephemeral Key (${selfName})`,
    peerKeyTitle: (peerName) => `Peer Ephemeral Key (${peerName})`,
    plaintextTitle: 'Plaintext',
    ciphertextTitle: 'Ciphertext',
    filesTitle: 'Encrypted Files (Filename Hidden)',
    verifyTitle: 'Call Verification (Anti-Deepfake)',

    btnCopy: 'Copy',
    btnCopied: 'Copied',
    btnPaste: 'Paste',
    btnNew: 'New',
    btnClear: 'Clear',
    btnRandom: 'Random',

    peerKeyPlaceholder: (peerName) => `Paste ${peerName}'s authenticated PQVAULT KEY here...`,
    plaintextPlaceholder: 'Type or paste plaintext — automatically encrypted to ciphertext...',
    ciphertextPlaceholder: 'Encrypted output appears here, or paste received PQVAULT MESSAGE to decrypt...',

    fpCopyTitle: 'Click to copy short fingerprint',
    statusVerified: (shortFp) => `Verified · ${shortFp}`,
    statusWrongDirection: 'Wrong side (own key)',
    statusKeyAuthFailed: 'Auth failed / forged',
    statusInvalidKey: 'Invalid key',
    statusNeedPeerKey: 'Need verified peer key',
    statusEncrypted: 'Encrypted',
    statusDecrypted: 'Decrypted',
    statusDecryptFailed: 'Cannot decrypt',

    encFileDropTitle: 'Encrypt File',
    encFileDropHint: 'Drop or click any file → random .enc',
    decFileDropTitle: 'Decrypt .enc File',
    decFileDropHint: 'Drop or click .enc → restores filename',
    fileNeedPeerKey: 'Verify peer ephemeral key first before encrypting files.',
    fileEncryptedOk: (opaqueName, sizeText) => `Saved ${opaqueName} (${sizeText}) — original filename encrypted inside.`,
    fileDecryptedOk: (origName, sizeText) => `Decrypted "${origName}" (${sizeText}).`,
    fileEncryptFailed: 'File encryption failed.',
    fileDecryptFailed: 'File decryption failed: wrong session key, mismatched pair, or corrupted file.',

    sessionCodeLabel: 'Session Code (bound to both keys)',
    sessionCodePending: 'Verify peer key to show',
    challengeLabel: 'Call challenge / matter (e.g. random digits or "50000-8841")',
    challengePlaceholder: 'Enter agreed code or action details...',
    myCodeLabel: (selfName, peerName) => `${selfName} → ${peerName} (I read)`,
    peerCodeLabel: (peerName, selfName) => `${peerName} → ${selfName} (Peer reads)`,

    footerNotice: "CSP default-src 'none' · This HTML holds your shared identity key K — keep offline & do NOT cloud-sync · Ephemeral session keys stay in RAM only (Forward Secrecy).",
  },

  zh: {
    htmlLang: 'zh-CN',
    pageTitle: 'PQVault — 离线抗量子前向保密通信与防伪工具',
    headerBadge: 'X-Wing + 身份密钥 · AES-256-GCM · 前向保密 · 纯离线',

    myKeyTitle: (selfName) => `我的临时公钥（${selfName}）`,
    peerKeyTitle: (peerName) => `对方临时公钥（${peerName}）`,
    plaintextTitle: '明文',
    ciphertextTitle: '密文',
    filesTitle: '文件加密 / 解密（隐藏原文件名）',
    verifyTitle: '通话防伪核验（抗 AI 变声与中继）',

    btnCopy: '复制',
    btnCopied: '已复制',
    btnPaste: '粘贴',
    btnNew: '换新密钥',
    btnClear: '清空',
    btnRandom: '随机',

    peerKeyPlaceholder: (peerName) => `粘贴 ${peerName} 发来的 PQVAULT KEY（自动用共享身份密钥验真）...`,
    plaintextPlaceholder: '输入或粘贴明文，自动加密同步到右侧密文框...',
    ciphertextPlaceholder: '加密结果自动显示于此，也可直接粘贴收到的 PQVAULT MESSAGE 自动解密...',

    fpCopyTitle: '点击复制短指纹',
    statusVerified: (shortFp) => `已验真 · ${shortFp}`,
    statusWrongDirection: '方向错误（本方密钥）',
    statusKeyAuthFailed: '验真失败 / 非法伪造',
    statusInvalidKey: '公钥格式无效',
    statusNeedPeerKey: '请先验真对方临时公钥',
    statusEncrypted: '已加密',
    statusDecrypted: '已解密',
    statusDecryptFailed: '无法解密',

    encFileDropTitle: '加密任意文件',
    encFileDropHint: '点击或拖拽文件 → 随机名 .enc',
    decFileDropTitle: '解密 .enc 文件',
    decFileDropHint: '点击或拖拽 .enc → 自动还原原文件名',
    fileNeedPeerKey: '请先在右上角填入并验真对方的临时公钥，再加密文件。',
    fileEncryptedOk: (opaqueName, sizeText) => `已加密下载 ${opaqueName}（${sizeText}），原文件名已隐藏在密文内。`,
    fileDecryptedOk: (origName, sizeText) => `已解密并还原文件名「${origName}」（${sizeText}）。`,
    fileEncryptFailed: '文件加密失败。',
    fileDecryptFailed: '文件解密失败：可能不是当前会话密钥、配对不匹配或文件已损坏。',

    sessionCodeLabel: '会话绑定核验码（焊死双方临时公钥）',
    sessionCodePending: '验真对方公钥后自动生成',
    challengeLabel: '通话挑战词 / 具体事项（如随机数字或「50000-8841」）',
    challengePlaceholder: '输入口头约定的挑战数或转账/事项摘要...',
    myCodeLabel: (selfName, peerName) => `${selfName} → ${peerName}（我念给对方）`,
    peerCodeLabel: (peerName, selfName) => `${peerName} → ${selfName}（对方念给我）`,

    footerNotice: "严格 CSP 零联网（default-src 'none'）· 本 HTML 内嵌长期身份密钥 K，请仅离线保存切勿同步到网盘 · 每次会话的临时私钥仅存于内存，关闭页面即销毁（具备前向保密）。",
  },

  ja: {
    htmlLang: 'ja',
    pageTitle: 'PQVault — オフライン耐量子前方秘匿ツール',
    headerBadge: 'X-Wing + PSK · AES-256-GCM · 前方秘匿 · オフライン',

    myKeyTitle: (selfName) => `自分の一時公開鍵（${selfName}）`,
    peerKeyTitle: (peerName) => `相手の一時公開鍵（${peerName}）`,
    plaintextTitle: '平文',
    ciphertextTitle: '暗号文',
    filesTitle: 'ファイル暗号化 / 復号（ファイル名秘匿）',
    verifyTitle: '通話本人確認（AIなりすまし・中継対策）',

    btnCopy: 'コピー',
    btnCopied: 'コピー済',
    btnPaste: '貼付',
    btnNew: '鍵を再生成',
    btnClear: 'クリア',
    btnRandom: 'ランダム',

    peerKeyPlaceholder: (peerName) => `${peerName} の PQVAULT KEY を貼り付け（共有鍵で自動検証）...`,
    plaintextPlaceholder: '平文を入力または貼り付けると、右の暗号文へ自動同期されます...',
    ciphertextPlaceholder: '暗号文がここに同期されます。受信した PQVAULT MESSAGE を貼り付けると自動復号されます...',

    fpCopyTitle: 'クリックして短縮フィンガープリントをコピー',
    statusVerified: (shortFp) => `検証済 · ${shortFp}`,
    statusWrongDirection: '方向エラー（自分の鍵）',
    statusKeyAuthFailed: '認証失敗 / 偽造',
    statusInvalidKey: '無効な公開鍵',
    statusNeedPeerKey: '相手の一時公開鍵が必要',
    statusEncrypted: '暗号化済',
    statusDecrypted: '復号済',
    statusDecryptFailed: '復号できません',

    encFileDropTitle: 'ファイルを暗号化',
    encFileDropHint: 'ドラッグまたはクリック → ランダム名 .enc',
    decFileDropTitle: '.enc を復号',
    decFileDropHint: 'ドラッグまたはクリック → 元のファイル名を復元',
    fileNeedPeerKey: 'ファイルを暗号化する前に、右上で相手の一時公開鍵を検証してください。',
    fileEncryptedOk: (opaqueName, sizeText) => `${opaqueName}（${sizeText}）を保存しました（元のファイル名は暗号化済み）。`,
    fileDecryptedOk: (origName, sizeText) => `「${origName}」（${sizeText}）を復号して復元しました。`,
    fileEncryptFailed: 'ファイルの暗号化に失敗しました。',
    fileDecryptFailed: 'ファイルの復号に失敗しました（セッション鍵不一致または破損）。',

    sessionCodeLabel: 'セッション検証コード（双方の公開鍵をバインド）',
    sessionCodePending: '相手鍵の検証後に自動表示',
    challengeLabel: '通話チャレンジ / 確認事項（例：乱数や「50000-8841」）',
    challengePlaceholder: '口頭で確認する乱数や送金先・金額などを入力...',
    myCodeLabel: (selfName, peerName) => `${selfName} → ${peerName}（自分が読み上げ）`,
    peerCodeLabel: (peerName, selfName) => `${peerName} → ${selfName}（相手が読み上げ）`,

    footerNotice: "厳格な CSP 通信遮断（default-src 'none'）· このHTMLには共有身元鍵 K が含まれます（クラウド同期厳禁）· セッション秘密鍵はメモリ内のみでタブ終了時に消去（前方秘匿性）。",
  },
};

export function detectInitialLocale(): Locale {
  const langs = typeof navigator !== 'undefined'
    ? (navigator.languages?.length ? navigator.languages : [navigator.language])
    : [];
  for (const raw of langs) {
    const lang = (raw || '').toLowerCase();
    if (lang.startsWith('zh')) return 'zh';
    if (lang.startsWith('ja')) return 'ja';
    if (lang.startsWith('en')) return 'en';
  }
  return 'en';
}
