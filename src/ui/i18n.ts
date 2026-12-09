export type Locale = 'en' | 'zh' | 'ja';

export interface Translations {
  htmlLang: string;
  pageTitle: string;
  headerBadge: string;

  myHandshakeTitle: (selfName: string) => string;
  peerHandshakeTitle: (peerName: string) => string;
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

  myStatusHello: (peerName: string) => string;
  myStatusReplyReady: (peerName: string) => string;
  myStatusSessionActive: string;
  peerHandshakePlaceholder: (peerName: string) => string;
  plaintextPlaceholder: string;
  ciphertextPlaceholder: string;

  statusSessionReady: (sas: string) => string;
  statusWrongDirection: string;
  statusAuthFailed: string;
  statusInvalidPacket: string;
  statusNeedSession: string;
  statusEncrypted: (chars: number) => string;
  statusDecrypted: string;
  statusDecryptFailed: string;

  encFileDropTitle: string;
  encFileDropHint: string;
  decFileDropTitle: string;
  decFileDropHint: string;
  fileNeedSession: string;
  fileEncryptedOk: (opaqueName: string, sizeText: string) => string;
  fileDecryptedOk: (origName: string, sizeText: string) => string;
  fileEncryptFailed: string;
  fileDecryptFailed: string;

  totpModeBadge: (sec: number) => string;
  challengeModeBadge: string;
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
    headerBadge: '1-RTT X-Wing + PSK · Compact AES-256-GCM · Forward Secret · Offline',

    myHandshakeTitle: (selfName) => `My Handshake (${selfName})`,
    peerHandshakeTitle: (peerName) => `Peer Handshake (${peerName})`,
    plaintextTitle: 'Plaintext',
    ciphertextTitle: 'Compact Ciphertext (PQV2)',
    filesTitle: 'Encrypted Files (Filename Hidden)',
    verifyTitle: 'Call Verification (Anti-Deepfake)',

    btnCopy: 'Copy',
    btnCopied: 'Copied',
    btnPaste: 'Paste',
    btnNew: 'New Session',
    btnClear: 'Clear',
    btnRandom: 'Random',

    myStatusHello: (peerName) => `HELLO · Copy to ${peerName}`,
    myStatusReplyReady: (peerName) => `REPLY Ready · Send back to ${peerName}`,
    myStatusSessionActive: 'Session Active',
    peerHandshakePlaceholder: (peerName) => `Paste ${peerName}'s PQVAULT HELLO or PQVAULT REPLY here...`,
    plaintextPlaceholder: 'Type or paste plaintext — encrypts into a compact PQV2 ciphertext...',
    ciphertextPlaceholder: 'Compact PQV2:... ciphertext appears here, or paste peer ciphertext to decrypt...',

    statusSessionReady: (sas) => `Connected · SAS ${sas}`,
    statusWrongDirection: 'Wrong side (own packet)',
    statusAuthFailed: 'Auth failed / mismatched',
    statusInvalidPacket: 'Invalid handshake',
    statusNeedSession: 'Complete 1-RTT handshake above first',
    statusEncrypted: (chars) => `Encrypted · ${chars} chars`,
    statusDecrypted: 'Decrypted',
    statusDecryptFailed: 'Cannot decrypt',

    encFileDropTitle: 'Encrypt File',
    encFileDropHint: 'Drop or click any file → random .enc',
    decFileDropTitle: 'Decrypt .enc File',
    decFileDropHint: 'Drop or click .enc → restores filename',
    fileNeedSession: 'Complete the 1-RTT session handshake above before encrypting or decrypting files.',
    fileEncryptedOk: (opaqueName, sizeText) => `Saved ${opaqueName} (${sizeText}) — original filename encrypted inside.`,
    fileDecryptedOk: (origName, sizeText) => `Decrypted "${origName}" (${sizeText}).`,
    fileEncryptFailed: 'File encryption failed.',
    fileDecryptFailed: 'File decryption failed: wrong session or corrupted file.',

    totpModeBadge: (sec) => `30s TOTP · ${sec}s`,
    challengeModeBadge: 'Context-Bound (Anti-Relay)',
    sessionCodeLabel: 'Session Code (bound to handshake)',
    sessionCodePending: 'Complete handshake to show',
    challengeLabel: 'Optional: bind to call matter / random digits to defeat real-time relay',
    challengePlaceholder: 'Leave empty for live 30s TOTP, or enter e.g. "50000-8841"...',
    myCodeLabel: (selfName, peerName) => `${selfName} → ${peerName} (I read)`,
    peerCodeLabel: (peerName, selfName) => `${peerName} → ${selfName} (Peer reads)`,

    footerNotice: "CSP default-src 'none' · This HTML holds your shared identity key K — keep offline & do NOT cloud-sync · Ephemeral session keys stay in RAM only (Forward Secrecy).",
  },

  zh: {
    htmlLang: 'zh-CN',
    pageTitle: 'PQVault — 离线抗量子前向保密通信与防伪工具',
    headerBadge: '一次 X-Wing 握手 + 身份密钥 · 短 AES-256-GCM 密文 · 前向保密 · 纯离线',

    myHandshakeTitle: (selfName) => `我的握手码（${selfName}）`,
    peerHandshakeTitle: (peerName) => `对方握手码（${peerName}）`,
    plaintextTitle: '明文',
    ciphertextTitle: '短密文（PQV2）',
    filesTitle: '文件加密 / 解密（隐藏原文件名）',
    verifyTitle: '通话防伪核验（开箱 30s TOTP / 挑战绑定）',

    btnCopy: '复制',
    btnCopied: '已复制',
    btnPaste: '粘贴',
    btnNew: '新建会话',
    btnClear: '清空',
    btnRandom: '随机',

    myStatusHello: (peerName) => `HELLO · 发给 ${peerName} 发起握手`,
    myStatusReplyReady: (peerName) => `REPLY 回执已生成 · 复制发回 ${peerName}`,
    myStatusSessionActive: '会话已建立',
    peerHandshakePlaceholder: (peerName) => `粘贴 ${peerName} 发来的 PQVAULT HELLO 或 PQVAULT REPLY...`,
    plaintextPlaceholder: '输入或粘贴明文，自动同步为右侧极短的 PQV2 密文...',
    ciphertextPlaceholder: '极短的 PQV2:... 密文自动显示于此，也可直接粘贴收到的密文自动解密...',

    statusSessionReady: (sas) => `已建立会话 · 核验码 ${sas}`,
    statusWrongDirection: '方向错误（本方数据包）',
    statusAuthFailed: '验真失败 / 会话不匹配',
    statusInvalidPacket: '握手码格式无效',
    statusNeedSession: '请先在上方完成一次握手',
    statusEncrypted: (chars) => `已加密 · ${chars} 字符`,
    statusDecrypted: '已解密',
    statusDecryptFailed: '无法解密',

    encFileDropTitle: '加密任意文件',
    encFileDropHint: '点击或拖拽文件 → 随机名 .enc',
    decFileDropTitle: '解密 .enc 文件',
    decFileDropHint: '点击或拖拽 .enc → 自动还原原文件名',
    fileNeedSession: '请先在上方完成一次会话握手，再加密或解密文件。',
    fileEncryptedOk: (opaqueName, sizeText) => `已加密下载 ${opaqueName}（${sizeText}），原文件名已隐藏在密文内。`,
    fileDecryptedOk: (origName, sizeText) => `已解密并还原文件名「${origName}」（${sizeText}）。`,
    fileEncryptFailed: '文件加密失败。',
    fileDecryptFailed: '文件解密失败：非当前会话或文件已损坏。',

    totpModeBadge: (sec) => `30s 实时码 · ${sec}s`,
    challengeModeBadge: '上下文绑定（防中继）',
    sessionCodeLabel: '会话绑定核验码（焊死本次握手）',
    sessionCodePending: '完成握手后自动生成',
    challengeLabel: '可选：填入通话具体事项或随机挑战词，彻底防两头串线中继',
    challengePlaceholder: '留空显示实时 30s 双向码；填入如「50000-8841」切换挑战绑定...',
    myCodeLabel: (selfName, peerName) => `${selfName} → ${peerName}（我念给对方）`,
    peerCodeLabel: (peerName, selfName) => `${peerName} → ${selfName}（对方念给我）`,

    footerNotice: "严格 CSP 零联网（default-src 'none'）· 本 HTML 内嵌长期身份密钥 K，请仅离线保存切勿同步到网盘 · 临时会话密钥仅存于内存，关闭页面即销毁（前向保密）。",
  },

  ja: {
    htmlLang: 'ja',
    pageTitle: 'PQVault — オフライン耐量子前方秘匿ツール',
    headerBadge: '1-RTT X-Wing + PSK · 短縮 AES-256-GCM · 前方秘匿 · オフライン',

    myHandshakeTitle: (selfName) => `自分のハンドシェイク（${selfName}）`,
    peerHandshakeTitle: (peerName) => `相手のハンドシェイク（${peerName}）`,
    plaintextTitle: '平文',
    ciphertextTitle: '短縮暗号文（PQV2）',
    filesTitle: 'ファイル暗号化 / 復号（ファイル名秘匿）',
    verifyTitle: '通話本人確認（30秒 TOTP / チャレンジ結合）',

    btnCopy: 'コピー',
    btnCopied: 'コピー済',
    btnPaste: '貼付',
    btnNew: '新規セッション',
    btnClear: 'クリア',
    btnRandom: 'ランダム',

    myStatusHello: (peerName) => `HELLO · ${peerName} に送信して開始`,
    myStatusReplyReady: (peerName) => `REPLY 準備完了 · ${peerName} に返送`,
    myStatusSessionActive: 'セッション確立済',
    peerHandshakePlaceholder: (peerName) => `${peerName} の PQVAULT HELLO または PQVAULT REPLY を貼り付け...`,
    plaintextPlaceholder: '平文を入力または貼り付けると、短い PQV2 暗号文へ自動同期されます...',
    ciphertextPlaceholder: '短い PQV2:... 暗号文がここに同期されます。受信した暗号文を貼ると自動復号されます...',

    statusSessionReady: (sas) => `接続済 · SAS ${sas}`,
    statusWrongDirection: '方向エラー（自分のデータ）',
    statusAuthFailed: '認証失敗 / セッション不一致',
    statusInvalidPacket: '無効なハンドシェイク',
    statusNeedSession: '先に上の 1-RTT ハンドシェイクを完了してください',
    statusEncrypted: (chars) => `暗号化済 · ${chars} 文字`,
    statusDecrypted: '復号済',
    statusDecryptFailed: '復号できません',

    encFileDropTitle: 'ファイルを暗号化',
    encFileDropHint: 'ドラッグまたはクリック → ランダム名 .enc',
    decFileDropTitle: '.enc を復号',
    decFileDropHint: 'ドラッグまたはクリック → 元のファイル名を復元',
    fileNeedSession: 'ファイルを暗号化・復号する前に、上のセッションハンドシェイクを完了してください。',
    fileEncryptedOk: (opaqueName, sizeText) => `${opaqueName}（${sizeText}）を保存しました（元のファイル名は暗号化済み）。`,
    fileDecryptedOk: (origName, sizeText) => `「${origName}」（${sizeText}）を復号して復元しました。`,
    fileEncryptFailed: 'ファイルの暗号化に失敗しました。',
    fileDecryptFailed: 'ファイルの復号に失敗しました（セッション不一致または破損）。',

    totpModeBadge: (sec) => `30秒 TOTP · ${sec}s`,
    challengeModeBadge: 'コンテキスト結合（中継対策）',
    sessionCodeLabel: 'セッション検証コード（今回の握手に結合）',
    sessionCodePending: 'ハンドシェイク完了後に表示',
    challengeLabel: '任意：通話の重要事項や乱数を入力してリアルタイム中継を防止',
    challengePlaceholder: '空欄で30秒TOTP表示、例「50000-8841」でチャレンジ結合へ切替...',
    myCodeLabel: (selfName, peerName) => `${selfName} → ${peerName}（自分が読み上げ）`,
    peerCodeLabel: (peerName, selfName) => `${peerName} → ${selfName}（相手が読み上げ）`,

    footerNotice: "厳格な CSP 通信遮断（default-src 'none'）· このHTMLには共有身元鍵 K が含まれます（クラウド同期厳禁）· セッション鍵はメモリ内のみでタブ終了時に消去（前方秘匿性）。",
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
