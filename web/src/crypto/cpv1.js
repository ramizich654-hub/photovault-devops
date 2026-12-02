/**
 * Модуль клиентской криптографии CPV1 (Web Crypto API / Node.js 22 globalThis.crypto.subtle)
 *
 * Реализует:
 * 1. Двухуровневую схему управления ключами (Key Wrapping):
 *    - KEK (Key Encryption Key) из пароля пользователя и 16-байтной соли через PBKDF2-HMAC-SHA256 (>= 100 000 итераций).
 *    - Случайный 256-битный мастер-ключ DEK (Data Encryption Key), оборачиваемый через AES-256-GCM с AAD = "CPV1\x01".
 *    - Экспорт и импорт Recovery Secret (Recovery Bundle) для полного восстановления галереи в чистом браузере.
 * 2. Бинарный формат контейнера CPV1:
 *    - Сигнатура (Magic bytes) "CPV1" (0x43, 0x50, 0x56, 0x31) + версия 0x01 = 5 байт AAD.
 *    - IV (12 байт) + зашифрованная нагрузка AES-256-GCM + 16-байтный аутентификационный тег GCM.
 *    - Упаковка/распаковка фотоконтейнера с метаданными (имя, mimeType, timestamp, SHA-256 исходного файла)
 *      и обязательной проверкой контрольной суммы SHA-256 после расшифровки.
 */

const webCrypto = globalThis.crypto;
if (!webCrypto || !webCrypto.subtle) {
  throw new Error('Web Crypto API (globalThis.crypto.subtle) is required for CPV1 module');
}

export const CPV1_MAGIC = new Uint8Array([0x43, 0x50, 0x56, 0x31]); // ASCII "CPV1"
export const CPV1_VERSION = 0x01;
export const CPV1_AAD = new Uint8Array([0x43, 0x50, 0x56, 0x31, 0x01]); // "CPV1\x01"
export const IV_LENGTH = 12;
export const SALT_LENGTH = 16;
export const GCM_TAG_BITS = 128;
export const GCM_TAG_BYTES = 16;
export const MIN_PBKDF2_ITERATIONS = 100000;
export const PBKDF2_ITERATIONS = 600000;

// Сигнатуры открытых графических форматов, которые ЗАПРЕЩЕНО передавать по сети в открытом виде
export const JPEG_MAGIC = new Uint8Array([0xff, 0xd8, 0xff]);
export const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47]);
export const GIF_MAGIC = new Uint8Array([0x47, 0x49, 0x46]);

/**
 * Приводит входные данные (ArrayBuffer, Uint8Array, Buffer) к чистому Uint8Array.
 */
export function toUint8Array(input) {
  if (input instanceof Uint8Array) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected Uint8Array or ArrayBuffer');
}

export function bytesToHex(uint8) {
  const bytes = toUint8Array(uint8);
  let hex = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) {
    throw new Error('INVALID_HEX_STRING');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(uint8) {
  const bytes = toUint8Array(uint8);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
  }
  const chunkSize = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize)));
  }
  return btoa(parts.join(''));
}

export function base64ToBytes(b64) {
  if (typeof b64 !== 'string' || !b64.trim()) {
    throw new Error('INVALID_BASE64_STRING');
  }
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Вычисляет SHA-256 хеш бинарного буфера в виде hex-строки (64 символа).
 */
export async function computeSha256Hex(bufferOrUint8) {
  const bytes = toUint8Array(bufferOrUint8);
  const digest = await webCrypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Проверяет буфер на наличие сигнатур открытых изображений (JPEG, PNG, GIF) и заголовка CPV1.
 */
export function inspectCpv1Buffer(bufferOrUint8) {
  const bytes = toUint8Array(bufferOrUint8);

  if (
    bytes.byteLength >= 3 &&
    bytes[0] === JPEG_MAGIC[0] &&
    bytes[1] === JPEG_MAGIC[1] &&
    bytes[2] === JPEG_MAGIC[2]
  ) {
    return {
      ok: false,
      error: 'PLAINTEXT_JPEG_REJECTED',
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      reason: 'PLAINTEXT_JPEG_REJECTED',
    };
  }

  if (
    bytes.byteLength >= 4 &&
    bytes[0] === PNG_MAGIC[0] &&
    bytes[1] === PNG_MAGIC[1] &&
    bytes[2] === PNG_MAGIC[2] &&
    bytes[3] === PNG_MAGIC[3]
  ) {
    return {
      ok: false,
      error: 'PLAINTEXT_PNG_REJECTED',
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      reason: 'PLAINTEXT_PNG_REJECTED',
    };
  }

  if (
    bytes.byteLength >= 3 &&
    bytes[0] === GIF_MAGIC[0] &&
    bytes[1] === GIF_MAGIC[1] &&
    bytes[2] === GIF_MAGIC[2]
  ) {
    return {
      ok: false,
      error: 'PLAINTEXT_GIF_REJECTED',
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      reason: 'PLAINTEXT_GIF_REJECTED',
    };
  }

  if (
    bytes.byteLength >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return {
      ok: false,
      error: 'PLAINTEXT_WEBP_REJECTED',
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      reason: 'PLAINTEXT_WEBP_REJECTED',
    };
  }

  const minLength = CPV1_AAD.byteLength + IV_LENGTH + GCM_TAG_BYTES; // 33 байта
  if (bytes.byteLength < minLength) {
    return {
      ok: false,
      error: 'MISSING_CPV1_HEADER',
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      reason: 'PACKET_TOO_SHORT_FOR_CPV1',
    };
  }

  for (let i = 0; i < CPV1_AAD.byteLength; i++) {
    if (bytes[i] !== CPV1_AAD[i]) {
      return {
        ok: false,
        error: 'MISSING_CPV1_HEADER',
        code: 'UNENCRYPTED_MEDIA_REJECTED',
        reason: 'MISSING_CPV1_HEADER',
      };
    }
  }

  return { ok: true, code: 'VALID_CPV1_CONTAINER' };
}

/**
 * Выводит ключ KEK (Key Encryption Key) из пароля пользователя и 16-байтной соли
 * с использованием PBKDF2-HMAC-SHA256 (по умолчанию 600 000 итераций, минимум 100 000).
 */
export async function deriveKekFromPassword(password, saltUint8, iterations = PBKDF2_ITERATIONS) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('PASSWORD_REQUIRED');
  }
  const salt = toUint8Array(saltUint8);
  if (salt.byteLength < SALT_LENGTH) {
    throw new Error('INVALID_SALT_LENGTH_MIN_16_BYTES');
  }
  const effectiveIterations = Number(iterations);
  if (!Number.isInteger(effectiveIterations) || effectiveIterations < MIN_PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2_ITERATIONS_TOO_LOW_MIN_${MIN_PBKDF2_ITERATIONS}`);
  }

  const enc = new TextEncoder();
  const baseKey = await webCrypto.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return webCrypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: effectiveIterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Генерирует случайный 256-битный мастер-ключ DEK (Data Encryption Key).
 */
export async function generateDek() {
  return webCrypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

/**
 * Оборачивает (Key Wrapping) мастер-ключ DEK с помощью ключа KEK через AES-256-GCM (AAD = "CPV1\x01").
 */
export async function wrapDek(dekCryptoKey, kekCryptoKey) {
  const rawDek = new Uint8Array(await webCrypto.subtle.exportKey('raw', dekCryptoKey));
  const wrapIv = webCrypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const wrappedBuf = await webCrypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: wrapIv,
      additionalData: CPV1_AAD,
      tagLength: GCM_TAG_BITS,
    },
    kekCryptoKey,
    rawDek
  );

  return {
    algorithm: 'AES-256-GCM',
    aadHex: bytesToHex(CPV1_AAD),
    ivBase64: bytesToBase64(wrapIv),
    ciphertextBase64: bytesToBase64(new Uint8Array(wrappedBuf)),
  };
}

/**
 * Разворачивает (Key Unwrapping) мастер-ключ DEK с помощью KEK и проверяет целостность AAD и GCM-тега.
 */
export async function unwrapDek(wrappedKeyMeta, kekCryptoKey) {
  if (!wrappedKeyMeta || !wrappedKeyMeta.ivBase64 || !wrappedKeyMeta.ciphertextBase64) {
    throw new Error('INVALID_WRAPPED_KEY_METADATA');
  }
  const wrapIv = base64ToBytes(wrappedKeyMeta.ivBase64);
  const wrappedCipher = base64ToBytes(wrappedKeyMeta.ciphertextBase64);
  const aad = wrappedKeyMeta.aadHex ? hexToBytes(wrappedKeyMeta.aadHex) : CPV1_AAD;

  let rawDekBuf;
  try {
    rawDekBuf = await webCrypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: wrapIv,
        additionalData: aad,
        tagLength: GCM_TAG_BITS,
      },
      kekCryptoKey,
      wrappedCipher
    );
  } catch {
    throw new Error('DEK_UNWRAP_AUTH_FAILED_WRONG_PASSWORD_OR_CORRUPTED');
  }

  return webCrypto.subtle.importKey(
    'raw',
    rawDekBuf,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

/**
 * Создает новый ключевой набор хранилища (Vault Key Bundle):
 * генерирует 16-байтную соль, выводит KEK из пароля, создает DEK, оборачивает DEK
 * и возвращает метаданные vault-meta.json и строку секрета восстановления (Recovery Secret).
 */
export async function createVaultKeyBundle(password, iterations = PBKDF2_ITERATIONS) {
  const salt = webCrypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const kek = await deriveKekFromPassword(password, salt, iterations);
  const dek = await generateDek();
  const wrappedKey = await wrapDek(dek, kek);

  const vaultMeta = {
    format: 'CPV1',
    version: 1,
    createdAt: new Date().toISOString(),
    kdf: {
      algorithm: 'PBKDF2',
      hash: 'SHA-256',
      iterations,
      saltBase64: bytesToBase64(salt),
    },
    wrappedKey,
  };

  const recoverySecret = exportRecoverySecret(vaultMeta);
  return { dek, vaultMeta, recoverySecret };
}

/**
 * Переоборачивает существующий мастер-ключ DEK новым паролем пользователя (смена пароля без перешифровки фото).
 */
export async function rewrapVaultKeyBundle(dekCryptoKey, newPassword, iterations = PBKDF2_ITERATIONS) {
  const salt = webCrypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const kek = await deriveKekFromPassword(newPassword, salt, iterations);
  const wrappedKey = await wrapDek(dekCryptoKey, kek);

  const vaultMeta = {
    format: 'CPV1',
    version: 1,
    createdAt: new Date().toISOString(),
    kdf: {
      algorithm: 'PBKDF2',
      hash: 'SHA-256',
      iterations,
      saltBase64: bytesToBase64(salt),
    },
    wrappedKey,
  };

  const recoverySecret = exportRecoverySecret(vaultMeta);
  return { dek: dekCryptoKey, vaultMeta, recoverySecret };
}

/**
 * Экспортирует метаданные ключей хранилища в компактную строку Recovery Secret (CPV1-RECOVERY-...).
 * Позволяет полностью восстановить доступ к фотогалерее в чистом браузере.
 */
export function exportRecoverySecret(vaultMeta) {
  if (!vaultMeta || !vaultMeta.kdf || !vaultMeta.wrappedKey) {
    throw new Error('INVALID_VAULT_META_FOR_EXPORT');
  }
  const compact = {
    v: vaultMeta.version || 1,
    f: 'CPV1',
    t: vaultMeta.createdAt || new Date().toISOString(),
    kdf: vaultMeta.kdf,
    wk: vaultMeta.wrappedKey,
  };
  const jsonBytes = new TextEncoder().encode(JSON.stringify(compact));
  return `CPV1-RECOVERY:${bytesToBase64(jsonBytes)}`;
}

/**
 * Импортирует строку Recovery Secret обратно в структуру vault-meta.json.
 */
export function importRecoverySecret(recoverySecretString) {
  if (typeof recoverySecretString !== 'string') {
    throw new Error('INVALID_RECOVERY_SECRET');
  }
  const trimmed = recoverySecretString.trim();
  let jsonStr;
  if (trimmed.startsWith('CPV1-RECOVERY:')) {
    const b64 = trimmed.slice('CPV1-RECOVERY:'.length).trim();
    jsonStr = new TextDecoder().decode(base64ToBytes(b64));
  } else if (trimmed.startsWith('{')) {
    jsonStr = trimmed;
  } else {
    jsonStr = new TextDecoder().decode(base64ToBytes(trimmed));
  }

  const parsed = JSON.parse(jsonStr);
  if (parsed.kdf && parsed.wrappedKey) {
    return parsed;
  }
  if (parsed.kdf && parsed.wk) {
    return {
      format: parsed.f || 'CPV1',
      version: parsed.v || 1,
      createdAt: parsed.t || new Date().toISOString(),
      kdf: parsed.kdf,
      wrappedKey: parsed.wk,
    };
  }
  throw new Error('MALFORMED_RECOVERY_SECRET_PAYLOAD');
}

/**
 * Проверяет, является ли строка прямым аварийным ключом восстановления (CPV1-KEY:XXXX-XXXX-...).
 */
export function isMasterRecoveryKey(value) {
  return typeof value === 'string' && value.trim().toUpperCase().startsWith('CPV1-KEY:');
}

/**
 * Экспортирует 256-битный мастер-ключ DEK в виде читаемого аварийного кода CPV1-KEY:XXXX-XXXX-...
 * Позволяет восстановить доступ к галерее и задать новый пароль, даже если старый пароль забыт.
 * Ключ хранится только у пользователя (файл .txt / менеджер паролей) и никогда не отправляется на сервер или в Drive.
 */
export async function exportMasterRecoveryKey(dekCryptoKey) {
  const raw = new Uint8Array(await webCrypto.subtle.exportKey('raw', dekCryptoKey));
  const hex = bytesToHex(raw).toUpperCase();
  const grouped = hex.match(/.{1,4}/g)?.join('-') || hex;
  return `CPV1-KEY:${grouped}`;
}

/**
 * Импортирует аварийный ключ восстановления CPV1-KEY:XXXX-XXXX-... обратно в AES-256-GCM DEK (без старого пароля).
 */
export async function importMasterRecoveryKey(keyString) {
  if (!isMasterRecoveryKey(keyString)) {
    throw new Error('NOT_A_MASTER_RECOVERY_KEY');
  }
  const hexClean = keyString
    .trim()
    .slice('CPV1-KEY:'.length)
    .replace(/[\s-]+/g, '')
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hexClean)) {
    throw new Error('INVALID_MASTER_RECOVERY_KEY');
  }
  const rawBytes = hexToBytes(hexClean);
  return webCrypto.subtle.importKey(
    'raw',
    rawBytes,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

/**
 * Восстанавливает мастер-ключ DEK из пароля пользователя и объекта vaultMeta (или строки Recovery Secret).
 */
export async function unlockVaultKeyBundle(password, vaultMetaOrRecoverySecret) {
  const vaultMeta =
    typeof vaultMetaOrRecoverySecret === 'string'
      ? importRecoverySecret(vaultMetaOrRecoverySecret)
      : vaultMetaOrRecoverySecret;

  if (!vaultMeta || !vaultMeta.kdf || !vaultMeta.wrappedKey) {
    throw new Error('INVALID_VAULT_META');
  }

  const salt = base64ToBytes(vaultMeta.kdf.saltBase64);
  const iterations = Number(vaultMeta.kdf.iterations || PBKDF2_ITERATIONS);
  const kek = await deriveKekFromPassword(password, salt, iterations);
  const dek = await unwrapDek(vaultMeta.wrappedKey, kek);

  return { dek, vaultMeta };
}

/**
 * Шифрует буфер открытых данных в бинарный контейнер CPV1:
 * [5 байт AAD: "CPV1\x01"] + [12 байт IV] + [Ciphertext + 16 байт GCM Auth Tag]
 * Итоговый размер = plaintext.byteLength + 33 байта.
 */
export async function encryptCpv1(plaintextBuffer, dekCryptoKey) {
  const plainBytes = toUint8Array(plaintextBuffer);
  const iv = webCrypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const ciphertextBuffer = await webCrypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: CPV1_AAD,
      tagLength: GCM_TAG_BITS,
    },
    dekCryptoKey,
    plainBytes
  );

  const cipherBytes = new Uint8Array(ciphertextBuffer);
  const out = new Uint8Array(CPV1_AAD.byteLength + iv.byteLength + cipherBytes.byteLength);
  out.set(CPV1_AAD, 0);
  out.set(iv, CPV1_AAD.byteLength);
  out.set(cipherBytes, CPV1_AAD.byteLength + iv.byteLength);
  return out;
}

/**
 * Проверяет заголовок CPV1\x01 и расшифровывает контейнер с проверкой AAD и GCM-тега.
 * Любое изменение 1 байта в AAD, IV, шифротексте или теге вызывает ошибку целостности.
 */
export async function decryptCpv1(packetUint8, dekCryptoKey) {
  const packet = toUint8Array(packetUint8);
  if (packet.byteLength < CPV1_AAD.byteLength + IV_LENGTH + GCM_TAG_BYTES) {
    throw new Error('INVALID_CPV1_PACKET_TOO_SHORT');
  }

  const header = packet.slice(0, CPV1_AAD.byteLength);
  for (let i = 0; i < CPV1_AAD.byteLength; i++) {
    if (header[i] !== CPV1_AAD[i]) {
      throw new Error('INVALID_CPV1_HEADER_OR_VERSION');
    }
  }

  const iv = packet.slice(CPV1_AAD.byteLength, CPV1_AAD.byteLength + IV_LENGTH);
  const ciphertextWithTag = packet.slice(CPV1_AAD.byteLength + IV_LENGTH);

  const plainBuffer = await webCrypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: header,
      tagLength: GCM_TAG_BITS,
    },
    dekCryptoKey,
    ciphertextWithTag
  );

  return new Uint8Array(plainBuffer);
}

/**
 * Упаковывает фотографию и её метаданные (name, mimeType, timestamp, sha256 оригинала)
 * внутрь зашифрованного контейнера CPV1:
 * Внутренняя структура до шифрования:
 * [4 байта: длина JSON-метаданных (uint32 BE)] + [JSON-метаданные UTF-8] + [Бинарные байты изображения]
 * Внешняя структура: стандартный контейнер CPV1 (AAD "CPV1\x01" + 12B IV + AES-256-GCM Ciphertext + 16B Tag).
 */
export async function packPhotoContainer(imageBuffer, dekCryptoKey, metadata = {}) {
  const imageBytes = toUint8Array(imageBuffer);
  const sha256 = await computeSha256Hex(imageBytes);

  const envelopeMeta = {
    format: 'CPV1-PHOTO',
    version: 1,
    name: metadata.name || 'photo.jpg',
    mimeType: metadata.mimeType || 'image/jpeg',
    size: imageBytes.byteLength,
    timestamp: metadata.timestamp || new Date().toISOString(),
    sha256,
    ...(metadata.width ? { width: Number(metadata.width) } : {}),
    ...(metadata.height ? { height: Number(metadata.height) } : {}),
    ...(metadata.album ? { album: String(metadata.album) } : {}),
    ...(metadata.camera ? { camera: String(metadata.camera) } : {}),
    ...(metadata.dateSource ? { dateSource: String(metadata.dateSource) } : {}),
  };

  const metaBytes = new TextEncoder().encode(JSON.stringify(envelopeMeta));
  const innerPayload = new Uint8Array(4 + metaBytes.byteLength + imageBytes.byteLength);
  const view = new DataView(innerPayload.buffer);
  view.setUint32(0, metaBytes.byteLength, false); // Big-Endian
  innerPayload.set(metaBytes, 4);
  innerPayload.set(imageBytes, 4 + metaBytes.byteLength);

  const packet = await encryptCpv1(innerPayload, dekCryptoKey);
  return {
    packet,
    metadata: envelopeMeta,
    sha256,
  };
}

/**
 * Распаковывает зашифрованный контейнер фотографии CPV1, проверяет:
 * 1. Сигнатуру "CPV1\x01" и целостность заголовка AAD.
 * 2. Аутентификационный тег AES-256-GCM.
 * 3. Контрольную сумму SHA-256 расшифрованного изображения.
 */
export async function unpackPhotoContainer(packetUint8, dekCryptoKey) {
  const innerPayload = await decryptCpv1(packetUint8, dekCryptoKey);
  if (innerPayload.byteLength < 4) {
    throw new Error('INVALID_CPV1_PHOTO_ENVELOPE');
  }

  const view = new DataView(innerPayload.buffer, innerPayload.byteOffset, innerPayload.byteLength);
  const metaLength = view.getUint32(0, false);
  if (metaLength <= 0 || 4 + metaLength > innerPayload.byteLength) {
    throw new Error('CORRUPTED_CPV1_METADATA_LENGTH');
  }

  const metaBytes = innerPayload.slice(4, 4 + metaLength);
  const imageBytes = innerPayload.slice(4 + metaLength);
  const metadata = JSON.parse(new TextDecoder().decode(metaBytes));

  const actualSha256 = await computeSha256Hex(imageBytes);
  if (metadata.sha256 && actualSha256 !== metadata.sha256) {
    throw new Error(`SHA256_INTEGRITY_MISMATCH: expected ${metadata.sha256}, got ${actualSha256}`);
  }

  return {
    metadata,
    data: imageBytes,
    sha256: actualSha256,
  };
}

/**
 * Шифрует индекс метаданных галереи (даты съёмки, альбомы, камеры, ID миниатюр и оригиналов)
 * в единый зашифрованный контейнер CPV1 ("CPV1\x01" + IV + AES-256-GCM + Tag).
 * Позволяет мгновенно построить таймлайн при открытии галереи без скачивания полноразмерных фото.
 */
export async function packGalleryIndex(indexData, dekCryptoKey) {
  const payload = {
    format: 'CPV1-INDEX',
    version: 1,
    updatedAt: new Date().toISOString(),
    entries: indexData && typeof indexData.entries === 'object' ? indexData.entries : {},
  };
  const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
  return encryptCpv1(jsonBytes, dekCryptoKey);
}

/**
 * Расшифровывает и проверяет целостность индекса галереи CPV1-INDEX.
 */
export async function unpackGalleryIndex(packetUint8, dekCryptoKey) {
  const plainBytes = await decryptCpv1(packetUint8, dekCryptoKey);
  const parsed = JSON.parse(new TextDecoder().decode(plainBytes));
  if (!parsed || parsed.format !== 'CPV1-INDEX' || typeof parsed.entries !== 'object') {
    throw new Error('INVALID_CPV1_GALLERY_INDEX');
  }
  return parsed;
}
