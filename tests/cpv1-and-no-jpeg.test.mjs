import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CPV1_AAD,
  deriveKekFromPassword,
  generateDek,
  wrapDek,
  unwrapDek,
  createVaultKeyBundle,
  rewrapVaultKeyBundle,
  unlockVaultKeyBundle,
  exportRecoverySecret,
  importRecoverySecret,
  exportMasterRecoveryKey,
  importMasterRecoveryKey,
  encryptCpv1,
  decryptCpv1,
  packPhotoContainer,
  unpackPhotoContainer,
  packGalleryIndex,
  unpackGalleryIndex,
  computeSha256Hex,
} from '../web/src/crypto/cpv1.js';
import {
  SandboxRestAdapter,
  GoogleDriveAdapter,
  assertClientSideCpv1Safety,
} from '../web/src/storage/storage-adapter.js';
import { parseExifMetadata, parseDateFromFilename } from '../web/src/exif.js';
import { server, inspectUploadedBuffer, resetSandboxState, hasRequiredDriveScope } from '../api/server.js';

// Тестовый буфер, начинающийся с сигнатуры настоящего JPEG (FF D8 FF E0 ... JFIF ... FF D9)
const SAMPLE_JPEG = new Uint8Array([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xff, 0xd9,
]);

// Тестовый буфер с сигнатурой открытого PNG (89 50 4E 47 ...)
const SAMPLE_PNG = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
]);

test('1. Формат CPV1: зашифрованный объект не содержит сигнатуру JPEG (FF D8 FF) и начинается с CPV1\\x01', async () => {
  const dek = await generateDek();
  const encrypted = await encryptCpv1(SAMPLE_JPEG, dek);

  // Размер увеличивается ровно на 5 (AAD) + 12 (IV) + 16 (GCM Tag) = 33 байта
  assert.equal(encrypted.byteLength, SAMPLE_JPEG.byteLength + 33);

  // Первые 5 байт обязаны быть "CPV1\x01"
  assert.deepEqual(encrypted.slice(0, 5), CPV1_AAD);

  // Первые 3 байта НЕ должны быть сигнатурой JPEG (FF D8 FF)
  assert.notDeepEqual(encrypted.slice(0, 3), new Uint8Array([0xff, 0xd8, 0xff]));

  // Расшифровка возвращает исходный JPEG байт-в-байт
  const decrypted = await decryptCpv1(encrypted, dek);
  assert.deepEqual(decrypted, SAMPLE_JPEG);
});

test('2. Уникальность IV (Nonce): двукратное шифрование одного фото одним DEK дает разный IV и разный шифротекст', async () => {
  const dek = await generateDek();
  const enc1 = await encryptCpv1(SAMPLE_JPEG, dek);
  const enc2 = await encryptCpv1(SAMPLE_JPEG, dek);

  const iv1 = enc1.slice(5, 17);
  const iv2 = enc2.slice(5, 17);
  assert.notDeepEqual(iv1, iv2);
  assert.notDeepEqual(enc1.slice(17), enc2.slice(17));
});

test('3. Защита целостности AAD и шифротекста: изменение 1 байта в заголовке или теле роняет расшифровку', async () => {
  const dek = await generateDek();
  const encrypted = await encryptCpv1(SAMPLE_JPEG, dek);

  // 3.1. Подмена 1 байта версии в AAD заголовке (0x01 -> 0x02)
  const tamperedHeader = new Uint8Array(encrypted);
  tamperedHeader[4] = 0x02;
  await assert.rejects(async () => {
    await decryptCpv1(tamperedHeader, dek);
  });

  // 3.2. Подмена 1 байта в IV
  const tamperedIv = new Uint8Array(encrypted);
  tamperedIv[6] ^= 0xff;
  await assert.rejects(async () => {
    await decryptCpv1(tamperedIv, dek);
  });

  // 3.3. Подмена 1 байта в зашифрованном теле / GCM-теге
  const tamperedCipher = new Uint8Array(encrypted);
  tamperedCipher[tamperedCipher.length - 3] ^= 0x01;
  await assert.rejects(async () => {
    await decryptCpv1(tamperedCipher, dek);
  });
});

test('4. Двухуровневая схема Key Wrapping (PBKDF2-HMAC-SHA256 + AES-256-GCM) и Recovery Secret', async () => {
  const password = 'Test-Master-Password-2026!';
  const salt = crypto.getRandomValues(new Uint8Array(16));

  // Проверка отклонения слишком малого числа итераций (< 100 000)
  await assert.rejects(async () => {
    await deriveKekFromPassword(password, salt, 5000);
  });

  // Создание полного ключевого набора хранилища (100 000 итераций)
  const { dek, vaultMeta, recoverySecret } = await createVaultKeyBundle(password, 100000);
  assert.ok(recoverySecret.startsWith('CPV1-RECOVERY:'));
  assert.equal(vaultMeta.kdf.algorithm, 'PBKDF2');
  assert.equal(vaultMeta.kdf.hash, 'SHA-256');
  assert.equal(vaultMeta.wrappedKey.algorithm, 'AES-256-GCM');

  // Шифруем фото исходным DEK
  const packed = await packPhotoContainer(SAMPLE_JPEG, dek, {
    name: 'vacation.jpg',
    mimeType: 'image/jpeg',
  });

  // Восстанавливаем DEK из строки Recovery Secret и пароля в «чистом состоянии»
  const parsedMeta = importRecoverySecret(recoverySecret);
  assert.equal(parsedMeta.kdf.saltBase64, vaultMeta.kdf.saltBase64);

  const { dek: restoredDek } = await unlockVaultKeyBundle(password, recoverySecret);
  const unpacked = await unpackPhotoContainer(packed.packet, restoredDek);

  assert.equal(unpacked.metadata.name, 'vacation.jpg');
  assert.equal(unpacked.sha256, await computeSha256Hex(SAMPLE_JPEG));
  assert.deepEqual(unpacked.data, SAMPLE_JPEG);

  // Попытка восстановления с неверным паролем обязана завершиться ошибкой
  await assert.rejects(async () => {
    await unlockVaultKeyBundle('Wrong-Password-123!', recoverySecret);
  });
});

test('5. Клиентский предохранитель безопасности в адаптерах хранилища блокирует отправку открытых фото', async () => {
  // Прямая проверка предохранителя
  assert.throws(() => {
    assertClientSideCpv1Safety(SAMPLE_JPEG);
  }, /UNENCRYPTED_MEDIA_REJECTED/);

  assert.throws(() => {
    assertClientSideCpv1Safety(SAMPLE_PNG);
  }, /UNENCRYPTED_MEDIA_REJECTED/);

  // Проверка блокировки внутри обоих адаптеров до отправки в сеть
  const sandboxAdapter = new SandboxRestAdapter('http://127.0.0.1:59999/api/sandbox/files');
  await assert.rejects(async () => {
    await sandboxAdapter.uploadFile('leak.jpg', SAMPLE_JPEG);
  }, /UNENCRYPTED_MEDIA_REJECTED/);

  const gdriveAdapter = new GoogleDriveAdapter('mock-token');
  await assert.rejects(async () => {
    await gdriveAdapter.uploadFile('leak.png', SAMPLE_PNG);
  }, /UNENCRYPTED_MEDIA_REJECTED/);

  // Проверка автоматического создания папки "CryptoPhotos_Vault" в GoogleDriveAdapter
  const origFetch = globalThis.fetch;
  try {
    let createFolderCalled = false;
    globalThis.fetch = async (url, opts = {}) => {
      if (String(url).includes('drive/v3/files?q=')) {
        return new Response(JSON.stringify({ files: [] }), { status: 200 });
      }
      if (String(url).includes('drive/v3/files?fields=id,name,createdTime') && opts.method === 'POST') {
        createFolderCalled = true;
        const body = JSON.parse(opts.body);
        assert.equal(body.name, 'CryptoPhotos_Vault');
        assert.equal(body.mimeType, 'application/vnd.google-apps.folder');
        return new Response(JSON.stringify({ id: 'folder_123', name: 'CryptoPhotos_Vault' }), { status: 200 });
      }
      return new Response('{}', { status: 200 });
    };
    const folderInfo = await gdriveAdapter.ensureVaultFolder();
    assert.equal(createFolderCalled, true);
    assert.equal(folderInfo.id, 'folder_123');
    assert.equal(folderInfo.name, 'CryptoPhotos_Vault');
    assert.equal(folderInfo.created, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('6. Серверная валидация буфера inspectUploadedBuffer: блокировка JPEG/PNG и проверка CPV1', async () => {
  const rawJpegCheck = inspectUploadedBuffer(Buffer.from(SAMPLE_JPEG));
  assert.equal(rawJpegCheck.ok, false);
  assert.equal(rawJpegCheck.code, 'UNENCRYPTED_MEDIA_REJECTED');
  assert.equal(rawJpegCheck.error, 'PLAINTEXT_JPEG_REJECTED');

  const rawPngCheck = inspectUploadedBuffer(Buffer.from(SAMPLE_PNG));
  assert.equal(rawPngCheck.ok, false);
  assert.equal(rawPngCheck.code, 'UNENCRYPTED_MEDIA_REJECTED');
  assert.equal(rawPngCheck.error, 'PLAINTEXT_PNG_REJECTED');

  const dek = await generateDek();
  const encrypted = await encryptCpv1(SAMPLE_JPEG, dek);
  const encCheck = inspectUploadedBuffer(Buffer.from(encrypted));
  assert.equal(encCheck.ok, true);
});

test('7. Полный интеграционный тест с сервером api/server.js (Sandbox REST, CSRF, OAuth и восстановление с нуля)', async (t) => {
  process.env.LOG_SILENT = '1';
  resetSandboxState();

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  // 7.1. Проверка GET /api/health
  const healthRes = await fetch(`${baseUrl}/api/health`);
  assert.equal(healthRes.status, 200);
  const healthData = await healthRes.json();
  assert.equal(healthData.status, 'ok');
  assert.equal(typeof healthData.uptimeSec, 'number');

  // 7.2. Попытка загрузить открытый JPEG в POST /api/sandbox/files -> отвергается (400 UNENCRYPTED_MEDIA_REJECTED)
  const rejectJpegRes = await fetch(`${baseUrl}/api/sandbox/files`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: SAMPLE_JPEG,
  });
  assert.equal(rejectJpegRes.status, 400);
  const rejectJpegBody = await rejectJpegRes.json();
  assert.equal(rejectJpegBody.code, 'UNENCRYPTED_MEDIA_REJECTED');
  assert.equal(rejectJpegBody.reason, 'PLAINTEXT_JPEG_REJECTED');

  // Попытка загрузить открытый PNG -> отвергается
  const rejectPngRes = await fetch(`${baseUrl}/api/sandbox/files`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: SAMPLE_PNG,
  });
  assert.equal(rejectPngRes.status, 400);
  const rejectPngBody = await rejectPngRes.json();
  assert.equal(rejectPngBody.code, 'UNENCRYPTED_MEDIA_REJECTED');

  // Убеждаемся, что ни один открытый файл не сохранился в песочнице
  const emptyListRes = await fetch(`${baseUrl}/api/sandbox/files`);
  const emptyList = await emptyListRes.json();
  assert.equal(emptyList.files.length, 0);

  // 7.3. Полный цикл: создание хранилища, загрузка валидного CPV1 контейнера и восстановление в чистом браузере
  const adapter = new SandboxRestAdapter(`${baseUrl}/api/sandbox/files`, `${baseUrl}/api/sandbox/vault`);
  const masterPassword = 'Coursework-DevOps-Restore-Password!';

  // Клиент 1 создает ключи, сохраняет vault-meta и загружает зашифрованное фото
  const { dek: client1Dek, vaultMeta } = await createVaultKeyBundle(masterPassword, 100000);
  await adapter.saveVaultMeta(vaultMeta);

  const { packet, sha256: origSha256 } = await packPhotoContainer(SAMPLE_JPEG, client1Dek, {
    name: 'mountain_view.jpg',
    mimeType: 'image/jpeg',
  });

  const uploadInfo = await adapter.uploadFile('mountain_view.jpg.cpv1', packet, { sha256: origSha256 });
  assert.ok(uploadInfo.id);
  assert.equal(uploadInfo.size, packet.byteLength);

  // Имитация «чистого браузера» (Клиент 2 знает только пароль и URL сервера)
  const remoteVaultMeta = await adapter.loadVaultMeta();
  assert.ok(remoteVaultMeta);
  const { dek: restoredDek } = await unlockVaultKeyBundle(masterPassword, remoteVaultMeta);

  const filesList = await adapter.listFiles();
  assert.equal(filesList.length, 1);
  assert.equal(filesList[0].id, uploadInfo.id);

  const downloadedPacket = await adapter.downloadFile(uploadInfo.id);
  const unpacked = await unpackPhotoContainer(downloadedPacket, restoredDek);
  assert.equal(unpacked.metadata.name, 'mountain_view.jpg');
  assert.equal(unpacked.sha256, origSha256);
  assert.deepEqual(unpacked.data, SAMPLE_JPEG);

  // Удаление файла
  const delResult = await adapter.deleteFile(uploadInfo.id);
  assert.equal(delResult.deleted, true);
  const afterDelList = await adapter.listFiles();
  assert.equal(afterDelList.length, 0);

  // 7.4. Проверка CSRF-защиты и Google OAuth 2.0 endpoints
  // Запрос к POST /api/auth/google/callback без CSRF-токена и заголовков -> 403 Forbidden
  const csrfFailRes = await fetch(`${baseUrl}/api/auth/google/callback`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: 'test_oauth_code' }),
  });
  assert.equal(csrfFailRes.status, 403);
  const csrfFailData = await csrfFailRes.json();
  assert.equal(csrfFailData.error, 'CSRF_VALIDATION_FAILED');

  // Получение валидного CSRF-токена и ссылки Google OAuth 2.0
  const oauthUrlRes = await fetch(`${baseUrl}/api/auth/google/url`);
  assert.equal(oauthUrlRes.status, 200);
  const oauthUrlData = await oauthUrlRes.json();
  assert.ok(oauthUrlData.url.includes('drive.file'));
  assert.ok(oauthUrlData.state);

  // Обмен кода с валидным CSRF state -> 200 OK
  const oauthCallbackRes = await fetch(`${baseUrl}/api/auth/google/callback`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': oauthUrlData.state,
    },
    body: JSON.stringify({ code: 'valid_auth_code_123', state: oauthUrlData.state }),
  });
  assert.equal(oauthCallbackRes.status, 200);
  const oauthTokens = await oauthCallbackRes.json();
  assert.ok(oauthTokens.accessToken);
  assert.equal(oauthTokens.scope, 'https://www.googleapis.com/auth/drive.file');

  // Обновление токена через POST /api/auth/google/refresh с CSRF-токеном -> 200 OK
  const refreshRes = await fetch(`${baseUrl}/api/auth/google/refresh`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': oauthUrlData.state,
    },
    body: JSON.stringify({ state: oauthUrlData.state }),
  });
  assert.equal(refreshRes.status, 200);
  const refreshData = await refreshRes.json();
  assert.ok(refreshData.accessToken);

  // Проверка выхода из сессии POST /api/auth/logout с CSRF-токеном -> 200 OK
  const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': oauthUrlData.state,
    },
    body: JSON.stringify({ state: oauthUrlData.state }),
  });
  assert.equal(logoutRes.status, 200);
  const logoutData = await logoutRes.json();
  assert.equal(logoutData.loggedOut, true);

  // Проверка защиты GET /api/auth/google/callback от поддельного state (редирект с auth_error=csrf_failed)
  const badRedirectRes = await fetch(`${baseUrl}/api/auth/google/callback?code=abc&state=forged_state`, {
    redirect: 'manual',
  });
  assert.equal(badRedirectRes.status, 302);
  assert.ok((badRedirectRes.headers.get('location') || '').includes('auth_error=csrf_failed'));

  // Проверка гранулярных прав Google OAuth (drive.file) и ссылки повторного запроса разрешений (?reconsent=1)
  assert.equal(hasRequiredDriveScope('openid email profile'), false);
  assert.equal(hasRequiredDriveScope('openid email https://www.googleapis.com/auth/drive.file'), true);
  assert.equal(hasRequiredDriveScope(''), false);

  const reconsentRes = await fetch(`${baseUrl}/api/auth/google/url?reconsent=1`);
  assert.equal(reconsentRes.status, 200);
  const reconsentData = await reconsentRes.json();
  assert.equal(reconsentData.reconsent, true);
  assert.ok(reconsentData.url.includes('prompt=consent'));
  assert.ok(!reconsentData.url.includes('select_account'));
});

test('8. Парсинг реальной даты съёмки (EXIF DateTimeOriginal + модель камеры + имя файла) для таймлайна', () => {
  // Собираем валидный минимальный JPEG с APP1 EXIF сегментом (Little-Endian "II"):
  // IFD0: Model (0x0110) = "iPhone 15 Pro\0", ExifIFD (0x8769) -> DateTimeOriginal (0x9003) = "2024:07:15 18:30:45\0"
  const modelStr = 'iPhone 15 Pro\0';
  const dateStr = '2024:07:15 18:30:45\0';
  const tiff = new Uint8Array(128);
  const tv = new DataView(tiff.buffer);
  // TIFF header: "II", 0x002A, offset to IFD0 = 8
  tiff[0] = 0x49; tiff[1] = 0x49;
  tv.setUint16(2, 0x002a, true);
  tv.setUint32(4, 8, true);
  // IFD0 at offset 8: 2 entries
  tv.setUint16(8, 2, true);
  // Entry 1 (offset 10): Model 0x0110, ASCII (2), len 14, value at offset 40
  tv.setUint16(10, 0x0110, true);
  tv.setUint16(12, 2, true);
  tv.setUint32(14, modelStr.length, true);
  tv.setUint32(18, 40, true);
  // Entry 2 (offset 22): ExifIFDPointer 0x8769, LONG (4), count 1, value = offset 60
  tv.setUint16(22, 0x8769, true);
  tv.setUint16(24, 4, true);
  tv.setUint32(26, 1, true);
  tv.setUint32(30, 60, true);
  // Next IFD = 0 (offset 34)
  tv.setUint32(34, 0, true);
  // Model string at offset 40
  for (let i = 0; i < modelStr.length; i++) tiff[40 + i] = modelStr.charCodeAt(i);
  // Exif SubIFD at offset 60: 1 entry
  tv.setUint16(60, 1, true);
  // Entry 1 (offset 62): DateTimeOriginal 0x9003, ASCII (2), len 20, value at offset 80
  tv.setUint16(62, 0x9003, true);
  tv.setUint16(64, 2, true);
  tv.setUint32(66, dateStr.length, true);
  tv.setUint32(70, 80, true);
  tv.setUint32(74, 0, true);
  // Date string at offset 80
  for (let i = 0; i < dateStr.length; i++) tiff[80 + i] = dateStr.charCodeAt(i);

  // Оборачиваем в JPEG: FF D8 + FF E1 + length + "Exif\0\0" + tiff + FF D9
  const app1Len = 2 + 6 + tiff.length;
  const jpeg = new Uint8Array(2 + 2 + app1Len + 2);
  const jv = new DataView(jpeg.buffer);
  jpeg[0] = 0xff; jpeg[1] = 0xd8;
  jpeg[2] = 0xff; jpeg[3] = 0xe1;
  jv.setUint16(4, app1Len, false);
  jpeg.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 6);
  jpeg.set(tiff, 12);
  jpeg[jpeg.length - 2] = 0xff;
  jpeg[jpeg.length - 1] = 0xd9;

  const parsed = parseExifMetadata(jpeg);
  assert.equal(parsed.dateSource, 'exif_original');
  assert.equal(parsed.camera, 'iPhone 15 Pro');
  assert.ok(parsed.takenAt);
  const d = new Date(parsed.takenAt);
  assert.equal(d.getFullYear(), 2024);
  assert.equal(d.getMonth(), 6); // Июль (0-indexed)
  assert.equal(d.getDate(), 15);

  // Проверка парсинга PNG eXIf и tIME
  const pngSig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const pngChunk = new Uint8Array(pngSig.length + 12 + tiff.length + 12);
  const pv = new DataView(pngChunk.buffer);
  pngChunk.set(pngSig, 0);
  pv.setUint32(8, tiff.length, false);
  pngChunk.set([0x65, 0x58, 0x49, 0x66], 12); // "eXIf"
  pngChunk.set(tiff, 16);
  // IEND
  const iendPos = 16 + tiff.length + 4;
  pv.setUint32(iendPos, 0, false);
  pngChunk.set([0x49, 0x45, 0x4e, 0x44], iendPos + 4);
  const parsedPng = parseExifMetadata(pngChunk);
  assert.equal(parsedPng.dateSource, 'exif_original');
  assert.equal(new Date(parsedPng.takenAt).getFullYear(), 2024);

  // Проверка парсинга WebP EXIF (RIFF....WEBP + EXIF chunk)
  const webp = new Uint8Array(12 + 8 + tiff.length);
  const wv = new DataView(webp.buffer);
  webp.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  wv.setUint32(4, webp.length - 8, true);
  webp.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  webp.set([0x45, 0x58, 0x49, 0x46], 12); // EXIF
  wv.setUint32(16, tiff.length, true);
  webp.set(tiff, 20);
  const parsedWebp = parseExifMetadata(webp);
  assert.equal(parsedWebp.dateSource, 'exif_original');
  assert.equal(new Date(parsedWebp.takenAt).getFullYear(), 2024);

  // Проверка парсинга JPEG XMP
  const xmpXml =
    'http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:RDF exif:DateTimeOriginal="2023-04-12T10:20:30+05:00"/></x:xmpmeta>';
  const xmpBytes = new TextEncoder().encode(xmpXml);
  const xmpJpeg = new Uint8Array(2 + 2 + 2 + xmpBytes.length + 2);
  const xjv = new DataView(xmpJpeg.buffer);
  xmpJpeg[0] = 0xff; xmpJpeg[1] = 0xd8;
  xmpJpeg[2] = 0xff; xmpJpeg[3] = 0xe1;
  xjv.setUint16(4, 2 + xmpBytes.length, false);
  xmpJpeg.set(xmpBytes, 6);
  xmpJpeg[xmpJpeg.length - 2] = 0xff;
  xmpJpeg[xmpJpeg.length - 1] = 0xd9;
  const parsedXmp = parseExifMetadata(xmpJpeg);
  assert.equal(parsedXmp.dateSource, 'xmp');
  assert.equal(new Date(parsedXmp.takenAt).getUTCFullYear(), 2023);
  assert.equal(new Date(parsedXmp.takenAt).getUTCMonth(), 3); // Апрель

  // Проверка парсинга даты из всех популярных имен файлов смартфонов и мессенджеров
  const d1 = new Date(parseDateFromFilename('IMG_20230905_142211.jpg'));
  assert.equal(d1.getFullYear(), 2023);
  assert.equal(d1.getMonth(), 8);
  assert.equal(d1.getDate(), 5);

  const d2 = new Date(parseDateFromFilename('WhatsApp Image 2025-02-19 at 09.15.30.jpeg'));
  assert.equal(d2.getFullYear(), 2025);
  assert.equal(d2.getMonth(), 1);
  assert.equal(d2.getDate(), 19);

  const d3 = new Date(parseDateFromFilename('IMG-20240715-WA0003.jpg'));
  assert.equal(d3.getFullYear(), 2024);
  assert.equal(d3.getMonth(), 6);
  assert.equal(d3.getDate(), 15);

  const d4 = new Date(parseDateFromFilename('PXL_20250310_142211123.MP.jpg'));
  assert.equal(d4.getFullYear(), 2025);
  assert.equal(d4.getMonth(), 2);
  assert.equal(d4.getDate(), 10);

  const d5 = new Date(parseDateFromFilename('Screenshot_2024-08-22-17-45-12-456_com.whatsapp.png'));
  assert.equal(d5.getFullYear(), 2024);
  assert.equal(d5.getMonth(), 7);
  assert.equal(d5.getDate(), 22);

  const d6 = new Date(parseDateFromFilename('Снимок экрана 2025-01-14 134522.png'));
  assert.equal(d6.getFullYear(), 2025);
  assert.equal(d6.getMonth(), 0);
  assert.equal(d6.getDate(), 14);

  const d7 = new Date(parseDateFromFilename('FB_IMG_1715862345123.jpg'));
  assert.equal(d7.getUTCFullYear(), 2024);
  assert.equal(d7.getUTCMonth(), 4);

  const d8 = new Date(parseDateFromFilename('Фото 15.07.2024.jpg'));
  assert.equal(d8.getFullYear(), 2024);
  assert.equal(d8.getMonth(), 6);
  assert.equal(d8.getDate(), 15);

  // Android Photo Picker MediaStore ID (10 цифр) НЕ должен ошибочно распознаваться как дата
  assert.equal(parseDateFromFilename('1000048291.jpg'), null);
});

test('9. Зашифрованный индекс галереи (CPV1-INDEX), зашифрованные миниатюры и ленивая загрузка оригинала', async (t) => {
  process.env.LOG_SILENT = '1';
  resetSandboxState();

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const adapter = new SandboxRestAdapter(`${baseUrl}/api/sandbox/files`, `${baseUrl}/api/sandbox/vault`);

  const { dek } = await createVaultKeyBundle('IndexTestPass#2026', 100000);

  // 1. Загружаем зашифрованную миниатюру и зашифрованный оригинал
  const tinyThumb = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x01, 0x02, 0x03, 0xff, 0xd9]);
  const { packet: thumbPacket } = await packPhotoContainer(tinyThumb, dek, {
    name: 'thumb.jpg',
    mimeType: 'image/jpeg',
    timestamp: '2024-07-15T18:30:45.000Z',
  });
  const thumbInfo = await adapter.uploadThumbnail(thumbPacket);
  assert.ok(thumbInfo.id);
  assert.equal(thumbInfo.kind, 'thumb');

  const { packet: origPacket, metadata: origMeta } = await packPhotoContainer(SAMPLE_JPEG, dek, {
    name: 'IMG_20240715_183045.jpg',
    mimeType: 'image/jpeg',
    timestamp: '2024-07-15T18:30:45.000Z',
    album: 'Отпуск',
    camera: 'iPhone 15 Pro',
  });
  const origInfo = await adapter.uploadFile('cpv1_orig.cpv1', origPacket, { kind: 'photo' });

  // 2. listFiles() обязан возвращать ТОЛЬКО оригиналы (без миниатюр)
  const filesList = await adapter.listFiles();
  assert.equal(filesList.length, 1);
  assert.equal(filesList[0].id, origInfo.id);

  // 3. Шифруем и сохраняем индекс галереи gallery-index.cpv1 (открытый JSON должен отклоняться)
  const badIndexRes = await fetch(`${baseUrl}/api/sandbox/index`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: Buffer.from('{"plaintext":"forbidden"}'),
  });
  assert.equal(badIndexRes.status, 400);

  const encryptedIndex = await packGalleryIndex(
    {
      entries: {
        [origInfo.id]: {
          id: origInfo.id,
          storageName: origInfo.name,
          thumbId: thumbInfo.id,
          encryptedSize: origPacket.byteLength,
          metadata: origMeta,
        },
      },
    },
    dek
  );
  await adapter.saveGalleryIndex(encryptedIndex);

  // 4. Имитация открытия в новой вкладке: загружаем ТОЛЬКО индекс и миниатюру, оригинал НЕ трогаем
  const loadedIndexBytes = await adapter.loadGalleryIndex();
  const unpackedIndex = await unpackGalleryIndex(loadedIndexBytes, dek);
  assert.equal(unpackedIndex.format, 'CPV1-INDEX');
  assert.equal(unpackedIndex.entries[origInfo.id].metadata.timestamp, '2024-07-15T18:30:45.000Z');
  assert.equal(unpackedIndex.entries[origInfo.id].thumbId, thumbInfo.id);

  const loadedThumbBytes = await adapter.downloadFile(thumbInfo.id);
  const unpackedThumb = await unpackPhotoContainer(loadedThumbBytes, dek);
  assert.deepEqual(unpackedThumb.data, tinyThumb);

  // 5. Полная очистка удаляет и оригиналы, и миниатюры, и зашифрованный индекс
  await adapter.deleteAllVaultData();
  assert.equal((await adapter.listFiles()).length, 0);
  assert.equal(await adapter.loadGalleryIndex(), null);
});

test('10. Защита от перезаписи vault-meta.json и проверка соответствия ключа при восстановлении', async (t) => {
  process.env.LOG_SILENT = '1';
  resetSandboxState();

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const adapter = new SandboxRestAdapter(`${baseUrl}/api/sandbox/files`, `${baseUrl}/api/sandbox/vault`);

  // 1. Создаём исходное хранилище #1 и сохраняем фото + индекс
  const { dek: dek1, vaultMeta: meta1 } = await createVaultKeyBundle('OriginalPass#1', 100000);
  await adapter.saveVaultMeta(meta1, { overwriteExisting: false });

  const { packet: photo1 } = await packPhotoContainer(SAMPLE_JPEG, dek1, { name: 'safe.jpg' });
  const uploaded = await adapter.uploadFile('safe.cpv1', photo1);
  const index1 = await packGalleryIndex({ entries: { [uploaded.id]: { id: uploaded.id } } }, dek1);
  await adapter.saveGalleryIndex(index1);

  // 2. Попытка создать новое хранилище поверх существующего (overwriteExisting: false) обязана быть заблокирована (409)
  const { dek: foreignDek, vaultMeta: foreignMeta } = await createVaultKeyBundle('ForeignPass#2', 100000);
  await assert.rejects(
    async () => adapter.saveVaultMeta(foreignMeta, { overwriteExisting: false }),
    /VAULT_META_ALREADY_EXISTS/
  );

  // Убеждаемся, что исходный vault-meta.json на сервере НЕ был перезаписан
  const stillOriginal = await adapter.loadVaultMeta();
  assert.equal(stillOriginal.wrappedKey.ciphertextBase64, meta1.wrappedKey.ciphertextBase64);

  // 3. Проверка чужого/устаревшего ключа перед восстановлением обязана провалиться на индексе и фото
  const remoteIndex = await adapter.loadGalleryIndex();
  await assert.rejects(async () => unpackGalleryIndex(remoteIndex, foreignDek));
  const remotePhoto = await adapter.downloadFile(uploaded.id);
  await assert.rejects(async () => decryptCpv1(remotePhoto, foreignDek));

  // 4. Явная смена пароля (overwriteExisting: true) корректно обновляет vault-meta и сохраняет доступ к фото
  const { vaultMeta: rewrappedMeta } = await rewrapVaultKeyBundle(dek1, 'NewStrongPass#3', 100000);
  await adapter.saveVaultMeta(rewrappedMeta, { overwriteExisting: true });
  const updatedMeta = await adapter.loadVaultMeta();
  const { dek: restoredDek } = await unlockVaultKeyBundle('NewStrongPass#3', updatedMeta);
  const unpacked = await unpackPhotoContainer(remotePhoto, restoredDek);
  assert.deepEqual(unpacked.data, SAMPLE_JPEG);

  // 5. Прямой аварийный ключ CPV1-KEY:... восстанавливает доступ БЕЗ старого пароля, а чужой ключ отвергается
  const masterKeyStr = await exportMasterRecoveryKey(dek1);
  assert.ok(masterKeyStr.startsWith('CPV1-KEY:'));
  const recoveredDekNoPass = await importMasterRecoveryKey(masterKeyStr);
  const unpackedNoPass = await unpackPhotoContainer(remotePhoto, recoveredDekNoPass);
  assert.deepEqual(unpackedNoPass.data, SAMPLE_JPEG);

  const foreignMasterKeyStr = await exportMasterRecoveryKey(foreignDek);
  const importedForeignDek = await importMasterRecoveryKey(foreignMasterKeyStr);
  await assert.rejects(async () => unpackGalleryIndex(remoteIndex, importedForeignDek));
});
