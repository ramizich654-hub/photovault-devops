import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CPV1_AAD,
  deriveKekFromPassword,
  generateDek,
  wrapDek,
  unwrapDek,
  createVaultKeyBundle,
  unlockVaultKeyBundle,
  exportRecoverySecret,
  importRecoverySecret,
  encryptCpv1,
  decryptCpv1,
  packPhotoContainer,
  unpackPhotoContainer,
  computeSha256Hex,
} from '../web/src/crypto/cpv1.js';
import {
  SandboxRestAdapter,
  GoogleDriveAdapter,
  assertClientSideCpv1Safety,
} from '../web/src/storage/storage-adapter.js';
import { server, inspectUploadedBuffer, resetSandboxState } from '../api/server.js';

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
});
