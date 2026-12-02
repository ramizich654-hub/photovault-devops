/**
 * Паттерн «Адаптер хранилища» (Storage Adapter) с двумя реализациями:
 * 1. GoogleDriveAdapter (GoogleDriveStorageAdapter) — прямая работа из браузера с Google Drive REST API v3
 *    (область доступа drive.file) через fetch и CORS. Автоматически находит или создает папку
 *    "CryptoPhotos_Vault" в Google Drive пользователя, поддерживает multipart и resumable upload (> 4 МБ),
 *    пагинацию (nextPageToken), обновление vault-meta.json на месте и автоповтор при истечении токена (401).
 * 2. SandboxRestAdapter (SandboxStorageAdapter) — работа с локальным тестовым хранилищем через эндпоинты
 *    бэкенда (/api/sandbox/files и /api/sandbox/vault) для автотестов в CI/CD и локального демо-режима.
 *
 * Клиентский предохранитель безопасности (assertClientSideCpv1Safety):
 * Оба адаптера перед отправкой любых файлов по сети проверяют, что буфер начинается с байтов "CPV1\x01"
 * и НЕ начинается с сигнатур открытого JPEG (FF D8 FF), PNG (89 50 4E 47), GIF (47 49 46) или WebP.
 */

import { inspectCpv1Buffer, toUint8Array } from '../crypto/cpv1.js';

export const DEFAULT_VAULT_FOLDER_NAME = 'CryptoPhotos_Vault';
const MULTIPART_MAX_BYTES = 4 * 1024 * 1024; // 4 МБ (выше — Google Drive resumable upload)

/**
 * Клиентский предохранитель безопасности:
 * Блокирует отправку незашифрованных изображений еще до выполнения сетевого запроса fetch().
 */
export function assertClientSideCpv1Safety(bufferOrUint8) {
  const bytes = toUint8Array(bufferOrUint8);
  const check = inspectCpv1Buffer(bytes);
  if (!check.ok) {
    const err = new Error(`CLIENT_SECURITY_FUSE_BLOCKED: ${check.code} (${check.reason || check.error})`);
    err.code = check.code;
    err.reason = check.reason || check.error;
    throw err;
  }
  return bytes;
}

function createDriveHttpError(prefix, status) {
  const err = new Error(`${prefix}_${status}`);
  err.status = status;
  if (status === 403) err.code = 'DRIVE_PERMISSION_REQUIRED';
  return err;
}

/**
 * Адаптер для прямой работы из браузера с Google Drive REST API v3 (scope: drive.file).
 * Все файлы (.cpv1 и vault-meta.json) автоматически помещаются в папку "CryptoPhotos_Vault".
 */
export class GoogleDriveAdapter {
  /**
   * @param {(() => Promise<string>) | string} getAccessTokenFn функция получения свежего access_token или сам токен
   * @param {string} folderName имя папки сейфа в Google Drive (по умолчанию "CryptoPhotos_Vault")
   * @param {{ onUnauthorized?: () => Promise<string | null> }} options доп. опции (обновление истекшего токена)
   */
  constructor(getAccessTokenFn, folderName = DEFAULT_VAULT_FOLDER_NAME, options = {}) {
    if (typeof getAccessTokenFn === 'string') {
      const staticToken = getAccessTokenFn;
      this.getAccessToken = async () => staticToken;
    } else if (typeof getAccessTokenFn === 'function') {
      this.getAccessToken = getAccessTokenFn;
    } else {
      this.getAccessToken = async () => {
        throw new Error('GOOGLE_ACCESS_TOKEN_NOT_PROVIDED');
      };
    }
    this.onUnauthorized = typeof options.onUnauthorized === 'function' ? options.onUnauthorized : null;
    this.vaultFolderName = folderName || DEFAULT_VAULT_FOLDER_NAME;
    this.vaultFolderId = null;
    this.vaultMetaFileId = null;
    this.vaultMetaFileName = 'vault-meta.json';
    this.galleryIndexFileId = null;
    this.galleryIndexFileName = 'gallery-index.cpv1';
    this.lastFolderTotalBytes = 0;
    this.lastFolderAuxBytes = 0;
    this.lastThumbSizes = new Map();
  }

  /**
   * Сбрасывает кэшированные ID папки, файла ключей и индекса галереи (при смене аккаунта Google).
   */
  resetFolderCache() {
    this.vaultFolderId = null;
    this.vaultMetaFileId = null;
    this.galleryIndexFileId = null;
    this.lastFolderTotalBytes = 0;
    this.lastFolderAuxBytes = 0;
    this.lastThumbSizes.clear();
  }

  /**
   * Возвращает ссылку на папку в веб-интерфейсе Google Диска.
   */
  getFolderUrl() {
    return this.vaultFolderId
      ? `https://drive.google.com/drive/folders/${encodeURIComponent(this.vaultFolderId)}`
      : null;
  }

  /**
   * Выполняет авторизованный запрос к Google Drive API с автоматическим 1-кратным обновлением токена при HTTP 401.
   */
  async authorizedFetch(url, optionsFactory) {
    let token = await this.getAccessToken();
    const buildOptions = (tok) => {
      const opts = typeof optionsFactory === 'function' ? optionsFactory(tok) : { ...(optionsFactory || {}) };
      opts.headers = {
        ...(opts.headers || {}),
        Authorization: `Bearer ${tok}`,
      };
      return opts;
    };

    let res = await fetch(url, buildOptions(token));
    if (res.status === 401 && this.onUnauthorized) {
      const refreshed = await this.onUnauthorized();
      if (refreshed) {
        token = refreshed;
        res = await fetch(url, buildOptions(token));
      }
    }
    return res;
  }

  /**
   * Ищет папку "CryptoPhotos_Vault" в Google Drive пользователя.
   * Если папка еще не существует — автоматически создает её и запоминает folderId.
   */
  async ensureVaultFolder() {
    if (this.vaultFolderId) {
      return {
        id: this.vaultFolderId,
        name: this.vaultFolderName,
        created: false,
      };
    }

    const escapedName = this.vaultFolderName.replace(/'/g, "\\'");
    const q = encodeURIComponent(
      `name = '${escapedName}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false`
    );
    const searchUrl = `https://www.googleapis.com/drive/v3/files?q=${q}&pageSize=1&orderBy=createdTime%20desc&fields=files(id,name,createdTime)`;

    const searchRes = await this.authorizedFetch(searchUrl, { method: 'GET' });
    if (!searchRes.ok) {
      throw createDriveHttpError('GDRIVE_FOLDER_SEARCH_FAILED', searchRes.status);
    }

    const searchData = await searchRes.json();
    if (Array.isArray(searchData.files) && searchData.files.length > 0) {
      this.vaultFolderId = searchData.files[0].id;
      return {
        id: this.vaultFolderId,
        name: searchData.files[0].name,
        created: false,
      };
    }

    // Папка не найдена — автоматически создаем папку "CryptoPhotos_Vault" в Google Drive
    const createRes = await this.authorizedFetch(
      'https://www.googleapis.com/drive/v3/files?fields=id,name,createdTime',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=UTF-8',
        },
        body: JSON.stringify({
          name: this.vaultFolderName,
          mimeType: 'application/vnd.google-apps.folder',
        }),
      }
    );

    if (!createRes.ok) {
      throw createDriveHttpError('GDRIVE_FOLDER_CREATE_FAILED', createRes.status);
    }

    const createdFolder = await createRes.json();
    this.vaultFolderId = createdFolder.id;
    return {
      id: this.vaultFolderId,
      name: createdFolder.name || this.vaultFolderName,
      created: true,
    };
  }

  /**
   * Загружает зашифрованный контейнер .cpv1 строго внутрь папки "CryptoPhotos_Vault" в Google Drive.
   * Для файлов <= 4 МБ использует multipart upload; для крупных фото (> 4 МБ) — resumable upload.
   */
  async uploadFile(name, cpv1Uint8Array, extraMeta = {}) {
    // Клиентский предохранитель обязан срабатывать ДО любых сетевых обращений
    const safeBytes = assertClientSideCpv1Safety(cpv1Uint8Array);
    const folder = await this.ensureVaultFolder();
    const safeName = name.endsWith('.cpv1') || name.endsWith('.enc') ? name : `${name}.cpv1`;

    // Zero-Knowledge: на Google Диск отправляем только зашифрованный блоб без открытых метаданных, дат и SHA-256 оригинала
    const kind = extraMeta.kind === 'thumb' ? 'thumb' : extraMeta.kind === 'index' ? 'index' : 'photo';
    const metadata = {
      name: safeName,
      mimeType: 'application/octet-stream',
      parents: [folder.id],
      appProperties: {
        format: 'CPV1',
        kind,
      },
    };

    // Крупные фотографии (> 4 МБ) загружаем через Google Drive Resumable Upload API
    if (safeBytes.byteLength > MULTIPART_MAX_BYTES) {
      const initRes = await this.authorizedFetch(
        'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,name,mimeType,size,createdTime,parents,appProperties',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json; charset=UTF-8',
            'X-Upload-Content-Type': 'application/octet-stream',
            'X-Upload-Content-Length': String(safeBytes.byteLength),
          },
          body: JSON.stringify(metadata),
        }
      );

      if (!initRes.ok) {
        throw createDriveHttpError('GDRIVE_RESUMABLE_INIT_FAILED', initRes.status);
      }

      const uploadUrl = initRes.headers.get('Location');
      if (!uploadUrl) {
        throw new Error('GDRIVE_RESUMABLE_MISSING_LOCATION');
      }

      const putRes = await fetch(uploadUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/octet-stream',
        },
        body: new Blob([safeBytes], { type: 'application/octet-stream' }),
      });

      if (!putRes.ok) {
        throw new Error(`GDRIVE_RESUMABLE_PUT_FAILED_${putRes.status}`);
      }
      return putRes.json();
    }

    // Стандартная быстрая multipart-загрузка для файлов <= 4 МБ
    const boundary = '-------cpv1_boundary_' + crypto.randomUUID();
    const metaPart =
      `--${boundary}\r\n` +
      `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
      `${JSON.stringify(metadata)}\r\n` +
      `--${boundary}\r\n` +
      `Content-Type: application/octet-stream\r\n\r\n`;
    const closePart = `\r\n--${boundary}--`;

    const res = await this.authorizedFetch(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,mimeType,size,createdTime,parents,appProperties',
      () => ({
        method: 'POST',
        headers: {
          'Content-Type': `multipart/related; boundary=${boundary}`,
        },
        body: new Blob([metaPart, safeBytes, closePart]),
      })
    );

    if (!res.ok) {
      throw createDriveHttpError('GDRIVE_UPLOAD_FAILED', res.status);
    }
    return res.json();
  }

  /**
   * Загружает зашифрованную миниатюру .cpv1 (созданную в браузере) в папку CryptoPhotos_Vault.
   */
  async uploadThumbnail(cpv1Uint8Array) {
    const thumbName = `cpv1_thumb_${crypto.randomUUID()}.cpv1`;
    return this.uploadFile(thumbName, cpv1Uint8Array, { kind: 'thumb' });
  }

  /**
   * Алиас для обратной совместимости со старыми вызовами.
   */
  async putEncryptedObject(name, cpv1Uint8Array, extraMeta = {}) {
    return this.uploadFile(name, cpv1Uint8Array, extraMeta);
  }

  /**
   * Возвращает полный список зашифрованных оригиналов фотографий .cpv1 / .enc из папки "CryptoPhotos_Vault"
   * (исключая vault-meta.json, gallery-index.cpv1 и зашифрованные миниатюры cpv1_thumb_*)
   * и параллельно подсчитывает суммарный вес всех файлов внутри папки хранилища.
   */
  async listFiles() {
    const folder = await this.ensureVaultFolder();
    const q = encodeURIComponent(
      `'${folder.id}' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder'`
    );

    const allFiles = [];
    const thumbSizes = new Map();
    let folderTotalBytes = 0;
    let photoBytes = 0;
    let pageToken = '';

    do {
      const tokenParam = pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : '';
      const url = `https://www.googleapis.com/drive/v3/files?pageSize=100&q=${q}&orderBy=createdTime%20desc&fields=nextPageToken,files(id,name,mimeType,size,createdTime,appProperties)${tokenParam}`;
      const res = await this.authorizedFetch(url, { method: 'GET' });

      if (!res.ok) {
        throw createDriveHttpError('GDRIVE_LIST_FAILED', res.status);
      }
      const data = await res.json();
      const pageFiles = Array.isArray(data.files) ? data.files : [];
      for (const f of pageFiles) {
        const fileSize = Number(f.size || 0);
        folderTotalBytes += fileSize;

        const kind = f.appProperties?.kind;
        const isThumb =
          kind === 'thumb' ||
          (f.name && (f.name.startsWith('cpv1_thumb_') || f.name.startsWith('thumb_')));
        if (isThumb) {
          thumbSizes.set(f.id, fileSize);
          continue;
        }
        if (
          kind === 'index' ||
          f.name === this.vaultMetaFileName ||
          f.name === this.galleryIndexFileName
        ) {
          continue;
        }
        const isCpv1File =
          (f.name && (f.name.endsWith('.cpv1') || f.name.endsWith('.enc'))) ||
          f.appProperties?.format === 'CPV1' ||
          f.mimeType === 'application/octet-stream';
        if (!isCpv1File) continue;

        photoBytes += fileSize;
        allFiles.push({
          id: f.id,
          name: f.name,
          size: fileSize,
          createdAt: f.createdTime,
          sha256: f.appProperties?.sha256 || null,
          folderId: folder.id,
          folderName: folder.name,
        });
      }
      pageToken = data.nextPageToken || '';
    } while (pageToken);

    this.lastFolderTotalBytes = folderTotalBytes;
    this.lastFolderAuxBytes = Math.max(0, folderTotalBytes - photoBytes);
    this.lastThumbSizes = thumbSizes;

    return allFiles;
  }

  /**
   * Скачивает бинарный зашифрованный контейнер .cpv1 из Google Drive и проверяет его заголовок.
   */
  async downloadFile(fileId) {
    const res = await this.authorizedFetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`,
      { method: 'GET' }
    );
    if (!res.ok) {
      throw createDriveHttpError('GDRIVE_DOWNLOAD_FAILED', res.status);
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    assertClientSideCpv1Safety(bytes);
    return bytes;
  }

  /**
   * Алиас для обратной совместимости.
   */
  async getEncryptedObject(fileId) {
    return this.downloadFile(fileId);
  }

  /**
   * Удаляет зашифрованный файл из Google Drive.
   */
  async deleteFile(fileId) {
    const res = await this.authorizedFetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}`,
      { method: 'DELETE' }
    );
    if (!res.ok && res.status !== 204) {
      throw new Error(`GDRIVE_DELETE_FAILED_${res.status}`);
    }
    return { deleted: true, id: fileId };
  }

  /**
   * Находит ID существующего файла vault-meta.json внутри папки CryptoPhotos_Vault.
   */
  async findVaultMetaFileId() {
    if (this.vaultMetaFileId) return this.vaultMetaFileId;
    const folder = await this.ensureVaultFolder();
    const q = encodeURIComponent(
      `'${folder.id}' in parents and name = '${this.vaultMetaFileName}' and trashed = false`
    );
    const searchUrl = `https://www.googleapis.com/drive/v3/files?q=${q}&orderBy=createdTime%20desc&pageSize=1&fields=files(id,name,createdTime)`;
    const listRes = await this.authorizedFetch(searchUrl, { method: 'GET' });
    if (!listRes.ok) {
      throw createDriveHttpError('GDRIVE_VAULT_META_SEARCH_FAILED', listRes.status);
    }
    const listData = await listRes.json();
    if (!listData.files || listData.files.length === 0) {
      return null;
    }
    this.vaultMetaFileId = listData.files[0].id;
    return this.vaultMetaFileId;
  }

  /**
   * Сохраняет или обновляет vault-meta.json внутри папки "CryptoPhotos_Vault" в Google Drive.
   * По умолчанию (overwriteExisting: false) запрещает молча перезаписывать существующий vault-meta.json,
   * чтобы временный сбой сети никогда не мог уничтожить ключи к существующим фотографиям.
   */
  async saveVaultMeta(vaultMeta, options = {}) {
    const overwriteExisting = Boolean(options?.overwriteExisting);
    const folder = await this.ensureVaultFolder();
    const metaBytes = new TextEncoder().encode(JSON.stringify(vaultMeta, null, 2));

    // Проверяем существование vault-meta.json БЕЗ глушения сетевых ошибок
    this.vaultMetaFileId = null;
    const existingId = await this.findVaultMetaFileId();
    if (existingId) {
      if (!overwriteExisting) {
        const conflictErr = new Error('VAULT_META_ALREADY_EXISTS');
        conflictErr.code = 'VAULT_META_ALREADY_EXISTS';
        conflictErr.status = 409;
        throw conflictErr;
      }
      const patchRes = await this.authorizedFetch(
        `https://www.googleapis.com/upload/drive/v3/files/${encodeURIComponent(existingId)}?uploadType=media`,
        () => ({
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json; charset=UTF-8',
          },
          body: new Blob([metaBytes], { type: 'application/json' }),
        })
      );
      if (!patchRes.ok) {
        throw createDriveHttpError('GDRIVE_VAULT_META_PATCH_FAILED', patchRes.status);
      }
      return patchRes.json();
    }

    const metadata = {
      name: this.vaultMetaFileName,
      mimeType: 'application/json',
      parents: [folder.id],
    };
    const boundary = '-------cpv1_vault_boundary_' + crypto.randomUUID();
    const metaPart =
      `--${boundary}\r\n` +
      `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
      `${JSON.stringify(metadata)}\r\n` +
      `--${boundary}\r\n` +
      `Content-Type: application/json; charset=UTF-8\r\n\r\n`;
    const closePart = `\r\n--${boundary}--`;

    const res = await this.authorizedFetch(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name',
      () => ({
        method: 'POST',
        headers: {
          'Content-Type': `multipart/related; boundary=${boundary}`,
        },
        body: new Blob([metaPart, metaBytes, closePart]),
      })
    );
    if (!res.ok) {
      throw createDriveHttpError('GDRIVE_VAULT_META_SAVE_FAILED', res.status);
    }
    const created = await res.json();
    if (created?.id) this.vaultMetaFileId = created.id;
    return created;
  }

  /**
   * Находит ID зашифрованного индекса галереи gallery-index.cpv1 в папке CryptoPhotos_Vault.
   */
  async findGalleryIndexFileId() {
    if (this.galleryIndexFileId) return this.galleryIndexFileId;
    const folder = await this.ensureVaultFolder();
    const q = encodeURIComponent(
      `'${folder.id}' in parents and name = '${this.galleryIndexFileName}' and trashed = false`
    );
    const searchUrl = `https://www.googleapis.com/drive/v3/files?q=${q}&orderBy=modifiedTime%20desc&pageSize=1&fields=files(id,name)`;
    const listRes = await this.authorizedFetch(searchUrl, { method: 'GET' });
    if (!listRes.ok) {
      throw createDriveHttpError('GDRIVE_INDEX_SEARCH_FAILED', listRes.status);
    }
    const listData = await listRes.json();
    if (!listData.files || listData.files.length === 0) {
      return null;
    }
    this.galleryIndexFileId = listData.files[0].id;
    return this.galleryIndexFileId;
  }

  /**
   * Загружает зашифрованный индекс метаданных галереи gallery-index.cpv1 (без скачивания оригиналов фото).
   */
  async loadGalleryIndex() {
    const fileId = await this.findGalleryIndexFileId();
    if (!fileId) return null;
    const dlRes = await this.authorizedFetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`,
      { method: 'GET' }
    );
    if (dlRes.status === 404) {
      this.galleryIndexFileId = null;
      return null;
    }
    if (!dlRes.ok) {
      throw createDriveHttpError('GDRIVE_INDEX_DOWNLOAD_FAILED', dlRes.status);
    }
    const bytes = new Uint8Array(await dlRes.arrayBuffer());
    assertClientSideCpv1Safety(bytes);
    return bytes;
  }

  /**
   * Сохраняет или обновляет зашифрованный индекс gallery-index.cpv1 в Google Drive (обновление на месте через PATCH).
   */
  async saveGalleryIndex(cpv1Uint8Array) {
    const safeBytes = assertClientSideCpv1Safety(cpv1Uint8Array);
    const folder = await this.ensureVaultFolder();
    const existingId = await this.findGalleryIndexFileId();

    if (existingId) {
      const patchRes = await this.authorizedFetch(
        `https://www.googleapis.com/upload/drive/v3/files/${encodeURIComponent(existingId)}?uploadType=media`,
        () => ({
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/octet-stream',
          },
          body: new Blob([safeBytes], { type: 'application/octet-stream' }),
        })
      );
      if (patchRes.ok) {
        return patchRes.json();
      }
      if (patchRes.status !== 404) {
        throw createDriveHttpError('GDRIVE_INDEX_PATCH_FAILED', patchRes.status);
      }
      this.galleryIndexFileId = null;
    }

    const created = await this.uploadFile(this.galleryIndexFileName, safeBytes, { kind: 'index' });
    if (created?.id) this.galleryIndexFileId = created.id;
    return created;
  }

  /**
   * Загружает последний сохраненный vault-meta.json из папки "CryptoPhotos_Vault" в Google Drive.
   */
  async loadVaultMeta() {
    const fileId = await this.findVaultMetaFileId();
    if (!fileId) return null;

    const dlRes = await this.authorizedFetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`,
      { method: 'GET' }
    );
    if (!dlRes.ok) {
      throw createDriveHttpError('GDRIVE_VAULT_META_DOWNLOAD_FAILED', dlRes.status);
    }
    return dlRes.json();
  }

  /**
   * Удаляет все файлы vault-meta.json внутри папки CryptoPhotos_Vault (при явном сбросе альбома пользователем).
   */
  async deleteVaultMeta() {
    const folder = await this.ensureVaultFolder();
    const q = encodeURIComponent(
      `'${folder.id}' in parents and name = '${this.vaultMetaFileName}' and trashed = false`
    );
    const listRes = await this.authorizedFetch(
      `https://www.googleapis.com/drive/v3/files?q=${q}&pageSize=50&fields=files(id)`,
      { method: 'GET' }
    );
    if (listRes.ok) {
      const listData = await listRes.json();
      const files = Array.isArray(listData.files) ? listData.files : [];
      for (const f of files) {
        await this.deleteFile(f.id).catch(() => {});
      }
    }
    this.vaultMetaFileId = null;
    return { deleted: true };
  }

  /**
   * Полностью очищает все папки CryptoPhotos_Vault, все дубликаты vault-meta.json и все .cpv1-файлы,
   * созданные этим приложением в Google Диске пользователя (для чистого сброса забытого пароля).
   */
  async deleteAllVaultData() {
    const escapedName = this.vaultFolderName.replace(/'/g, "\\'");
    const folderQ = encodeURIComponent(
      `name = '${escapedName}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false`
    );
    const foldersRes = await this.authorizedFetch(
      `https://www.googleapis.com/drive/v3/files?q=${folderQ}&pageSize=50&fields=files(id)`,
      { method: 'GET' }
    );

    if (foldersRes.ok) {
      const foldersData = await foldersRes.json();
      const folders = Array.isArray(foldersData.files) ? foldersData.files : [];
      for (const folder of folders) {
        let pageToken = '';
        do {
          const childQ = encodeURIComponent(`'${folder.id}' in parents and trashed = false`);
          const tokenParam = pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : '';
          const childRes = await this.authorizedFetch(
            `https://www.googleapis.com/drive/v3/files?q=${childQ}&pageSize=100&fields=nextPageToken,files(id)${tokenParam}`,
            { method: 'GET' }
          );
          if (!childRes.ok) break;
          const childData = await childRes.json();
          const children = Array.isArray(childData.files) ? childData.files : [];
          for (const child of children) {
            await this.deleteFile(child.id).catch(() => {});
          }
          pageToken = childData.nextPageToken || '';
        } while (pageToken);

        await this.deleteFile(folder.id).catch(() => {});
      }
    }

    // Удаляем также любые осиротевшие vault-meta.json, созданные этим приложением (scope: drive.file)
    const metaQ = encodeURIComponent(`name = '${this.vaultMetaFileName}' and trashed = false`);
    const strayMetaRes = await this.authorizedFetch(
      `https://www.googleapis.com/drive/v3/files?q=${metaQ}&pageSize=50&fields=files(id)`,
      { method: 'GET' }
    );
    if (strayMetaRes.ok) {
      const strayData = await strayMetaRes.json();
      const metas = Array.isArray(strayData.files) ? strayData.files : [];
      for (const m of metas) {
        await this.deleteFile(m.id).catch(() => {});
      }
    }

    this.resetFolderCache();
    return { deleted: true };
  }

  /**
   * Возвращает информацию о квоте Google Диска и профиле пользователя (при наличии доступа).
   */
  async getStorageQuota() {
    try {
      const res = await this.authorizedFetch(
        'https://www.googleapis.com/drive/v3/about?fields=storageQuota(limit,usage,usageInDrive),user(displayName,emailAddress,photoLink)',
        { method: 'GET' }
      );
      if (!res.ok) return null;
      const data = await res.json();
      return {
        limit: Number(data.storageQuota?.limit || 0),
        usage: Number(data.storageQuota?.usage || 0),
        user: data.user
          ? {
              name: data.user.displayName || '',
              email: data.user.emailAddress || '',
              picture: data.user.photoLink || '',
            }
          : null,
      };
    } catch {
      return null;
    }
  }
}

/**
 * Адаптер локальной песочницы (Sandbox REST API: /api/sandbox/files и /api/sandbox/vault)
 * для работы без Google-аккаунта и прогона автотестов в CI/CD.
 */
export class SandboxRestAdapter {
  constructor(baseUrl = '/api/sandbox/files', vaultUrl = '/api/sandbox/vault') {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    if (this.baseUrl.startsWith('http') && vaultUrl === '/api/sandbox/vault') {
      const u = new URL(this.baseUrl);
      this.vaultUrl = `${u.origin}/api/sandbox/vault`;
      this.indexUrl = `${u.origin}/api/sandbox/index`;
    } else {
      this.vaultUrl = vaultUrl;
      this.indexUrl = vaultUrl.replace(/\/vault$/, '/index');
    }
    this.vaultFolderName = DEFAULT_VAULT_FOLDER_NAME;
    this.vaultFolderId = 'sandbox-vault-folder';
  }

  resetFolderCache() {
    // no-op для песочницы
  }

  getFolderUrl() {
    return null;
  }

  async ensureVaultFolder() {
    return {
      id: this.vaultFolderId,
      name: this.vaultFolderName,
      created: false,
    };
  }

  async uploadFile(name, cpv1Uint8Array, extraMeta = {}) {
    const safeBytes = assertClientSideCpv1Safety(cpv1Uint8Array);
    const res = await fetch(this.baseUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Object-Name': encodeURIComponent(name || 'photo.cpv1'),
        'X-Object-Sha256': extraMeta.sha256 || '',
        ...(extraMeta.kind ? { 'X-Object-Kind': String(extraMeta.kind) } : {}),
      },
      body: safeBytes,
    });

    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      const err = new Error(errBody.error || errBody.code || `SANDBOX_UPLOAD_FAILED_${res.status}`);
      err.status = res.status;
      err.code = errBody.code || errBody.error;
      throw err;
    }
    return res.json();
  }

  async uploadThumbnail(cpv1Uint8Array) {
    const thumbName = `cpv1_thumb_${crypto.randomUUID()}.cpv1`;
    return this.uploadFile(thumbName, cpv1Uint8Array, { kind: 'thumb' });
  }

  async putEncryptedObject(name, cpv1Uint8Array, extraMeta = {}) {
    return this.uploadFile(name, cpv1Uint8Array, extraMeta);
  }

  async listFiles() {
    const res = await fetch(this.baseUrl, { method: 'GET' });
    if (!res.ok) {
      throw new Error(`SANDBOX_LIST_FAILED_${res.status}`);
    }
    const data = await res.json();
    return Array.isArray(data.files) ? data.files : [];
  }

  async downloadFile(objectId) {
    const res = await fetch(`${this.baseUrl}/${encodeURIComponent(objectId)}`, {
      method: 'GET',
    });
    if (!res.ok) {
      throw new Error(`SANDBOX_DOWNLOAD_FAILED_${res.status}`);
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    assertClientSideCpv1Safety(bytes);
    return bytes;
  }

  async getEncryptedObject(objectId) {
    return this.downloadFile(objectId);
  }

  async deleteFile(objectId) {
    const res = await fetch(`${this.baseUrl}/${encodeURIComponent(objectId)}`, {
      method: 'DELETE',
    });
    if (!res.ok) {
      throw new Error(`SANDBOX_DELETE_FAILED_${res.status}`);
    }
    return res.json();
  }

  async saveVaultMeta(vaultMeta, options = {}) {
    const overwriteExisting = Boolean(options?.overwriteExisting);
    const res = await fetch(this.vaultUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Vault-Overwrite': overwriteExisting ? '1' : '0',
      },
      body: JSON.stringify(vaultMeta),
    });
    if (res.status === 409) {
      const err = new Error('VAULT_META_ALREADY_EXISTS');
      err.code = 'VAULT_META_ALREADY_EXISTS';
      err.status = 409;
      throw err;
    }
    if (!res.ok) {
      throw new Error(`SANDBOX_VAULT_SAVE_FAILED_${res.status}`);
    }
    return res.json();
  }

  async loadVaultMeta() {
    const res = await fetch(this.vaultUrl, { method: 'GET' });
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      throw new Error(`SANDBOX_VAULT_LOAD_FAILED_${res.status}`);
    }
    const data = await res.json();
    return data.vault || data;
  }

  async deleteVaultMeta() {
    const res = await fetch(this.vaultUrl, { method: 'DELETE' });
    return res.ok ? res.json() : { deleted: true };
  }

  async loadGalleryIndex() {
    const res = await fetch(this.indexUrl, { method: 'GET' });
    if (res.status === 404) return null;
    if (!res.ok) {
      throw new Error(`SANDBOX_INDEX_LOAD_FAILED_${res.status}`);
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    assertClientSideCpv1Safety(bytes);
    return bytes;
  }

  async saveGalleryIndex(cpv1Uint8Array) {
    const safeBytes = assertClientSideCpv1Safety(cpv1Uint8Array);
    const res = await fetch(this.indexUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: safeBytes,
    });
    if (!res.ok) {
      throw new Error(`SANDBOX_INDEX_SAVE_FAILED_${res.status}`);
    }
    return res.json();
  }

  async deleteAllVaultData() {
    const res = await fetch(`${this.baseUrl}?includeThumbs=1`, { method: 'GET' }).catch(() => null);
    if (res && res.ok) {
      const data = await res.json().catch(() => ({}));
      const files = Array.isArray(data.files) ? data.files : [];
      for (const f of files) {
        await this.deleteFile(f.id).catch(() => {});
      }
    }
    await fetch(this.indexUrl, { method: 'DELETE' }).catch(() => {});
    await this.deleteVaultMeta().catch(() => {});
    return { deleted: true };
  }

  async getStorageQuota() {
    return null;
  }
}

export {
  GoogleDriveAdapter as GoogleDriveStorageAdapter,
  SandboxRestAdapter as SandboxStorageAdapter,
};
