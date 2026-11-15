/**
 * Паттерн «Адаптер хранилища» (Storage Adapter) с двумя реализациями:
 * 1. GoogleDriveAdapter (GoogleDriveStorageAdapter) — прямая работа из браузера с Google Drive REST API v3
 *    (область доступа drive.file) через fetch и CORS. Автоматически находит или создает папку
 *    "CryptoPhotos_Vault" в Google Drive пользователя и хранит все контейнеры .cpv1 и vault-meta.json внутри неё.
 * 2. SandboxRestAdapter (SandboxStorageAdapter) — работа с локальным тестовым хранилищем через эндпоинты
 *    бэкенда (/api/sandbox/files и /api/sandbox/vault) для работы без Google-аккаунта и прогона автотестов в CI/CD.
 *
 * Клиентский предохранитель безопасности (assertClientSideCpv1Safety):
 * Оба адаптера перед отправкой любых файлов по сети проверяют, что буфер начинается с байтов "CPV1\x01"
 * и НЕ начинается с сигнатур открытого JPEG (FF D8 FF), PNG (89 50 4E 47) или GIF (47 49 46).
 */

import { inspectCpv1Buffer, toUint8Array } from '../crypto/cpv1.js';

export const DEFAULT_VAULT_FOLDER_NAME = 'CryptoPhotos_Vault';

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

/**
 * Адаптер для прямой работы из браузера с Google Drive REST API v3 (scope: drive.file).
 * Все файлы (.cpv1 и vault-meta.json) автоматически помещаются в папку "CryptoPhotos_Vault".
 */
export class GoogleDriveAdapter {
  /**
   * @param {(() => Promise<string>) | string} getAccessTokenFn функция получения свежего access_token или сам токен
   * @param {string} folderName имя папки сейфа в Google Drive (по умолчанию "CryptoPhotos_Vault")
   */
  constructor(getAccessTokenFn, folderName = DEFAULT_VAULT_FOLDER_NAME) {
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
    this.vaultFolderName = folderName || DEFAULT_VAULT_FOLDER_NAME;
    this.vaultFolderId = null;
    this.vaultMetaFileName = 'vault-meta.json';
  }

  /**
   * Сбрасывает кэшированный ID папки (например, при смене аккаунта Google).
   */
  resetFolderCache() {
    this.vaultFolderId = null;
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

    const token = await this.getAccessToken();
    const q = encodeURIComponent(
      `name = '${this.vaultFolderName}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false`
    );
    const searchUrl = `https://www.googleapis.com/drive/v3/files?q=${q}&pageSize=1&orderBy=createdTime%20desc&fields=files(id,name,createdTime)`;

    const searchRes = await fetch(searchUrl, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
    });

    if (!searchRes.ok) {
      throw new Error(`GDRIVE_FOLDER_SEARCH_FAILED_${searchRes.status}`);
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
    const createRes = await fetch('https://www.googleapis.com/drive/v3/files?fields=id,name,createdTime', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json; charset=UTF-8',
      },
      body: JSON.stringify({
        name: this.vaultFolderName,
        mimeType: 'application/vnd.google-apps.folder',
      }),
    });

    if (!createRes.ok) {
      throw new Error(`GDRIVE_FOLDER_CREATE_FAILED_${createRes.status}`);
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
   */
  async uploadFile(name, cpv1Uint8Array, extraMeta = {}) {
    // Клиентский предохранитель обязан срабатывать ДО любых сетевых обращений
    const safeBytes = assertClientSideCpv1Safety(cpv1Uint8Array);
    const token = await this.getAccessToken();
    const folder = await this.ensureVaultFolder();
    const safeName = name.endsWith('.cpv1') || name.endsWith('.enc') ? name : `${name}.cpv1`;

    const metadata = {
      name: safeName,
      mimeType: 'application/octet-stream',
      parents: [folder.id],
      appProperties: {
        format: 'CPV1',
        originalSize: String(extraMeta.originalSize || safeBytes.byteLength),
        sha256: extraMeta.sha256 || '',
        createdAt: extraMeta.timestamp || new Date().toISOString(),
      },
    };

    const boundary = '-------cpv1_boundary_' + crypto.randomUUID();
    const metaPart =
      `--${boundary}\r\n` +
      `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
      `${JSON.stringify(metadata)}\r\n` +
      `--${boundary}\r\n` +
      `Content-Type: application/octet-stream\r\n\r\n`;
    const closePart = `\r\n--${boundary}--`;

    const body = new Blob([metaPart, safeBytes, closePart]);
    const res = await fetch(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,mimeType,size,createdTime,parents,appProperties',
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': `multipart/related; boundary=${boundary}`,
        },
        body,
      }
    );

    if (!res.ok) {
      throw new Error(`GDRIVE_UPLOAD_FAILED_${res.status}`);
    }
    return res.json();
  }

  /**
   * Алиас для обратной совместимости со старыми вызовами.
   */
  async putEncryptedObject(name, cpv1Uint8Array, extraMeta = {}) {
    return this.uploadFile(name, cpv1Uint8Array, extraMeta);
  }

  /**
   * Возвращает список зашифрованных контейнеров .cpv1 / .enc из папки "CryptoPhotos_Vault" в Google Drive.
   */
  async listFiles() {
    const token = await this.getAccessToken();
    const folder = await this.ensureVaultFolder();
    const q = encodeURIComponent(
      `'${folder.id}' in parents and trashed = false and name != '${this.vaultMetaFileName}' and mimeType = 'application/octet-stream'`
    );
    const url = `https://www.googleapis.com/drive/v3/files?pageSize=100&q=${q}&orderBy=createdTime%20desc&fields=files(id,name,mimeType,size,createdTime,appProperties)`;
    const res = await fetch(url, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
    });

    if (!res.ok) {
      throw new Error(`GDRIVE_LIST_FAILED_${res.status}`);
    }
    const data = await res.json();
    return (data.files || []).map((f) => ({
      id: f.id,
      name: f.name,
      size: Number(f.size || 0),
      createdAt: f.createdTime,
      sha256: f.appProperties?.sha256 || null,
      folderId: folder.id,
      folderName: folder.name,
    }));
  }

  /**
   * Скачивает бинарный зашифрованный контейнер .cpv1 из Google Drive и проверяет его заголовок.
   */
  async downloadFile(fileId) {
    const token = await this.getAccessToken();
    const res = await fetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }
    );
    if (!res.ok) {
      throw new Error(`GDRIVE_DOWNLOAD_FAILED_${res.status}`);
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
    const token = await this.getAccessToken();
    const res = await fetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      }
    );
    if (!res.ok && res.status !== 204) {
      throw new Error(`GDRIVE_DELETE_FAILED_${res.status}`);
    }
    return { deleted: true, id: fileId };
  }

  /**
   * Сохраняет метаданные обернутого ключа (vault-meta.json) внутри папки "CryptoPhotos_Vault" в Google Drive.
   */
  async saveVaultMeta(vaultMeta) {
    const token = await this.getAccessToken();
    const folder = await this.ensureVaultFolder();
    const metadata = {
      name: this.vaultMetaFileName,
      mimeType: 'application/json',
      parents: [folder.id],
    };
    const metaBytes = new TextEncoder().encode(JSON.stringify(vaultMeta, null, 2));
    const boundary = '-------cpv1_vault_boundary_' + crypto.randomUUID();
    const metaPart =
      `--${boundary}\r\n` +
      `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
      `${JSON.stringify(metadata)}\r\n` +
      `--${boundary}\r\n` +
      `Content-Type: application/json; charset=UTF-8\r\n\r\n`;
    const closePart = `\r\n--${boundary}--`;

    const body = new Blob([metaPart, metaBytes, closePart]);
    const res = await fetch('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': `multipart/related; boundary=${boundary}`,
      },
      body,
    });
    if (!res.ok) {
      throw new Error(`GDRIVE_VAULT_META_SAVE_FAILED_${res.status}`);
    }
    return res.json();
  }

  /**
   * Загружает последний сохраненный vault-meta.json из папки "CryptoPhotos_Vault" в Google Drive.
   */
  async loadVaultMeta() {
    const token = await this.getAccessToken();
    const folder = await this.ensureVaultFolder();
    const q = encodeURIComponent(
      `'${folder.id}' in parents and name = '${this.vaultMetaFileName}' and trashed = false`
    );
    const searchUrl = `https://www.googleapis.com/drive/v3/files?q=${q}&orderBy=createdTime%20desc&pageSize=1&fields=files(id,name,createdTime)`;
    const listRes = await fetch(searchUrl, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!listRes.ok) {
      throw new Error(`GDRIVE_VAULT_META_SEARCH_FAILED_${listRes.status}`);
    }
    const listData = await listRes.json();
    if (!listData.files || listData.files.length === 0) {
      return null;
    }

    const fileId = listData.files[0].id;
    const dlRes = await fetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }
    );
    if (!dlRes.ok) {
      throw new Error(`GDRIVE_VAULT_META_DOWNLOAD_FAILED_${dlRes.status}`);
    }
    return dlRes.json();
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
    } else {
      this.vaultUrl = vaultUrl;
    }
    this.vaultFolderName = DEFAULT_VAULT_FOLDER_NAME;
    this.vaultFolderId = 'sandbox-vault-folder';
  }

  /**
   * Возвращает информацию о виртуальной папке сейфа в песочнице.
   */
  async ensureVaultFolder() {
    return {
      id: this.vaultFolderId,
      name: this.vaultFolderName,
      created: false,
    };
  }

  /**
   * Отправляет зашифрованный контейнер .cpv1 в песочницу после клиентской проверки заголовка CPV1.
   */
  async uploadFile(name, cpv1Uint8Array, extraMeta = {}) {
    const safeBytes = assertClientSideCpv1Safety(cpv1Uint8Array);
    const res = await fetch(this.baseUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Object-Name': encodeURIComponent(name || 'photo.cpv1'),
        'X-Object-Sha256': extraMeta.sha256 || '',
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

  /**
   * Алиас для обратной совместимости.
   */
  async putEncryptedObject(name, cpv1Uint8Array, extraMeta = {}) {
    return this.uploadFile(name, cpv1Uint8Array, extraMeta);
  }

  /**
   * Получает список всех зашифрованных файлов в песочнице.
   */
  async listFiles() {
    const res = await fetch(this.baseUrl, { method: 'GET' });
    if (!res.ok) {
      throw new Error(`SANDBOX_LIST_FAILED_${res.status}`);
    }
    const data = await res.json();
    return Array.isArray(data.files) ? data.files : [];
  }

  /**
   * Скачивает бинарный контейнер .cpv1 из песочницы и проверяет заголовок CPV1.
   */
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

  /**
   * Алиас для обратной совместимости.
   */
  async getEncryptedObject(objectId) {
    return this.downloadFile(objectId);
  }

  /**
   * Удаляет файл из песочницы.
   */
  async deleteFile(objectId) {
    const res = await fetch(`${this.baseUrl}/${encodeURIComponent(objectId)}`, {
      method: 'DELETE',
    });
    if (!res.ok) {
      throw new Error(`SANDBOX_DELETE_FAILED_${res.status}`);
    }
    return res.json();
  }

  /**
   * Сохраняет метаданные ключей (vault-meta.json) на сервере песочницы для тестирования восстановления.
   */
  async saveVaultMeta(vaultMeta) {
    const res = await fetch(this.vaultUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify(vaultMeta),
    });
    if (!res.ok) {
      throw new Error(`SANDBOX_VAULT_SAVE_FAILED_${res.status}`);
    }
    return res.json();
  }

  /**
   * Загружает метаданные ключей (vault-meta.json) из песочницы для восстановления в чистом браузере.
   */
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
}

// Экспорт под прежними именами для 100% обратной совместимости
export {
  GoogleDriveAdapter as GoogleDriveStorageAdapter,
  SandboxRestAdapter as SandboxStorageAdapter,
};
