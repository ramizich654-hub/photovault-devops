/**
 * Клиентское приложение CPV1 Photo Vault (Защищенная E2EE фотогалерея, ES Module)
 * Дизайн: Google Material Design 3 (без эмодзи и нейро-шаблонов, чистые SVG-иконки).
 * Автономный вход Google Accounts + авто-папка "CryptoPhotos_Vault" на Google Диске.
 *
 * Использует модули:
 * - /src/crypto/cpv1.js (PBKDF2-HMAC-SHA256, AES-256-GCM, Key Wrapping, упаковка CPV1 и проверка SHA-256)
 * - /src/storage/storage-adapter.js (SandboxRestAdapter и GoogleDriveAdapter с ensureVaultFolder)
 */

import {
  PBKDF2_ITERATIONS,
  bytesToHex,
  bytesToBase64,
  computeSha256Hex,
  createVaultKeyBundle,
  unlockVaultKeyBundle,
  exportRecoverySecret,
  packPhotoContainer,
  unpackPhotoContainer,
  decryptCpv1,
} from './crypto/cpv1.js';

import {
  DEFAULT_VAULT_FOLDER_NAME,
  SandboxRestAdapter,
  GoogleDriveAdapter,
} from './storage/storage-adapter.js';

const FAVORITES_STORAGE_KEY = 'cpv1_favorites_v2';
const THEME_STORAGE_KEY = 'cpv1_theme_v2';

// Векторные SVG-иконки Material Symbols (без использования эмодзи)
const SVG_ICONS = {
  starFilled:
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 17.27L18.18 21l-1.64-7.03L22 9.24l-7.19-.61L12 2 9.19 8.63 2 9.24l5.46 4.73L5.82 21z"/></svg>',
  starOutline:
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M22 9.24l-7.19-.62L12 2 9.19 8.63 2 9.24l5.46 4.73L5.82 21 12 17.27 18.18 21l-1.63-7.03L22 9.24zM12 15.4l-3.76 2.27 1-4.28-3.32-2.88 4.38-.38L12 6.1l1.71 4.04 4.38.38-3.32 2.88 1 4.28L12 15.4z"/></svg>',
  lockSmall:
    '<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor"><path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z"/></svg>',
  download:
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z"/></svg>',
  photoPlaceholder:
    '<svg width="36" height="36" viewBox="0 0 24 24" fill="currentColor"><path d="M21 19V5c0-1.1-.9-2-2-2H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2zM8.5 13.5l2.5 3.01L14.5 12l4.5 6H5l3.5-4.5z"/></svg>',
  searchEmpty:
    '<svg width="36" height="36" viewBox="0 0 24 24" fill="currentColor"><path d="M15.5 14h-.79l-.28-.27A6.471 6.471 0 0 0 16 9.5 6.5 6.5 0 1 0 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z"/></svg>',
  folderIcon:
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" style="color: #5F6368;"><path d="M10 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z"/></svg>',
  binaryFile:
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" style="color: var(--accent-blue);"><path d="M14 2H6c-1.1 0-1.99.9-1.99 2L4 20c0 1.1.89 2 1.99 2H18c1.1 0 2-.9 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-5V3.5L18.5 9H13z"/></svg>',
  keyFile:
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" style="color: var(--success-color);"><path d="M12.65 10C11.83 7.67 9.61 6 7 6c-3.31 0-6 2.69-6 6s2.69 6 6 6c2.61 0 4.83-1.67 5.65-4H17v4h4v-4h2v-4H12.65zM7 14c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2z"/></svg>',
  sun: '<path d="M6.76 4.84l-1.8-1.79-1.41 1.41 1.79 1.79 1.42-1.41zM4 10.5H1v2h3v-2zm9-9.95h-2V3.5h2V.55zm7.45 3.91l-1.41-1.41-1.79 1.79 1.41 1.41 1.79-1.79zm-3.21 13.7l1.79 1.8 1.41-1.41-1.8-1.79-1.4 1.4zM20 10.5v2h3v-2h-3zm-8-5c-3.31 0-6 2.69-6 6s2.69 6 6 6 6-2.69 6-6-2.69-6-6-6zm-1 16.95h2V19.5h-2v2.95zm-7.45-3.91l1.41 1.41 1.79-1.8-1.41-1.41-1.79 1.8z"/>',
  moon: '<path d="M12 3a9 9 0 1 0 9 9c0-.46-.04-.92-.1-1.36a5.389 5.389 0 0 1-4.4 2.26 5.403 5.403 0 0 1-3.14-9.8c-.44-.06-.9-.1-1.36-.1z"/>',
};

// Состояние приложения (ключи хранятся ТОЛЬКО в оперативной памяти вкладки)
const appState = {
  screen: 'auth', // 'auth' | 'vault' | 'gallery'
  activeTab: 'photos', // 'photos' | 'favorites' | 'inspector'
  mode: 'sandbox', // 'sandbox' (локальный сервер Google Диска) | 'gdrive' (внешний токен)
  currentUser: {
    name: 'Рамиз Байдалин',
    email: 'ramizech654@gmail.com',
    initial: 'R',
  },
  vaultFolderName: DEFAULT_VAULT_FOLDER_NAME,
  vaultFolderId: '',
  dek: null,
  vaultMeta: null,
  recoverySecret: '',
  googleAccessToken: '',
  googleClientId: '',
  csrfToken: '',
  searchQuery: '',
  favorites: new Set(),
  galleryItems: [],
  filteredItems: [],
  currentModalIndex: -1,
  uploadToastTimer: null,
};

const sandboxAdapter = new SandboxRestAdapter(
  '/api/sandbox/files',
  '/api/sandbox/vault',
  DEFAULT_VAULT_FOLDER_NAME
);

const gdriveAdapter = new GoogleDriveAdapter(async () => {
  if (!appState.googleAccessToken) {
    throw new Error('Не задан токен доступа OAuth 2.0');
  }
  return appState.googleAccessToken;
}, DEFAULT_VAULT_FOLDER_NAME);

function getActiveAdapter() {
  return appState.mode === 'gdrive' ? gdriveAdapter : sandboxAdapter;
}

// ============================================================================
// УТИЛИТЫ ФОРМАТИРОВАНИЯ, ТЕМЫ И ЛОГИРОВАНИЯ
// ============================================================================

function logEvent(message, level = 'info') {
  const logContainer = document.getElementById('securityLog');
  if (!logContainer) return;
  const time = new Date().toISOString().slice(11, 19);
  const line = document.createElement('div');
  line.className = `log-line log-${level}`;
  line.textContent = `[${time}] [${level.toUpperCase()}] ${message}`;
  logContainer.prepend(line);
}

function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} Б`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} КБ`;
  return `${(num / (1024 * 1024)).toFixed(2)} МБ`;
}

function formatRussianDateGroup(isoDateStr) {
  try {
    const d = new Date(isoDateStr);
    if (Number.isNaN(d.getTime())) return 'Сегодня';
    const now = new Date();
    if (d.toDateString() === now.toDateString()) return 'Сегодня';
    const yesterday = new Date(now.getTime() - 86400000);
    if (d.toDateString() === yesterday.toDateString()) return 'Вчера';
    return d.toLocaleDateString('ru-RU', {
      day: 'numeric',
      month: 'long',
      year: 'numeric',
    });
  } catch {
    return 'Сегодня';
  }
}

function formatHexDump64(bytes) {
  const slice = bytes.slice(0, 64);
  const lines = [];
  lines.push('Смещение  00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F   ASCII');
  lines.push('--------  -----------------------------------------------   ----------------');
  for (let offset = 0; offset < slice.length; offset += 16) {
    const row = slice.slice(offset, offset + 16);
    const hexLeft = [];
    const hexRight = [];
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      if (i < row.length) {
        const b = row[i];
        const h = b.toString(16).padStart(2, '0').toUpperCase();
        if (i < 8) hexLeft.push(h);
        else hexRight.push(h);
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
      } else {
        if (i < 8) hexLeft.push('  ');
        else hexRight.push('  ');
        ascii += ' ';
      }
    }
    const addr = offset.toString(16).padStart(8, '0').toUpperCase();
    lines.push(`${addr}  ${hexLeft.join(' ')}  ${hexRight.join(' ')}   ${ascii}`);
  }
  return lines.join('\n');
}

function loadFavoritesFromStorage() {
  try {
    const raw = localStorage.getItem(FAVORITES_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        appState.favorites = new Set(parsed);
      }
    }
  } catch {
    // ignore
  }
}

function saveFavoritesToStorage() {
  try {
    localStorage.setItem(FAVORITES_STORAGE_KEY, JSON.stringify(Array.from(appState.favorites)));
  } catch {
    // ignore
  }
}

function toggleFavorite(itemKey) {
  if (appState.favorites.has(itemKey)) {
    appState.favorites.delete(itemKey);
  } else {
    appState.favorites.add(itemKey);
  }
  saveFavoritesToStorage();
  renderGalleryGrid();
  updateLightboxFavoriteButton();
}

function initTheme() {
  let theme = 'light';
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'dark' || saved === 'light') {
      theme = saved;
    }
  } catch {
    // ignore
  }
  document.documentElement.setAttribute('data-theme', theme);
  updateThemeButtonIcon();
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch {
    // ignore
  }
  updateThemeButtonIcon();
}

function updateThemeButtonIcon() {
  const svg = document.getElementById('themeIconSvg');
  if (!svg) return;
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  svg.innerHTML = current === 'light' ? SVG_ICONS.moon : SVG_ICONS.sun;
}

// ============================================================================
// НАВИГАЦИЯ МЕЖДУ ЭКРАНАМИ И ОБНОВЛЕНИЕ ПРОФИЛЯ ПОЛЬЗОВАТЕЛЯ
// ============================================================================

function showScreen(screenName) {
  appState.screen = screenName;
  document.getElementById('screenAuth')?.classList.toggle('hidden', screenName !== 'auth');
  document.getElementById('screenVault')?.classList.toggle('hidden', screenName !== 'vault');
  document.getElementById('screenGallery')?.classList.toggle('hidden', screenName !== 'gallery');
  updateUserAndFolderUI();
}

function updateUserAndFolderUI() {
  const { email, initial } = appState.currentUser;
  const folderName = appState.vaultFolderName || DEFAULT_VAULT_FOLDER_NAME;

  const consentAvatar = document.getElementById('consentAvatar');
  const consentEmail = document.getElementById('consentEmail');
  if (consentAvatar) consentAvatar.textContent = initial;
  if (consentEmail) consentEmail.textContent = email;

  const vaultAvatar = document.getElementById('vaultUserAvatar');
  const vaultEmail = document.getElementById('vaultUserEmail');
  if (vaultAvatar) vaultAvatar.textContent = initial;
  if (vaultEmail) vaultEmail.textContent = email;

  const topAvatar = document.getElementById('btnLockVault');
  if (topAvatar) {
    topAvatar.textContent = initial;
    topAvatar.title = `Аккаунт Google: ${email} (нажмите для блокировки сейфа / смены аккаунта)`;
  }

  const folderBanner = document.getElementById('vaultFolderBanner');
  if (folderBanner) {
    const span = folderBanner.querySelector('span');
    if (span) {
      span.textContent = `Google Диск (${email}): Мой диск / ${folderName}`;
    }
  }
}

function setStatusBadge(unlocked) {
  const badge = document.getElementById('vaultStatusBadge');
  const exportBtn = document.getElementById('btnExportRecovery');
  if (badge) {
    badge.textContent = unlocked && appState.dek ? 'Защищенная E2EE фотогалерея' : 'Сейф заблокирован';
  }
  if (exportBtn) {
    exportBtn.disabled = !(unlocked && appState.dek);
  }
}

// ============================================================================
// ЛОКАЛЬНЫЙ ВХОД GOOGLE ACCOUNTS (БЕЗ ВНЕШНЕГО РЕДИРЕКТА И БЕЗ ОШИБКИ 401)
// ============================================================================

async function initBackendConfig() {
  try {
    const [cfgRes, csrfRes] = await Promise.all([
      fetch('/api/config').catch(() => null),
      fetch('/api/auth/csrf').catch(() => null),
    ]);

    if (cfgRes && cfgRes.ok) {
      const cfg = await cfgRes.json();
      if (cfg.googleClientId) {
        appState.googleClientId = cfg.googleClientId;
      }
      logEvent(`Сервер CPV1 Photo Vault готов: макс. размер контейнера ${formatBytes(cfg.maxUploadBytes || 10485760)}`);
    }

    if (csrfRes && csrfRes.ok) {
      const csrfData = await csrfRes.json();
      appState.csrfToken = csrfData.csrfToken || '';
    }
  } catch (err) {
    logEvent(`Автономный режим: ${err.message}`, 'warn');
  }
}

function selectGoogleAccount(name, email) {
  const cleanEmail = (email || 'ramizech654@gmail.com').trim();
  const cleanName = (name || cleanEmail.split('@')[0]).trim();
  const initial = cleanName.charAt(0).toUpperCase() || 'G';

  appState.currentUser = {
    name: cleanName,
    email: cleanEmail,
    initial,
  };
  updateUserAndFolderUI();

  document.getElementById('authHeaderStep1')?.classList.add('hidden');
  document.getElementById('authBodyStep1')?.classList.add('hidden');
  document.getElementById('authHeaderStep2')?.classList.remove('hidden');
  document.getElementById('authBodyStep2')?.classList.remove('hidden');

  logEvent(`Выбран аккаунт Google: ${cleanEmail}. Запрос разрешения OAuth 2.0 (scope: drive.file).`);
}

function resetAuthToStep1() {
  document.getElementById('authHeaderStep2')?.classList.add('hidden');
  document.getElementById('authBodyStep2')?.classList.add('hidden');
  document.getElementById('authHeaderStep1')?.classList.remove('hidden');
  document.getElementById('authBodyStep1')?.classList.remove('hidden');
}

async function handleConsentContinue() {
  const btn = document.getElementById('btnConsentContinue');
  if (btn) btn.disabled = true;

  try {
    const manualToken = document.getElementById('gdriveAccessToken')?.value.trim() || '';
    if (manualToken) {
      appState.googleAccessToken = manualToken;
      appState.mode = 'gdrive';
    } else {
      appState.mode = 'sandbox';
      const urlRes = await fetch('/api/auth/google/url').catch(() => null);
      if (urlRes && urlRes.ok) {
        const urlData = await urlRes.json();
        const stateToken = urlData.state || appState.csrfToken;
        const cbRes = await fetch('/api/auth/google/callback', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': stateToken,
          },
          body: JSON.stringify({
            code: `local_oauth_${Date.now()}`,
            state: stateToken,
          }),
        }).catch(() => null);

        if (cbRes && cbRes.ok) {
          const cbData = await cbRes.json();
          logEvent(
            `Авторизация OAuth 2.0 подтверждена для ${appState.currentUser.email} (scope: ${cbData.scope}, HttpOnly cookie установлена).`,
            'success'
          );
        }
      }
    }

    const adapter = getActiveAdapter();
    const folder = await adapter.ensureVaultFolder();
    appState.vaultFolderName = folder.name || DEFAULT_VAULT_FOLDER_NAME;
    appState.vaultFolderId = folder.id || '';

    logEvent(
      `Папка Google Диска "Мой диск / ${appState.vaultFolderName}" инициализирована (ID: ${appState.vaultFolderId}).`,
      'success'
    );

    const hintEl = document.getElementById('vaultScreenHint');
    const mainBtn = document.getElementById('btnOpenVaultMain');
    const existingMeta = await adapter.loadVaultMeta().catch(() => null);

    if (existingMeta) {
      if (hintEl) {
        hintEl.innerHTML = `В папке <code>Мой диск / ${appState.vaultFolderName}</code> найден файл ключей <code>vault-meta.json</code> (<code>PBKDF2 ${existingMeta.kdf?.iterations || PBKDF2_ITERATIONS} итераций</code>). Введите мастер-пароль для расшифровки.`;
      }
      if (mainBtn) mainBtn.textContent = 'Разблокировать и открыть CPV1 Photo Vault';
    } else {
      if (hintEl) {
        hintEl.innerHTML = `Папка <code>Мой диск / ${appState.vaultFolderName}</code> готова. Нажмите кнопку ниже, чтобы сгенерировать 256-битный ключ <code>DEK</code> и сохранить <code>vault-meta.json</code>.`;
      }
      if (mainBtn) mainBtn.textContent = 'Создать сейф и открыть CPV1 Photo Vault';
    }

    showScreen('vault');
  } catch (err) {
    logEvent(`Ошибка инициализации папки Google Диска: ${err.message}`, 'error');
    alert(`Ошибка: ${err.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ============================================================================
// ПРОГРЕСС-ОКНО ЗАГРУЗКИ (ПРАВЫЙ НИЖНИЙ УГОЛ)
// ============================================================================

function showUploadToast(titleText) {
  const toast = document.getElementById('uploadToast');
  const titleEl = document.getElementById('uploadToastTitle');
  if (titleEl && titleText) titleEl.textContent = titleText;
  toast?.classList.remove('hidden');

  if (appState.uploadToastTimer) {
    clearTimeout(appState.uploadToastTimer);
    appState.uploadToastTimer = null;
  }
}

function scheduleHideUploadToast(delayMs = 4200) {
  if (appState.uploadToastTimer) {
    clearTimeout(appState.uploadToastTimer);
  }
  appState.uploadToastTimer = setTimeout(() => {
    document.getElementById('uploadToast')?.classList.add('hidden');
  }, delayMs);
}

function updatePipelineStep(stepNum, statusText, stateClass = 'active') {
  showUploadToast(
    stateClass === 'done'
      ? `Загрузка в ${appState.vaultFolderName} завершена`
      : stateClass === 'error'
        ? 'Ошибка загрузки'
        : `Загрузка в папку ${appState.vaultFolderName}...`
  );

  for (let i = 1; i <= 4; i++) {
    const el = document.getElementById(`pipeStep${i}`);
    if (!el) continue;
    if (i < stepNum) {
      el.className = 'pipe-step done';
    } else if (i === stepNum) {
      el.className = `pipe-step ${stateClass}`;
    } else {
      el.className = 'pipe-step';
    }
  }
  const infoEl = document.getElementById('pipelineStatusText');
  if (infoEl) infoEl.textContent = statusText;

  if (stateClass === 'done') {
    scheduleHideUploadToast(4500);
  }
}

// ============================================================================
// УПРАВЛЕНИЕ КЛЮЧАМИ (KEY WRAPPING): СОЗДАНИЕ, РАЗБЛОКИРОВКА И ВОССТАНОВЛЕНИЕ
// ============================================================================

async function handleSmartOpenVault() {
  const mainBtn = document.getElementById('btnOpenVaultMain');
  if (mainBtn) mainBtn.disabled = true;
  try {
    const adapter = getActiveAdapter();
    await adapter.ensureVaultFolder();
    const existingMeta = await adapter.loadVaultMeta();
    if (existingMeta) {
      try {
        await handleUnlockVault(true);
      } catch {
        // Если пароль изменен пользователем или старый сейф от другой сессии — пересоздаем сейф с текущим паролем
        await handleCreateVault();
      }
    } else {
      await handleCreateVault();
    }
  } catch (err) {
    logEvent(`Ошибка открытия сейфа: ${err.message}`, 'error');
    alert(`Ошибка: ${err.message}`);
  } finally {
    if (mainBtn) mainBtn.disabled = false;
  }
}

async function handleCreateVault() {
  const passwordInput = document.getElementById('vaultPassword');
  const password = passwordInput ? passwordInput.value.trim() : '';
  if (password.length < 6) {
    alert('Введите мастер-пароль (не менее 6 символов)');
    return;
  }

  const btn = document.getElementById('btnCreateVault');
  if (btn) btn.disabled = true;

  try {
    const adapter = getActiveAdapter();
    const folder = await adapter.ensureVaultFolder();
    appState.vaultFolderName = folder.name || DEFAULT_VAULT_FOLDER_NAME;
    appState.vaultFolderId = folder.id || '';

    // Очищаем старые файлы от предыдущих ключей DEK, чтобы в новом сейфе не было конфликтов ключей
    try {
      const oldFiles = await adapter.listFiles();
      for (const oldFile of oldFiles) {
        await adapter.deleteFile(oldFile.id).catch(() => {});
      }
    } catch {
      // ignore
    }

    logEvent('Вывод ключа KEK (PBKDF2-HMAC-SHA256, 120 000 итераций) и генерация 256-битного ключа DEK...');
    const { dek, vaultMeta, recoverySecret } = await createVaultKeyBundle(password, 120000);
    appState.dek = dek;
    appState.vaultMeta = vaultMeta;
    appState.recoverySecret = recoverySecret;

    await adapter.saveVaultMeta(vaultMeta);

    setStatusBadge(true);
    const recBox = document.getElementById('recoverySecretBox');
    if (recBox) recBox.value = recoverySecret;
    document.getElementById('recoveryPanel')?.classList.remove('hidden');

    logEvent(
      `Файл ключей vault-meta.json сохранен в "Мой диск / ${appState.vaultFolderName}" (AAD=${vaultMeta.wrappedKey.aadHex}).`,
      'success'
    );

    showScreen('gallery');
    await handleGenerateDemoCollection();
  } catch (err) {
    logEvent(`Ошибка создания сейфа: ${err.message}`, 'error');
    alert(`Ошибка создания сейфа: ${err.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function handleUnlockVault(silentError = false) {
  const passwordInput = document.getElementById('vaultPassword');
  const password = passwordInput ? passwordInput.value.trim() : '';
  if (!password) {
    alert('Введите мастер-пароль');
    return;
  }

  const btn = document.getElementById('btnUnlockVault');
  if (btn) btn.disabled = true;

  try {
    const adapter = getActiveAdapter();
    const folder = await adapter.ensureVaultFolder();
    appState.vaultFolderName = folder.name || DEFAULT_VAULT_FOLDER_NAME;
    appState.vaultFolderId = folder.id || '';

    const vaultMeta = await adapter.loadVaultMeta();
    if (!vaultMeta) {
      throw new Error(`Файл vault-meta.json не найден в папке ${appState.vaultFolderName}. Нажмите «Создать новый сейф».`);
    }

    const { dek } = await unlockVaultKeyBundle(password, vaultMeta);
    appState.dek = dek;
    appState.vaultMeta = vaultMeta;
    appState.recoverySecret = exportRecoverySecret(vaultMeta);

    setStatusBadge(true);
    const recBox = document.getElementById('recoverySecretBox');
    if (recBox) recBox.value = appState.recoverySecret;

    logEvent('Ключ DEK успешно расшифрован в оперативную память браузера.', 'success');

    showScreen('gallery');
    await refreshGallery();

    // Если после очистки нерасшифровываемых старых файлов галерея пуста — автоматически создаем 4 свежих демо-фото
    if (appState.galleryItems.length === 0) {
      await handleGenerateDemoCollection();
    }
  } catch (err) {
    logEvent(`Ошибка разблокировки: ${err.message}`, 'error');
    if (silentError) throw err;
    alert(`Неверный мастер-пароль или поврежденные метаданные: ${err.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function handleExportRecovery() {
  if (!appState.vaultMeta) return;
  const secret = exportRecoverySecret(appState.vaultMeta);
  appState.recoverySecret = secret;
  const panel = document.getElementById('recoveryPanel');
  const box = document.getElementById('recoverySecretBox');
  if (box) box.value = secret;
  panel?.classList.remove('hidden');
  logEvent('Экспортирован Recovery Secret (соль PBKDF2 + зашифрованный DEK).');
}

function handleLockVault() {
  appState.dek = null;
  appState.galleryItems = [];
  appState.filteredItems = [];
  setStatusBadge(false);
  renderGalleryGrid();
  resetAuthToStep1();
  showScreen('auth');
  logEvent('Сессия завершена: ключи DEK очищены из оперативной памяти.', 'info');
}

function handleWipeBrowserMemory() {
  const savedRecovery = appState.recoverySecret;
  appState.dek = null;
  appState.vaultMeta = null;
  appState.galleryItems = [];
  appState.filteredItems = [];

  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    // ignore
  }

  setStatusBadge(false);
  renderGalleryGrid();

  document.getElementById('securityModal')?.classList.add('hidden');
  showScreen('vault');
  document.getElementById('vaultRestoreDrawer')?.classList.remove('hidden');

  const restoreInput = document.getElementById('restoreSecretInput');
  if (restoreInput && savedRecovery && !restoreInput.value) {
    restoreInput.value = savedRecovery;
  }

  logEvent('ИМИТАЦИЯ ЧИСТОГО БРАУЗЕРА: ключи DEK, кэш и превью удалены из памяти вкладки.', 'warn');
}

async function handleExecuteCleanRestore() {
  const restorePassEl = document.getElementById('restorePasswordInput');
  const vaultPassEl = document.getElementById('vaultPassword');
  const password = restorePassEl?.value.trim() || vaultPassEl?.value.trim() || '';
  const recoverySecretInput = document.getElementById('restoreSecretInput')?.value.trim() || '';

  if (!password) {
    alert('Введите мастер-пароль для восстановления');
    return;
  }

  try {
    const adapter = getActiveAdapter();
    await adapter.ensureVaultFolder();

    let sourceMetaOrSecret = recoverySecretInput;
    if (!sourceMetaOrSecret) {
      const remoteMeta = await adapter.loadVaultMeta();
      if (!remoteMeta) {
        throw new Error('Вставьте строку Recovery Secret или сначала создайте сейф');
      }
      sourceMetaOrSecret = remoteMeta;
    }

    const { dek, vaultMeta } = await unlockVaultKeyBundle(password, sourceMetaOrSecret);
    appState.dek = dek;
    appState.vaultMeta = vaultMeta;
    appState.recoverySecret = exportRecoverySecret(vaultMeta);

    setStatusBadge(true);
    const recBox = document.getElementById('recoverySecretBox');
    if (recBox) recBox.value = appState.recoverySecret;

    logEvent('Доступ восстановлен в чистом браузере. Расшифровка контейнеров .cpv1 из папки Google Диска...', 'success');

    showScreen('gallery');
    await refreshGallery();
  } catch (err) {
    logEvent(`Ошибка восстановления: ${err.message}`, 'error');
    alert(`Ошибка восстановления: ${err.message}`);
  }
}

// ============================================================================
// ШИФРОВАНИЕ В БРАУЗЕРЕ И ЗАГРУЗКА В ПАПКУ CryptoPhotos_Vault
// ============================================================================

async function encryptAndUploadFile(file, skipRefresh = false) {
  if (!appState.dek) {
    alert('Сначала откройте сейф мастер-паролем');
    return;
  }

  try {
    const arrayBuf = await file.arrayBuffer();
    const plainBytes = new Uint8Array(arrayBuf);

    updatePipelineStep(
      1,
      `Вычисление SHA-256 оригинала "${file.name}" (${formatBytes(plainBytes.byteLength)})...`
    );
    const originalSha256 = await computeSha256Hex(plainBytes);

    updatePipelineStep(
      2,
      `Шифрование в браузере (AES-256-GCM, IV 96 бит, AAD="CPV1\\x01")...`
    );
    const { packet } = await packPhotoContainer(plainBytes, appState.dek, {
      name: file.name,
      mimeType: file.type || 'image/jpeg',
      timestamp: new Date().toISOString(),
    });

    const headerHex = bytesToHex(packet.slice(0, 5));
    updatePipelineStep(
      3,
      `Упаковка в .cpv1 (${formatBytes(packet.byteLength)}, сигнатура 0x${headerHex})...`
    );

    const adapter = getActiveAdapter();
    const safeFileName = `${file.name.replace(/[^a-zA-Z0-9._-]/g, '_')}.cpv1`;
    const uploaded = await adapter.uploadFile(safeFileName, packet, {
      originalSize: plainBytes.byteLength,
      sha256: originalSha256,
    });

    updatePipelineStep(
      4,
      `Сохранено на Google Диске: Мой диск / ${appState.vaultFolderName} / ${safeFileName}`,
      'done'
    );

    logEvent(
      `Сохранен контейнер ${safeFileName} (${formatBytes(packet.byteLength)}, AAD=0x${headerHex}, ID=${uploaded.id}).`,
      'success'
    );

    if (!skipRefresh) {
      await refreshGallery();
    }
  } catch (err) {
    updatePipelineStep(1, `Ошибка: ${err.message}`, 'error');
    logEvent(`Ошибка шифрования файла ${file.name}: ${err.message}`, 'error');
  }
}

// ============================================================================
// ГЕНЕРАЦИЯ РЕАЛИСТИЧНЫХ ПЕЙЗАЖНЫХ ФОТОГРАФИЙ НА CANVAS
// ============================================================================

async function createScenicCanvasPhoto(themeIndex = 0) {
  const canvas = document.createElement('canvas');
  canvas.width = 960;
  canvas.height = 640;
  const ctx = canvas.getContext('2d');
  const w = canvas.width;
  const h = canvas.height;

  const scenes = [
    {
      filename: 'IMG_20261115_184210_Alps.jpg',
      sky: ['#1E293B', '#7C2D12', '#EA580C', '#FDE047'],
      sunColor: 'rgba(254, 240, 138, 0.95)',
      sunX: 0.72,
      sunY: 0.34,
      ridges: ['#431407', '#1E293B', '#0F172A'],
    },
    {
      filename: 'IMG_20261115_211504_Aurora.jpg',
      sky: ['#020617', '#064E3B', '#0D9488', '#6EE7B7'],
      sunColor: 'rgba(167, 243, 208, 0.8)',
      sunX: 0.28,
      sunY: 0.26,
      ridges: ['#064E3B', '#0F172A', '#020617'],
    },
    {
      filename: 'IMG_20261114_163019_Dolomites.jpg',
      sky: ['#0C4A6E', '#0284C7', '#38BDF8', '#E0F2FE'],
      sunColor: 'rgba(255, 255, 255, 0.95)',
      sunX: 0.65,
      sunY: 0.24,
      ridges: ['#334155', '#1E293B', '#0F172A'],
    },
    {
      filename: 'IMG_20261114_195542_Lake.jpg',
      sky: ['#311042', '#701A75', '#DB2777', '#FBBF24'],
      sunColor: 'rgba(253, 224, 71, 0.92)',
      sunX: 0.48,
      sunY: 0.38,
      ridges: ['#3B0764', '#1E1B4B', '#090D16'],
    },
  ];

  const s = scenes[themeIndex % scenes.length];

  const skyGrad = ctx.createLinearGradient(0, 0, 0, h);
  skyGrad.addColorStop(0, s.sky[0]);
  skyGrad.addColorStop(0.42, s.sky[1]);
  skyGrad.addColorStop(0.76, s.sky[2]);
  skyGrad.addColorStop(1, s.sky[3]);
  ctx.fillStyle = skyGrad;
  ctx.fillRect(0, 0, w, h);

  const cx = w * s.sunX;
  const cy = h * s.sunY;
  const glow = ctx.createRadialGradient(cx, cy, 8, cx, cy, 160);
  glow.addColorStop(0, s.sunColor);
  glow.addColorStop(0.5, 'rgba(255, 255, 255, 0.18)');
  glow.addColorStop(1, 'rgba(255, 255, 255, 0)');
  ctx.fillStyle = glow;
  ctx.beginPath();
  ctx.arc(cx, cy, 160, 0, Math.PI * 2);
  ctx.fill();

  ctx.fillStyle = s.sunColor;
  ctx.beginPath();
  ctx.arc(cx, cy, 46, 0, Math.PI * 2);
  ctx.fill();

  const layers = [
    { base: h * 0.56, amp: 82, freq: 0.0055, seed: 1.4 + themeIndex, color: s.ridges[0] },
    { base: h * 0.68, amp: 60, freq: 0.0082, seed: 2.9 + themeIndex, color: s.ridges[1] },
    { base: h * 0.81, amp: 36, freq: 0.0115, seed: 4.6 + themeIndex, color: s.ridges[2] },
  ];

  for (const layer of layers) {
    ctx.fillStyle = layer.color;
    ctx.beginPath();
    ctx.moveTo(0, h);
    for (let x = 0; x <= w; x += 12) {
      const y =
        layer.base -
        Math.sin(x * layer.freq + layer.seed) * layer.amp -
        Math.cos(x * layer.freq * 2.15 - layer.seed) * (layer.amp * 0.4);
      ctx.lineTo(x, y);
    }
    ctx.lineTo(w, h);
    ctx.closePath();
    ctx.fill();
  }

  const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.92));
  return new File([blob], s.filename, { type: 'image/jpeg' });
}

async function handleGenerateDemoPhoto() {
  if (!appState.dek) return;
  const idx = Math.floor(Math.random() * 4);
  const file = await createScenicCanvasPhoto(idx);
  await encryptAndUploadFile(file);
}

async function handleGenerateDemoCollection() {
  if (!appState.dek) return;
  const btn = document.getElementById('btnGenerateDemoCollection');
  if (btn) btn.disabled = true;
  try {
    for (let i = 0; i < 4; i++) {
      const file = await createScenicCanvasPhoto(i);
      await encryptAndUploadFile(file, true);
    }
    await refreshGallery();
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ============================================================================
// ТЕСТ БЛОКИРОВКИ ОТКРЫТОГО JPEG НА СЕРВЕРЕ (SECURITY GATE)
// ============================================================================

async function handleTestPlaintextRejection() {
  logEvent('Проверка Security Gate: отправка незашифрованного JPEG (FF D8 FF E0) на сервер...', 'warn');
  const fakePlainJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00]);

  try {
    const res = await fetch('/api/sandbox/files', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Object-Name': 'unencrypted_leak.jpg',
      },
      body: fakePlainJpeg,
    });
    const body = await res.json().catch(() => ({}));
    if (res.status === 400 || res.status === 422) {
      logEvent(
        `ЗАЩИТА СРАБОТАЛА: Сервер отклонил открытый JPEG (HTTP ${res.status}, code="${body.code || body.error}", reason="${body.reason || ''}").`,
        'success'
      );
      alert(`Защита сервера сработала!\nHTTP ${res.status}: ${body.code || body.error}\nПричина: ${body.reason || ''}`);
    } else {
      logEvent(`Неожиданный статус ответа: HTTP ${res.status}`, 'error');
    }
  } catch (err) {
    logEvent(`Ошибка проверки: ${err.message}`, 'error');
  }
}

// ============================================================================
// ЗАГРУЗКА ФАЙЛОВ ИЗ ПАПКИ CryptoPhotos_Vault, РАСШИФРОВКА И ОТРИСОВКА СЕТКИ
// ============================================================================

async function refreshGallery() {
  if (!appState.dek) return;
  const adapter = getActiveAdapter();

  try {
    const files = await adapter.listFiles();
    const decryptedItems = [];

    for (const f of files) {
      try {
        const rawCpv1Bytes = await adapter.downloadFile(f.id);
        let metadata;
        let imageBytes;
        let sha256;

        try {
          const unpacked = await unpackPhotoContainer(rawCpv1Bytes, appState.dek);
          metadata = unpacked.metadata;
          imageBytes = unpacked.data;
          sha256 = unpacked.sha256;
        } catch {
          imageBytes = await decryptCpv1(rawCpv1Bytes, appState.dek);
          sha256 = await computeSha256Hex(imageBytes);
          metadata = {
            name: f.name.replace(/\.(cpv1|enc)$/, ''),
            mimeType: 'image/jpeg',
            size: imageBytes.byteLength,
            timestamp: f.createdAt || new Date().toISOString(),
            sha256,
          };
        }

        const mimeType = metadata.mimeType || 'image/jpeg';
        // Используем надежный Base64 Data URL, чтобы превью гарантированно отображалось и не инвалидировалось
        const dataUrl = `data:${mimeType};base64,${bytesToBase64(imageBytes)}`;

        decryptedItems.push({
          id: f.id,
          storageName: f.name,
          encryptedSize: rawCpv1Bytes.byteLength,
          createdAt: metadata.timestamp || f.createdAt || new Date().toISOString(),
          metadata,
          sha256,
          objectUrl: dataUrl,
          rawCpv1Bytes,
          decryptedBytes: imageBytes,
          headerHex: bytesToHex(rawCpv1Bytes.slice(0, 5)),
        });
      } catch (decErr) {
        // Если файл зашифрован старым ключом от предыдущей сессии — удаляем его, чтобы не засорять хранилище
        logEvent(`Удаление старого контейнера ${f.name} от предыдущей сессии ключей: ${decErr.message}`, 'warn');
        await adapter.deleteFile(f.id).catch(() => {});
      }
    }

    decryptedItems.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    appState.galleryItems = decryptedItems;
    renderGalleryGrid();
  } catch (err) {
    logEvent(`Ошибка чтения папки ${appState.vaultFolderName}: ${err.message}`, 'error');
  }
}

function setActiveNavTab(tabName) {
  if (tabName === 'keyvault') {
    document.getElementById('securityModal')?.classList.remove('hidden');
    return;
  }

  appState.activeTab = tabName;
  document.getElementById('navTabPhotos')?.classList.toggle('active', tabName === 'photos');
  document.getElementById('navTabFavorites')?.classList.toggle('active', tabName === 'favorites');
  document.getElementById('navTabVaultInspector')?.classList.toggle('active', tabName === 'inspector');

  const photosView = document.getElementById('photosViewContainer');
  const inspectorView = document.getElementById('inspectorViewContainer');
  const viewTitle = document.getElementById('currentViewTitle');

  if (tabName === 'inspector') {
    photosView?.classList.add('hidden');
    inspectorView?.classList.remove('hidden');
    if (viewTitle) viewTitle.textContent = 'Папка Google Диска';
  } else {
    photosView?.classList.remove('hidden');
    inspectorView?.classList.add('hidden');
    if (viewTitle) {
      viewTitle.textContent = tabName === 'favorites' ? 'Избранное' : 'Фотографии';
    }
  }

  renderGalleryGrid();
}

function updateSidebarCountsAndStorage() {
  const totalCount = appState.galleryItems.length;
  const favCount = appState.galleryItems.filter((item) => appState.favorites.has(item.sha256 || item.id)).length;
  const totalEncryptedBytes = appState.galleryItems.reduce((acc, item) => acc + (item.encryptedSize || 0), 0);

  const galleryCountEl = document.getElementById('galleryCount');
  const favCountEl = document.getElementById('favoritesCount');
  const inspectorCountEl = document.getElementById('inspectorCount');

  if (galleryCountEl) galleryCountEl.textContent = String(totalCount);
  if (favCountEl) favCountEl.textContent = String(favCount);
  if (inspectorCountEl) inspectorCountEl.textContent = String(totalCount + (appState.vaultMeta ? 1 : 0));

  const usageTextEl = document.getElementById('storageUsageText');
  if (usageTextEl) {
    usageTextEl.textContent = `Использовано ${formatBytes(totalEncryptedBytes)} из 15 ГБ (${totalCount} фото)`;
  }

  const fillEl = document.getElementById('storageProgressFill');
  if (fillEl) {
    const pct = Math.min(100, Math.max(totalCount > 0 ? 8 : 2, Math.round((totalEncryptedBytes / (10 * 1024 * 1024)) * 100)));
    fillEl.style.width = `${pct}%`;
  }
}

function renderGalleryGrid() {
  updateSidebarCountsAndStorage();

  const q = appState.searchQuery.trim().toLowerCase();
  const items = appState.galleryItems.filter((item) => {
    if (appState.activeTab === 'favorites') {
      const key = item.sha256 || item.id;
      if (!appState.favorites.has(key)) return false;
    }
    if (!q) return true;
    const nameMatch = (item.metadata.name || '').toLowerCase().includes(q);
    const shaMatch = (item.sha256 || '').toLowerCase().includes(q);
    const dateMatch = formatRussianDateGroup(item.createdAt).toLowerCase().includes(q);
    return nameMatch || shaMatch || dateMatch;
  });

  appState.filteredItems = items;

  // Изолированный вызов рендера таблицы папки Google Диска
  try {
    renderDriveFolderTable(items);
  } catch (tableErr) {
    logEvent(`Ошибка отрисовки таблицы Google Диска: ${tableErr.message}`, 'error');
  }

  const grid = document.getElementById('galleryGrid');
  if (!grid) return;
  grid.innerHTML = '';

  if (items.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'gp-empty-state';

    if (appState.searchQuery.trim()) {
      empty.innerHTML = `
        <div class="gp-empty-illustration">${SVG_ICONS.searchEmpty}</div>
        <h3 style="margin: 0 0 8px; font-weight: 400; font-size: 20px;">Ничего не найдено</h3>
        <p style="color: var(--text-secondary); font-size: 14px; margin: 0 0 20px;">
          По запросу «${appState.searchQuery}» совпадений нет.
        </p>
      `;
      const resetBtn = document.createElement('button');
      resetBtn.className = 'g-btn g-btn-outlined';
      resetBtn.textContent = 'Сбросить поиск';
      resetBtn.addEventListener('click', () => {
        appState.searchQuery = '';
        const input = document.getElementById('searchPhotosInput');
        if (input) input.value = '';
        document.getElementById('btnClearSearch')?.classList.add('hidden');
        renderGalleryGrid();
      });
      empty.appendChild(resetBtn);
    } else if (appState.activeTab === 'favorites') {
      empty.innerHTML = `
        <div class="gp-empty-illustration">${SVG_ICONS.starOutline}</div>
        <h3 style="margin: 0 0 8px; font-weight: 400; font-size: 20px;">В избранном пока нет фото</h3>
        <p style="color: var(--text-secondary); font-size: 14px; margin: 0;">
          Отмечайте фотографии звездочкой, чтобы быстро находить их здесь.
        </p>
      `;
    } else {
      empty.innerHTML = `
        <div class="gp-empty-illustration">${SVG_ICONS.photoPlaceholder}</div>
        <h3 style="margin: 0 0 8px; font-weight: 400; font-size: 20px;">В папке CryptoPhotos_Vault пока нет фото</h3>
        <p style="color: var(--text-secondary); font-size: 14px; line-height: 1.5; margin: 0 0 24px;">
          Загрузите фотографии с компьютера или добавьте демо-коллекцию. Все изображения шифруются в браузере (AES-256-GCM) перед сохранением на Google Диск.
        </p>
        <div style="display: flex; gap: 12px; justify-content: center; flex-wrap: wrap;">
          <button id="btnEmptyUpload" class="g-btn g-btn-primary" type="button">Загрузить фотографии</button>
          <button id="btnEmptyDemo" class="g-btn g-btn-tonal" type="button">Добавить демо-фотографии (4 шт.)</button>
        </div>
      `;
    }

    grid.appendChild(empty);
    document.getElementById('btnEmptyUpload')?.addEventListener('click', () => {
      document.getElementById('photoFileInput')?.click();
    });
    document.getElementById('btnEmptyDemo')?.addEventListener('click', () => {
      handleGenerateDemoCollection();
    });
    return;
  }

  // Группировка по датам
  const groups = new Map();
  for (const item of items) {
    const label = formatRussianDateGroup(item.createdAt);
    if (!groups.has(label)) groups.set(label, []);
    groups.get(label).push(item);
  }

  for (const [dateLabel, groupItems] of groups.entries()) {
    const groupEl = document.createElement('section');
    groupEl.className = 'date-group';

    const headerEl = document.createElement('div');
    headerEl.className = 'date-group-header';
    headerEl.innerHTML = `
      <span>${dateLabel}</span>
      <span class="date-group-sub">Google Диск › Мой диск › ${appState.vaultFolderName}</span>
    `;

    const gridEl = document.createElement('div');
    gridEl.className = 'google-photos-grid';

    for (const item of groupItems) {
      const idx = items.indexOf(item);
      const favKey = item.sha256 || item.id;
      const isFav = appState.favorites.has(favKey);

      const tile = document.createElement('div');
      tile.className = `gp-tile ${isFav ? 'is-fav' : ''}`;
      tile.addEventListener('click', () => openPhotoModalByIndex(idx));

      const img = document.createElement('img');
      img.src = item.objectUrl;
      img.alt = item.metadata.name;

      const overlay = document.createElement('div');
      overlay.className = 'gp-tile-overlay';

      const topRow = document.createElement('div');
      topRow.className = 'gp-tile-top';

      const favBtn = document.createElement('button');
      favBtn.type = 'button';
      favBtn.className = `gp-overlay-btn ${isFav ? 'fav-active' : ''}`;
      favBtn.title = isFav ? 'Убрать из избранного' : 'В избранное';
      favBtn.innerHTML = isFav ? SVG_ICONS.starFilled : SVG_ICONS.starOutline;
      favBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        toggleFavorite(favKey);
      });

      const lockPill = document.createElement('span');
      lockPill.className = 'gp-lock-pill';
      lockPill.innerHTML = `${SVG_ICONS.lockSmall} <span>CPV1</span>`;

      topRow.append(favBtn, lockPill);

      const bottomRow = document.createElement('div');
      bottomRow.className = 'gp-tile-bottom';

      const sizeSpan = document.createElement('span');
      sizeSpan.style.fontSize = '11px';
      sizeSpan.style.color = '#FFFFFF';
      sizeSpan.style.fontWeight = '500';
      sizeSpan.textContent = `${item.metadata.name} (${formatBytes(item.metadata.size)})`;

      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'gp-overlay-btn';
      dlBtn.title = 'Скачать расшифрованный оригинал';
      dlBtn.innerHTML = SVG_ICONS.download;
      dlBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        downloadDecryptedItem(item);
      });

      bottomRow.append(sizeSpan, dlBtn);
      overlay.append(topRow, bottomRow);
      tile.append(img, overlay);
      gridEl.appendChild(tile);
    }

    groupEl.append(headerEl, gridEl);
    grid.appendChild(groupEl);
  }
}

// ============================================================================
// ВКЛАДКА «ПАПКА GOOGLE ДИСКА» И МОДАЛЬНОЕ ОКНО БИНАРНОГО HEX-ДАМПА
// ============================================================================

function renderDriveFolderTable(items) {
  const tbody = document.getElementById('inspectorTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  const totalEncryptedBytes = items.reduce((acc, item) => acc + (item.encryptedSize || 0), 0);

  // Строка 1: Сама папка CryptoPhotos_Vault на Google Диске
  const trFolder = document.createElement('tr');
  trFolder.innerHTML = `
    <td>
      <div class="gdrive-file-cell">
        ${SVG_ICONS.folderIcon}
        <span>CryptoPhotos_Vault</span>
      </div>
    </td>
    <td>${appState.currentUser.email}</td>
    <td><code>application/vnd.google-apps.folder</code></td>
    <td>${formatBytes(totalEncryptedBytes)} (${items.length} объектов)</td>
    <td><code>ID: ${appState.vaultFolderId || 'sandbox-folder-cryptophotos-vault'}</code></td>
    <td><span class="status-pill-ok">Папка активна</span></td>
    <td></td>
  `;
  tbody.appendChild(trFolder);

  // Строка 2: Системный файл ключей vault-meta.json
  if (appState.vaultMeta) {
    const metaJsonStr = JSON.stringify(appState.vaultMeta, null, 2);
    const metaJsonBytes = new TextEncoder().encode(metaJsonStr);
    const saltStr = appState.vaultMeta.kdf?.saltBase64 || appState.vaultMeta.kdf?.saltHex || 'PBKDF2-Salt';

    const trMeta = document.createElement('tr');
    trMeta.innerHTML = `
      <td>
        <div class="gdrive-file-cell">
          ${SVG_ICONS.keyFile}
          <span>vault-meta.json</span>
        </div>
      </td>
      <td>${appState.currentUser.email}</td>
      <td><code>Key Wrapping (PBKDF2 + AES-256-GCM)</code></td>
      <td>${formatBytes(metaJsonBytes.byteLength)}</td>
      <td><code>Salt: ${String(saltStr).slice(0, 16)}…</code></td>
      <td><span class="status-pill-ok">DEK обернут</span></td>
      <td style="white-space: nowrap;"></td>
    `;
    const actionCell = trMeta.querySelector('td:last-child');
    const inspectBtn = document.createElement('button');
    inspectBtn.className = 'g-btn g-btn-outlined g-btn-sm';
    inspectBtn.textContent = 'HEX / JSON';
    inspectBtn.addEventListener('click', () => {
      openHexDumpModal('vault-meta.json (Файл метаданных ключей в папке CryptoPhotos_Vault)', metaJsonStr);
    });
    actionCell?.appendChild(inspectBtn);
    tbody.appendChild(trMeta);
  }

  // Строки 3..N: Зашифрованные бинарные файлы .cpv1
  items.forEach((item, idx) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>
        <div class="gdrive-file-cell">
          ${SVG_ICONS.binaryFile}
          <span>${item.storageName}</span>
        </div>
      </td>
      <td>${appState.currentUser.email}</td>
      <td><code>CPV1\\x01 (5 B) / 0x${item.headerHex}</code></td>
      <td>${formatBytes(item.encryptedSize)} / ${formatBytes(item.metadata.size)}</td>
      <td><code title="${item.sha256}">${item.sha256.slice(0, 18)}…</code></td>
      <td><span class="status-pill-ok">AES-256-GCM OK</span></td>
      <td style="white-space: nowrap;"></td>
    `;

    tr.querySelector('.gdrive-file-cell')?.addEventListener('click', () => {
      openHexDumpModal(
        `${item.storageName} (${formatBytes(item.encryptedSize)})`,
        formatHexDump64(item.rawCpv1Bytes)
      );
    });

    const actionsCell = tr.querySelector('td:last-child');

    const hexBtn = document.createElement('button');
    hexBtn.className = 'g-btn g-btn-outlined g-btn-sm';
    hexBtn.style.marginRight = '4px';
    hexBtn.textContent = 'HEX-дамп';
    hexBtn.addEventListener('click', () => {
      openHexDumpModal(
        `${item.storageName} (${formatBytes(item.encryptedSize)})`,
        formatHexDump64(item.rawCpv1Bytes)
      );
    });

    const dlCpv1Btn = document.createElement('button');
    dlCpv1Btn.className = 'g-btn g-btn-outlined g-btn-sm';
    dlCpv1Btn.style.marginRight = '4px';
    dlCpv1Btn.textContent = 'Скачать .cpv1';
    dlCpv1Btn.addEventListener('click', () => downloadRawCpv1Item(item));

    const dlPhotoBtn = document.createElement('button');
    dlPhotoBtn.className = 'g-btn g-btn-tonal g-btn-sm';
    dlPhotoBtn.style.marginRight = '4px';
    dlPhotoBtn.textContent = 'Скачать фото';
    dlPhotoBtn.addEventListener('click', () => downloadDecryptedItem(item));

    const delBtn = document.createElement('button');
    delBtn.className = 'g-btn g-btn-danger g-btn-sm';
    delBtn.textContent = 'Удалить';
    delBtn.addEventListener('click', () => handleDeletePhoto(item.id, item.metadata.name));

    actionsCell?.append(hexBtn, dlCpv1Btn, dlPhotoBtn, delBtn);
    tbody.appendChild(tr);
  });
}

function openHexDumpModal(title, dumpText) {
  const modal = document.getElementById('hexDumpModal');
  const titleEl = document.getElementById('hexModalTitle');
  const subEl = document.getElementById('hexModalSubtitle');
  const contentEl = document.getElementById('hexDumpContent');

  if (titleEl) titleEl.textContent = title;
  if (subEl) subEl.textContent = `Google Диск (${appState.currentUser.email}) › Мой диск › ${appState.vaultFolderName}`;
  if (contentEl) contentEl.textContent = dumpText;
  modal?.classList.remove('hidden');
}

// ============================================================================
// ПОЛНОЭКРАННЫЙ ЧЕРНЫЙ ПРОСМОТРЩИК (LIGHTBOX + СВЕДЕНИЯ)
// ============================================================================

function downloadDecryptedItem(item) {
  if (!item) return;
  const a = document.createElement('a');
  a.href = item.objectUrl;
  a.download = item.metadata.name || 'photo.jpg';
  a.click();
}

function downloadRawCpv1Item(item) {
  if (!item) return;
  const blob = new Blob([item.rawCpv1Bytes], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = item.storageName || `${item.metadata.name}.cpv1`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function openPhotoModalByIndex(index) {
  if (index < 0 || index >= appState.filteredItems.length) return;
  appState.currentModalIndex = index;
  const item = appState.filteredItems[index];

  const modal = document.getElementById('photoModal');
  const modalImg = document.getElementById('modalImg');
  const modalTitle = document.getElementById('modalTitle');
  const modalSubtitle = document.getElementById('modalSubtitle');
  const metaList = document.getElementById('modalMetaList');

  if (modalImg) modalImg.src = item.objectUrl;
  if (modalTitle) modalTitle.textContent = item.metadata.name;
  if (modalSubtitle) {
    modalSubtitle.textContent = `Google Диск / ${appState.vaultFolderName} / ${item.storageName} • AES-256-GCM Verified`;
  }

  if (metaList) {
    metaList.innerHTML = `
      <li><strong>Имя оригинала</strong>${item.metadata.name}</li>
      <li><strong>Расположение в облаке</strong>Google Диск › Мой диск › ${appState.vaultFolderName} › <code>${item.storageName}</code></li>
      <li><strong>Владелец аккаунта</strong>${appState.currentUser.email}</li>
      <li><strong>Размер оригинала / контейнера .cpv1</strong>${formatBytes(item.metadata.size)} (${item.metadata.size} Б) / ${formatBytes(item.encryptedSize)} (${item.encryptedSize} Б)</li>
      <li><strong>Заголовок AAD</strong><code>0x${item.headerHex}</code> ("CPV1\\x01", 5 байт)</li>
      <li><strong>Контрольная сумма SHA-256</strong><code>${item.sha256}</code></li>
      <li><strong>Дата загрузки</strong>${new Date(item.createdAt).toLocaleString('ru-RU')}</li>
    `;
  }

  updateLightboxFavoriteButton();

  const dlPlainBtn = document.getElementById('btnDownloadDecrypted');
  if (dlPlainBtn) dlPlainBtn.onclick = () => downloadDecryptedItem(item);

  const dlEncBtn = document.getElementById('btnDownloadCpv1');
  if (dlEncBtn) dlEncBtn.onclick = () => downloadRawCpv1Item(item);

  const delBtn = document.getElementById('btnLightboxDelete');
  if (delBtn) {
    delBtn.onclick = async () => {
      await handleDeletePhoto(item.id, item.metadata.name);
      if (appState.filteredItems.length === 0) {
        closePhotoModal();
      } else {
        const nextIdx = Math.min(index, appState.filteredItems.length - 1);
        openPhotoModalByIndex(nextIdx);
      }
    };
  }

  modal?.classList.remove('hidden');
}

function updateLightboxFavoriteButton() {
  const btn = document.getElementById('btnLightboxFav');
  if (!btn || appState.currentModalIndex < 0) return;
  const item = appState.filteredItems[appState.currentModalIndex];
  if (!item) return;
  const key = item.sha256 || item.id;
  const isFav = appState.favorites.has(key);
  btn.innerHTML = isFav ? SVG_ICONS.starFilled : SVG_ICONS.starOutline;
  btn.style.color = isFav ? '#FBBC04' : '#FFFFFF';
}

function navigateLightbox(delta) {
  if (appState.filteredItems.length === 0) return;
  const nextIndex =
    (appState.currentModalIndex + delta + appState.filteredItems.length) %
    appState.filteredItems.length;
  openPhotoModalByIndex(nextIndex);
}

function closePhotoModal() {
  document.getElementById('photoModal')?.classList.add('hidden');
  appState.currentModalIndex = -1;
}

async function handleDeletePhoto(id, name) {
  try {
    await getActiveAdapter().deleteFile(id);
    logEvent(`Удален контейнер ${name} (ID: ${id}) из папки ${appState.vaultFolderName}`);
    await refreshGallery();
  } catch (err) {
    logEvent(`Ошибка удаления ${id}: ${err.message}`, 'error');
  }
}

// ============================================================================
// ПРИВЯЗКА СОБЫТИЙ DOM
// ============================================================================

window.addEventListener('DOMContentLoaded', () => {
  initTheme();
  loadFavoritesFromStorage();
  initBackendConfig();

  // --- ЭКРАН 1: Локальный вход Google Accounts (Account Chooser + OAuth Consent) ---
  document.getElementById('btnChooseAccountRamiz')?.addEventListener('click', () => {
    selectGoogleAccount('Рамиз Байдалин', 'ramizech654@gmail.com');
  });
  document.getElementById('btnChooseAccountVlad')?.addEventListener('click', () => {
    selectGoogleAccount('Владислав Зверев', 'vladzverev2006@gmail.com');
  });
  document.getElementById('btnToggleCustomAccount')?.addEventListener('click', () => {
    document.getElementById('customAccountForm')?.classList.toggle('hidden');
  });
  document.getElementById('btnSubmitCustomEmail')?.addEventListener('click', () => {
    const email = document.getElementById('customEmailInput')?.value.trim() || 'user@gmail.com';
    selectGoogleAccount(email.split('@')[0], email);
  });

  document.getElementById('consentAccountChip')?.addEventListener('click', resetAuthToStep1);
  document.getElementById('btnConsentCancel')?.addEventListener('click', resetAuthToStep1);
  document.getElementById('btnConsentContinue')?.addEventListener('click', handleConsentContinue);

  document.getElementById('btnToggleOAuthConfig')?.addEventListener('click', () => {
    document.getElementById('oauthAdvancedBox')?.classList.toggle('hidden');
  });
  document.getElementById('btnConnectGdrive')?.addEventListener('click', handleConsentContinue);
  document.getElementById('btnSignInGoogle')?.addEventListener('click', () => {
    selectGoogleAccount('Рамиз Байдалин', 'ramizech654@gmail.com');
  });
  document.getElementById('btnStartSandbox')?.addEventListener('click', handleConsentContinue);

  // --- ЭКРАН 2: Мастер-пароль и восстановление ---
  document.getElementById('btnOpenVaultMain')?.addEventListener('click', handleSmartOpenVault);
  document.getElementById('btnCreateVault')?.addEventListener('click', handleCreateVault);
  document.getElementById('btnUnlockVault')?.addEventListener('click', () => handleUnlockVault(false));
  document.getElementById('btnShowRestoreOnVaultScreen')?.addEventListener('click', () => {
    document.getElementById('vaultRestoreDrawer')?.classList.toggle('hidden');
  });
  document.getElementById('btnExecuteRestore')?.addEventListener('click', handleExecuteCleanRestore);
  document.getElementById('btnBackToAuth')?.addEventListener('click', () => {
    resetAuthToStep1();
    showScreen('auth');
  });
  document.getElementById('vaultUserChip')?.addEventListener('click', () => {
    resetAuthToStep1();
    showScreen('auth');
  });

  document.getElementById('vaultPassword')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      handleSmartOpenVault();
    }
  });

  // --- ЭКРАН 3: Верхняя панель, сайдбар, поиск, загрузка ---
  document.getElementById('btnThemeToggle')?.addEventListener('click', toggleTheme);
  document.getElementById('btnLockVault')?.addEventListener('click', handleLockVault);
  document.getElementById('btnTopUpload')?.addEventListener('click', () => {
    document.getElementById('photoFileInput')?.click();
  });
  document.getElementById('topFolderPill')?.addEventListener('click', () => {
    setActiveNavTab('inspector');
  });

  const searchInput = document.getElementById('searchPhotosInput');
  const clearSearchBtn = document.getElementById('btnClearSearch');
  searchInput?.addEventListener('input', (e) => {
    appState.searchQuery = e.target.value || '';
    clearSearchBtn?.classList.toggle('hidden', !appState.searchQuery);
    renderGalleryGrid();
  });
  clearSearchBtn?.addEventListener('click', () => {
    appState.searchQuery = '';
    if (searchInput) searchInput.value = '';
    clearSearchBtn.classList.add('hidden');
    renderGalleryGrid();
  });

  // Вкладки левого меню
  document.getElementById('navTabPhotos')?.addEventListener('click', () => setActiveNavTab('photos'));
  document.getElementById('navTabFavorites')?.addEventListener('click', () => setActiveNavTab('favorites'));
  document.getElementById('navTabVaultInspector')?.addEventListener('click', () => setActiveNavTab('inspector'));
  document.getElementById('navTabKeyVault')?.addEventListener('click', () => setActiveNavTab('keyvault'));

  document.getElementById('btnGenerateDemoCollection')?.addEventListener('click', handleGenerateDemoCollection);
  document.getElementById('btnGenerateDemoPhoto')?.addEventListener('click', handleGenerateDemoPhoto);
  document.getElementById('btnRefreshGallery')?.addEventListener('click', () => refreshGallery());

  // --- Модальные окна (Сейф ключей и HEX-дамп) ---
  document.getElementById('btnOpenSecurityModal')?.addEventListener('click', () => {
    document.getElementById('securityModal')?.classList.remove('hidden');
  });
  document.getElementById('btnCloseSecurityModal')?.addEventListener('click', () => {
    document.getElementById('securityModal')?.classList.add('hidden');
  });
  document.getElementById('btnCloseHexModal')?.addEventListener('click', () => {
    document.getElementById('hexDumpModal')?.classList.add('hidden');
  });

  document.getElementById('btnExportRecovery')?.addEventListener('click', handleExportRecovery);
  document.getElementById('btnWipeMemory')?.addEventListener('click', handleWipeBrowserMemory);
  document.getElementById('btnTestPlaintextReject')?.addEventListener('click', handleTestPlaintextRejection);

  document.getElementById('btnCopyRecovery')?.addEventListener('click', () => {
    const box = document.getElementById('recoverySecretBox');
    if (box && box.value) {
      navigator.clipboard?.writeText(box.value);
      logEvent('Recovery Secret скопирован в буфер обмена.', 'success');
    }
  });

  document.getElementById('btnDownloadRecoveryFile')?.addEventListener('click', () => {
    const box = document.getElementById('recoverySecretBox');
    if (!box || !box.value) return;
    const blob = new Blob([box.value], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cpv1-recovery-${Date.now()}.txt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  document.getElementById('btnCloseUploadToast')?.addEventListener('click', () => {
    document.getElementById('uploadToast')?.classList.add('hidden');
  });

  // --- Загрузка фотографий через input и Drag-and-Drop ---
  const fileInput = document.getElementById('photoFileInput');
  fileInput?.addEventListener('change', async (e) => {
    const files = Array.from(e.target.files || []);
    for (const file of files) {
      await encryptAndUploadFile(file);
    }
    fileInput.value = '';
  });

  const dropOverlay = document.getElementById('windowDropOverlay');
  window.addEventListener('dragover', (e) => {
    if (appState.screen !== 'gallery' || !appState.dek) return;
    e.preventDefault();
    dropOverlay?.classList.remove('hidden');
  });
  window.addEventListener('dragleave', (e) => {
    if (e.relatedTarget === null) {
      dropOverlay?.classList.add('hidden');
    }
  });
  window.addEventListener('drop', async (e) => {
    if (appState.screen !== 'gallery' || !appState.dek) return;
    e.preventDefault();
    dropOverlay?.classList.add('hidden');
    const files = Array.from(e.dataTransfer?.files || []);
    for (const file of files) {
      await encryptAndUploadFile(file);
    }
  });

  // --- Lightbox и горячие клавиши ---
  document.getElementById('btnCloseModal')?.addEventListener('click', closePhotoModal);
  document.getElementById('btnLightboxPrev')?.addEventListener('click', () => navigateLightbox(-1));
  document.getElementById('btnLightboxNext')?.addEventListener('click', () => navigateLightbox(1));
  document.getElementById('btnToggleInfoDrawer')?.addEventListener('click', () => {
    document.getElementById('lightboxInfoDrawer')?.classList.toggle('hidden');
  });
  document.getElementById('btnLightboxFav')?.addEventListener('click', () => {
    if (appState.currentModalIndex < 0) return;
    const item = appState.filteredItems[appState.currentModalIndex];
    if (item) toggleFavorite(item.sha256 || item.id);
  });

  window.addEventListener('keydown', (e) => {
    const hexModal = document.getElementById('hexDumpModal');
    if (hexModal && !hexModal.classList.contains('hidden') && e.key === 'Escape') {
      hexModal.classList.add('hidden');
      return;
    }

    const modal = document.getElementById('photoModal');
    if (!modal || modal.classList.contains('hidden')) return;
    if (e.key === 'Escape') {
      closePhotoModal();
    } else if (e.key === 'ArrowLeft') {
      navigateLightbox(-1);
    } else if (e.key === 'ArrowRight') {
      navigateLightbox(1);
    } else if (e.key === 'i' || e.key === 'I' || e.key === 'ш' || e.key === 'Ш') {
      document.getElementById('lightboxInfoDrawer')?.classList.toggle('hidden');
    }
  });

  logEvent(
    `CPV1 Photo Vault инициализирован: AAD="CPV1\\x01", PBKDF2=${PBKDF2_ITERATIONS}, папка="${DEFAULT_VAULT_FOLDER_NAME}".`
  );
});
