/**
 * PhotoVault — Клиентское приложение защищенной облачной фотогалереи (ES Module)
 * Работает с реальным Google OAuth 2.0 и Google Drive (папка CryptoPhotos_Vault),
 * с плавной адаптацией под смартфоны (свайпы, нижняя навигация) и ПК.
 */

import {
  PBKDF2_ITERATIONS,
  computeSha256Hex,
  createVaultKeyBundle,
  rewrapVaultKeyBundle,
  unlockVaultKeyBundle,
  exportRecoverySecret,
  isMasterRecoveryKey,
  exportMasterRecoveryKey,
  importMasterRecoveryKey,
  packPhotoContainer,
  unpackPhotoContainer,
  packGalleryIndex,
  unpackGalleryIndex,
  decryptCpv1,
} from './crypto/cpv1.js';

import {
  DEFAULT_VAULT_FOLDER_NAME,
  SandboxRestAdapter,
  GoogleDriveAdapter,
} from './storage/storage-adapter.js';

import { parseExifMetadata, parseDateFromFilename, resolvePhotoMetadata } from './exif.js';

const FAVORITES_KEY = 'photovault_favs_v1';
const THEME_KEY = 'photovault_theme_v1';
const IMAGE_EXT_RE = /\.(jpe?g|png|webp|gif|bmp|avif|heic|heif)$/i;
const DOWNLOAD_CONCURRENCY = 4;
const THUMB_MAX_DIM = 420;
const THUMB_QUALITY = 0.78;

const ICONS = {
  starFilled:
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 17.27L18.18 21l-1.64-7.03L22 9.24l-7.19-.61L12 2 9.19 8.63 2 9.24l5.46 4.73L5.82 21z"/></svg>',
  starOutline:
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M22 9.24l-7.19-.62L12 2 9.19 8.63 2 9.24l5.46 4.73L5.82 21 12 17.27 18.18 21l-1.63-7.03L22 9.24zM12 15.4l-3.76 2.27 1-4.28-3.32-2.88 4.38-.38L12 6.1l1.71 4.04 4.38.38-3.32 2.88 1 4.28L12 15.4z"/></svg>',
  download:
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z"/></svg>',
  photo:
    '<svg width="34" height="34" viewBox="0 0 24 24" fill="currentColor"><path d="M21 19V5c0-1.1-.9-2-2-2H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2zM8.5 13.5l2.5 3.01L14.5 12l4.5 6H5l3.5-4.5z"/></svg>',
  search:
    '<svg width="34" height="34" viewBox="0 0 24 24" fill="currentColor"><path d="M15.5 14h-.79l-.28-.27A6.471 6.471 0 0 0 16 9.5 6.5 6.5 0 1 0 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z"/></svg>',
  folder:
    '<svg width="36" height="36" viewBox="0 0 24 24" fill="currentColor"><path d="M10 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z"/></svg>',
  sun: '<path d="M6.76 4.84l-1.8-1.79-1.41 1.41 1.79 1.79 1.42-1.41zM4 10.5H1v2h3v-2zm9-9.95h-2V3.5h2V.55zm7.45 3.91l-1.41-1.41-1.79 1.79 1.41 1.41 1.79-1.79zm-3.21 13.7l1.79 1.8 1.41-1.41-1.8-1.79-1.4 1.4zM20 10.5v2h3v-2h-3zm-8-5c-3.31 0-6 2.69-6 6s2.69 6 6 6 6-2.69 6-6-2.69-6-6-6zm-1 16.95h2V19.5h-2v2.95zm-7.45-3.91l1.41 1.41 1.79-1.8-1.41-1.41-1.79 1.8z"/>',
  moon: '<path d="M12 3a9 9 0 1 0 9 9c0-.46-.04-.92-.1-1.36a5.389 5.389 0 0 1-4.4 2.26 5.403 5.403 0 0 1-3.14-9.8c-.44-.06-.9-.1-1.36-.1z"/>',
};

// Состояние приложения (ключи и расшифрованные данные живут только в памяти текущей вкладки)
const state = {
  screen: 'auth', // 'auth' | 'vault' | 'gallery'
  tab: 'photos', // 'photos' | 'favorites' | 'albums'
  selectedAlbum: null, // string | null
  selectedPeriod: null, // null | { type: 'year', year } | { type: 'month', year, month } | { type: 'day', year, month, day }
  mode: 'sandbox', // 'gdrive' | 'sandbox'
  googleOAuthConfigured: false,
  maxUploadBytes: 25 * 1024 * 1024,
  csrfToken: '',
  googleAccessToken: '',
  tokenExpiresAt: 0,
  user: {
    name: 'Пользователь',
    email: '',
    picture: '',
  },
  quota: null, // { limit, usage }
  folderAuxBytes: 0, // Вес служебных файлов и миниатюр внутри папки CryptoPhotos_Vault
  vaultExists: false,
  vaultCheckState: 'unknown', // 'unknown' | 'checking' | 'exists' | 'confirmed_absent' | 'orphaned_photos' | 'error'
  dek: null,
  vaultMeta: null,
  recoverySecret: '',
  searchQuery: '',
  favorites: new Set(),
  itemCache: new Map(), // fileId -> { id, storageName, thumbId, encryptedSize, createdAt, metadata, sha256, thumbUrl, fullUrl, isLegacy }
  items: [],
  filteredItems: [],
  isLoadingGallery: false,
  modalIndex: -1,
  modalZoomed: false,
  lightboxLoadSeq: 0,
  pendingDeleteItem: null,
  uploadHideTimer: null,
  drivePermissionMissing: false,
  indexSaveChain: Promise.resolve(),
};

// ============================================================================
// АДАПТЕРЫ ХРАНИЛИЩА С АВТООБНОВЛЕНИЕМ ИСТЕКШЕГО GOOGLE ACCESS TOKEN
// ============================================================================

async function fetchCsrfToken() {
  try {
    const res = await fetch('/api/auth/csrf', { credentials: 'same-origin' });
    if (res.ok) {
      const data = await res.json();
      state.csrfToken = data.csrfToken || '';
    }
  } catch {
    // ignore
  }
  return state.csrfToken;
}

async function refreshGoogleSession(forceRefresh = false) {
  if (!state.csrfToken) {
    await fetchCsrfToken();
  }
  const res = await fetch('/api/auth/google/refresh', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'CPV1-Client',
      ...(state.csrfToken ? { 'X-CSRF-Token': state.csrfToken } : {}),
    },
    body: JSON.stringify({ state: state.csrfToken, forceRefresh }),
  });

  if (!res.ok) {
    if (res.status === 403) {
      const errBody = await res.json().catch(() => ({}));
      if (errBody.error === 'DRIVE_PERMISSION_REQUIRED' || errBody.code === 'DRIVE_PERMISSION_REQUIRED') {
        state.drivePermissionMissing = true;
      }
    }
    return null;
  }
  const data = await res.json();
  if (!data.accessToken) return null;

  state.drivePermissionMissing = false;

  state.googleAccessToken = data.accessToken;
  state.tokenExpiresAt = Date.now() + Math.max(60, Number(data.expiresIn || 3600) - 60) * 1000;
  if (data.user) {
    state.user = {
      name: data.user.name || state.user.name,
      email: data.user.email || state.user.email,
      picture: data.user.picture || state.user.picture,
    };
  }
  return state.googleAccessToken;
}

const sandboxAdapter = new SandboxRestAdapter('/api/sandbox/files', '/api/sandbox/vault');

const gdriveAdapter = new GoogleDriveAdapter(
  async () => {
    if (state.googleAccessToken && Date.now() < state.tokenExpiresAt) {
      return state.googleAccessToken;
    }
    const refreshed = await refreshGoogleSession(true);
    if (refreshed) return refreshed;
    throw new Error('Сессия Google истекла. Пожалуйста, войдите снова.');
  },
  DEFAULT_VAULT_FOLDER_NAME,
  {
    onUnauthorized: async () => refreshGoogleSession(true),
  }
);

function getAdapter() {
  return state.mode === 'gdrive' ? gdriveAdapter : sandboxAdapter;
}

// ============================================================================
// УТИЛИТЫ ФОРМАТИРОВАНИЯ, ТЕМЫ, ИЗБРАННОГО И ЧТЕНИЯ ИЗОБРАЖЕНИЙ
// ============================================================================

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} Б`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} КБ`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} МБ`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} ГБ`;
}

function pluralPhotos(n) {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return `${n} фото`;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return `${n} фото`;
  return `${n} фото`;
}

function formatDateGroup(isoStr) {
  try {
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return 'Недавние';
    const now = new Date();
    if (d.toDateString() === now.toDateString()) return 'Сегодня';
    const yesterday = new Date(now.getTime() - 86400000);
    if (d.toDateString() === yesterday.toDateString()) return 'Вчера';
    const sameYear = d.getFullYear() === now.getFullYear();
    return d.toLocaleDateString('ru-RU', {
      day: 'numeric',
      month: 'long',
      ...(sameYear ? {} : { year: 'numeric' }),
    });
  } catch {
    return 'Недавние';
  }
}

function formatFullDate(isoStr) {
  try {
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleString('ru-RU', {
      day: 'numeric',
      month: 'long',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
}

function renderAvatarElement(el, user) {
  if (!el) return;
  const initial = ((user?.name || user?.email || 'П').trim().charAt(0) || 'П').toUpperCase();
  el.innerHTML = '';
  if (user?.picture) {
    const img = document.createElement('img');
    img.src = user.picture;
    img.alt = user.name || 'Профиль';
    img.referrerPolicy = 'no-referrer';
    img.onerror = () => {
      el.textContent = initial;
    };
    el.appendChild(img);
  } else {
    el.textContent = initial;
  }
}

function loadFavorites() {
  try {
    const raw = localStorage.getItem(FAVORITES_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) state.favorites = new Set(parsed);
    }
  } catch {
    // ignore
  }
}

function saveFavorites() {
  try {
    localStorage.setItem(FAVORITES_KEY, JSON.stringify(Array.from(state.favorites)));
  } catch {
    // ignore
  }
}

function toggleFavorite(key) {
  if (state.favorites.has(key)) state.favorites.delete(key);
  else state.favorites.add(key);
  saveFavorites();
  renderCurrentView();
  updateLightboxFavIcon();
}

function initTheme() {
  let theme = 'light';
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'dark' || saved === 'light') {
      theme = saved;
    } else if (window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
      theme = 'dark';
    }
  } catch {
    // ignore
  }
  document.documentElement.setAttribute('data-theme', theme);
  updateThemeIcon();
}

function toggleTheme() {
  const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    // ignore
  }
  updateThemeIcon();
}

function updateThemeIcon() {
  const svg = document.getElementById('themeIconSvg');
  if (!svg) return;
  svg.innerHTML = document.documentElement.getAttribute('data-theme') === 'dark' ? ICONS.sun : ICONS.moon;
}

/**
 * Измеряет оригинальное разрешение снимка и одновременно генерирует лёгкую миниатюру
 * прямо в браузере (до шифрования и отправки в облако), чтобы при открытии галереи
 * не приходилось скачивать полноразмерные файлы.
 */
function generateThumbnailAndDimensions(fileOrBlob, maxDim = THUMB_MAX_DIM, quality = THUMB_QUALITY) {
  return new Promise((resolve) => {
    const url = URL.createObjectURL(fileOrBlob);
    const img = new Image();
    img.onload = () => {
      const origW = img.naturalWidth || 0;
      const origH = img.naturalHeight || 0;
      try {
        if (!origW || !origH) {
          URL.revokeObjectURL(url);
          resolve({ width: 0, height: 0, thumbBytes: null, thumbMimeType: 'image/jpeg', thumbBlob: null });
          return;
        }
        const scale = Math.min(1, maxDim / Math.max(origW, origH));
        const tw = Math.max(1, Math.round(origW * scale));
        const th = Math.max(1, Math.round(origH * scale));
        const canvas = document.createElement('canvas');
        canvas.width = tw;
        canvas.height = th;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          URL.revokeObjectURL(url);
          resolve({ width: origW, height: origH, thumbBytes: null, thumbMimeType: 'image/jpeg', thumbBlob: null });
          return;
        }
        ctx.drawImage(img, 0, 0, tw, th);
        canvas.toBlob(
          async (blob) => {
            URL.revokeObjectURL(url);
            if (!blob) {
              resolve({ width: origW, height: origH, thumbBytes: null, thumbMimeType: 'image/jpeg', thumbBlob: null });
              return;
            }
            const ab = await blob.arrayBuffer();
            resolve({
              width: origW,
              height: origH,
              thumbBytes: new Uint8Array(ab),
              thumbMimeType: blob.type || 'image/jpeg',
              thumbBlob: blob,
            });
          },
          'image/jpeg',
          quality
        );
      } catch {
        URL.revokeObjectURL(url);
        resolve({ width: origW, height: origH, thumbBytes: null, thumbMimeType: 'image/jpeg', thumbBlob: null });
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      resolve({ width: 0, height: 0, thumbBytes: null, thumbMimeType: 'image/jpeg', thumbBlob: null });
    };
    img.src = url;
  });
}

async function areDeksEqual(dekA, dekB) {
  if (!dekA || !dekB) return false;
  try {
    const [a, b] = await Promise.all([
      crypto.subtle.exportKey('raw', dekA),
      crypto.subtle.exportKey('raw', dekB),
    ]);
    const ba = new Uint8Array(a);
    const bb = new Uint8Array(b);
    if (ba.byteLength !== bb.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < ba.byteLength; i++) diff |= ba[i] ^ bb[i];
    return diff === 0;
  } catch {
    return false;
  }
}

function isImageFile(file) {
  if (!file || file.size <= 0) return false;
  if (file.type && file.type.startsWith('image/')) return true;
  return IMAGE_EXT_RE.test(file.name || '');
}

function extractAlbumFromFile(file) {
  const rel = file.webkitRelativePath || file._relativePath || '';
  if (!rel || !rel.includes('/')) return '';
  const parts = rel.split('/').filter(Boolean);
  return parts.length >= 2 ? parts[0] : '';
}

function evaluatePasswordStrength(pass) {
  if (!pass) return { pct: 0, color: 'var(--border)', text: '' };
  let score = 0;
  if (pass.length >= 6) score += 1;
  if (pass.length >= 10) score += 1;
  if (/[A-ZА-Я]/.test(pass) && /[a-zа-я]/.test(pass)) score += 1;
  if (/\d/.test(pass)) score += 1;
  if (/[^A-Za-zА-Яа-я0-9]/.test(pass)) score += 1;

  if (score <= 2) return { pct: 33, color: '#EA4335', text: 'Слабый' };
  if (score <= 3) return { pct: 66, color: '#FBBC04', text: 'Средний' };
  return { pct: 100, color: '#1E8E3E', text: 'Надёжный' };
}

// ============================================================================
// ЭКРАНЫ, УВЕДОМЛЕНИЯ И ПЛАВАЮЩИЙ ПРОГРЕСС ЗАГРУЗКИ
// ============================================================================

function showScreen(name) {
  state.screen = name;
  document.getElementById('screenAuth')?.classList.toggle('hidden', name !== 'auth');
  document.getElementById('screenVault')?.classList.toggle('hidden', name !== 'vault');
  document.getElementById('screenGallery')?.classList.toggle('hidden', name !== 'gallery');
  updateUserProfileUI();
}

function updateUserProfileUI() {
  renderAvatarElement(document.getElementById('vaultAvatar'), state.user);
  renderAvatarElement(document.getElementById('btnTopAvatar'), state.user);
  renderAvatarElement(document.getElementById('settingsAvatar'), state.user);

  const labelEl = document.getElementById('vaultUserLabel');
  if (labelEl) {
    labelEl.textContent = state.user.name ? `Альбом • ${state.user.name}` : 'Личный альбом';
  }
  const sName = document.getElementById('settingsUserName');
  const sEmail = document.getElementById('settingsUserEmail');
  if (sName) sName.textContent = state.user.name || 'Пользователь';
  if (sEmail) sEmail.textContent = state.user.email || (state.mode === 'sandbox' ? 'Локальный режим' : '');
}

function showUploadPill(text, pct = 0, autoHideMs = 0) {
  const pill = document.getElementById('uploadPill');
  const txtEl = document.getElementById('uploadPillText');
  const fillEl = document.getElementById('uploadProgressFill');
  if (txtEl) txtEl.textContent = text;
  if (fillEl) fillEl.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  pill?.classList.remove('hidden');

  if (state.uploadHideTimer) {
    clearTimeout(state.uploadHideTimer);
    state.uploadHideTimer = null;
  }
  if (autoHideMs > 0) {
    state.uploadHideTimer = setTimeout(() => {
      pill?.classList.add('hidden');
    }, autoHideMs);
  }
}

function showVaultError(msg) {
  const box = document.getElementById('vaultErrorBox');
  if (!box) return;
  if (!msg) {
    box.classList.add('hidden');
    box.textContent = '';
  } else {
    box.textContent = msg;
    box.classList.remove('hidden');
  }
}

// ============================================================================
// ИНИЦИАЛИЗАЦИЯ И ВХОД ЧЕРЕЗ НАСТОЯЩИЙ GOOGLE OAUTH 2.0
// ============================================================================

function isDrivePermissionError(err) {
  if (!err) return false;
  if (err.status === 403 || err.code === 'DRIVE_PERMISSION_REQUIRED') return true;
  const msg = String(err.message || '');
  return msg.includes('_403') || msg.includes('DRIVE_PERMISSION_REQUIRED');
}

function showDrivePermissionRecovery(visible = true) {
  const box = document.getElementById('drivePermissionBox');
  const features = document.getElementById('authFeatureList');
  const banner = document.getElementById('authErrorBanner');
  const googleBtnSpan = document.querySelector('#btnSignInGoogle span');

  box?.classList.toggle('hidden', !visible);
  features?.classList.toggle('hidden', visible);
  if (visible) {
    banner?.classList.add('hidden');
    if (googleBtnSpan) googleBtnSpan.textContent = 'Войти через другой аккаунт Google';
  } else if (googleBtnSpan) {
    googleBtnSpan.textContent = 'Войти через Google';
  }
}

async function handleDrivePermissionMissing() {
  const emailHint = state.user?.email || '';
  clearRamSecrets();
  state.vaultMeta = null;
  state.recoverySecret = '';
  state.googleAccessToken = '';
  state.tokenExpiresAt = 0;
  state.quota = null;
  state.drivePermissionMissing = true;
  gdriveAdapter.resetFolderCache();

  // Стираем сломанную сессию без прав на Google Диск, чтобы ошибка не зависала после обновления страницы
  try {
    if (!state.csrfToken) await fetchCsrfToken();
    await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'CPV1-Client',
        ...(state.csrfToken ? { 'X-CSRF-Token': state.csrfToken } : {}),
      },
      body: JSON.stringify({ state: state.csrfToken, keepHintEmail: emailHint }),
    });
  } catch {
    // ignore
  }

  showScreen('auth');
  showDrivePermissionRecovery(true);
}

async function initApp() {
  initTheme();
  loadFavorites();

  // Проверяем, не вернул ли Google ошибку авторизации в URL (?auth_error=...)
  const params = new URLSearchParams(window.location.search);
  const authErr = params.get('auth_error');
  let missingDriveFromRedirect = false;
  if (authErr) {
    window.history.replaceState({}, document.title, window.location.pathname);
    if (authErr === 'drive_permission_required') {
      missingDriveFromRedirect = true;
      state.drivePermissionMissing = true;
    } else {
      const errMap = {
        access_denied: 'Вход через Google был отменён. Вы можете попробовать ещё раз.',
        csrf_failed: 'Срок действия запроса входа истёк. Нажмите «Войти через Google» ещё раз.',
        token_exchange_failed: 'Не удалось завершить вход через Google. Попробуйте ещё раз.',
        oauth_not_configured: 'На этом сервере ещё не подключены ключи Google OAuth.',
      };
      const banner = document.getElementById('authErrorBanner');
      if (banner) {
        banner.textContent = errMap[authErr] || 'Не удалось выполнить вход. Попробуйте ещё раз.';
        banner.classList.remove('hidden');
      }
    }
  }

  try {
    const [cfgRes] = await Promise.all([
      fetch('/api/config', { credentials: 'same-origin' }).catch(() => null),
      fetchCsrfToken(),
    ]);

    if (cfgRes && cfgRes.ok) {
      const cfg = await cfgRes.json();
      state.googleOAuthConfigured = Boolean(cfg.googleOAuthConfigured);
      state.maxUploadBytes = Number(cfg.maxUploadBytes || 25 * 1024 * 1024);
    }
  } catch {
    // Работаем в оффлайн/локальном режиме
  }

  // Если ключи Google OAuth не настроены (локальный ноутбук / тесты), показываем опцию локального режима
  document.getElementById('localDemoWrap')?.classList.toggle('hidden', state.googleOAuthConfigured);

  // Если Google вернул вход без галочки Google Диска — сразу показываем помощник с переходом в разрешения Google
  if (missingDriveFromRedirect) {
    showScreen('auth');
    showDrivePermissionRecovery(true);
    return;
  }

  // Если реальный Google OAuth настроен — пробуем тихо восстановить сессию (например, сразу после редиректа от Google)
  if (state.googleOAuthConfigured) {
    const restoredToken = await refreshGoogleSession(false);
    if (restoredToken) {
      state.mode = 'gdrive';
      await prepareVaultScreen();
      return;
    }
    if (state.drivePermissionMissing) {
      showScreen('auth');
      showDrivePermissionRecovery(true);
      return;
    }
  }

  showScreen('auth');
}

async function handleSignInGoogle(reconsent = false) {
  const banner = document.getElementById('authErrorBanner');
  banner?.classList.add('hidden');

  if (!state.googleOAuthConfigured) {
    if (banner) {
      banner.textContent =
        'Для входа через Google необходимо подключить ключи Google Cloud на сервере. Сейчас вы можете открыть локальный режим ниже.';
      banner.classList.remove('hidden');
    }
    document.getElementById('localDemoWrap')?.classList.remove('hidden');
    return;
  }

  const btn = document.getElementById(reconsent ? 'btnReconsentGoogle' : 'btnSignInGoogle');
  if (btn) btn.disabled = true;

  try {
    const urlPath = reconsent ? '/api/auth/google/url?reconsent=1' : '/api/auth/google/url';
    const res = await fetch(urlPath, { credentials: 'same-origin' });
    const data = await res.json();
    if (!res.ok || !data.url) {
      throw new Error('Не удалось получить ссылку авторизации Google');
    }
    // Прямой браузерный переход — идеально работает на iOS Safari, Android Chrome/Firefox и ПК без блокировки попапов
    window.location.assign(data.url);
  } catch (err) {
    if (banner) {
      banner.textContent = err.message || 'Ошибка подключения к серверу';
      banner.classList.remove('hidden');
    }
    if (btn) btn.disabled = false;
  }
}

async function handleStartLocalDemo() {
  state.mode = 'sandbox';
  state.user = {
    name: 'Локальный режим',
    email: 'Хранение на этом сервере',
    picture: '',
  };
  await prepareVaultScreen();
}

// ============================================================================
// ЭКРАН 2: ПОДГОТОВКА ПАПКИ НА GOOGLE ДИСКЕ И ВВОД / СОЗДАНИЕ ПАРОЛЯ
// ============================================================================

async function prepareVaultScreen() {
  showScreen('vault');
  showVaultError('');
  state.vaultCheckState = 'checking';
  document.getElementById('vaultLoadingState')?.classList.remove('hidden');
  document.getElementById('vaultFormState')?.classList.add('hidden');
  document.getElementById('vaultErrorRetryState')?.classList.add('hidden');

  try {
    const adapter = getAdapter();
    await adapter.ensureVaultFolder();

    // Подгружаем реальный профиль и квоту Google Диска (если вошли через Google)
    if (state.mode === 'gdrive') {
      const quotaInfo = await adapter.getStorageQuota();
      if (quotaInfo) {
        state.quota = { limit: quotaInfo.limit, usage: quotaInfo.usage };
        if (quotaInfo.user) {
          state.user = {
            name: quotaInfo.user.name || state.user.name,
            email: quotaInfo.user.email || state.user.email,
            picture: quotaInfo.user.picture || state.user.picture,
          };
        }
        updateUserProfileUI();
      }
    }

    const existingMeta = await adapter.loadVaultMeta();
    if (existingMeta) {
      state.vaultCheckState = 'exists';
      state.vaultExists = true;
      state.vaultMeta = existingMeta;
      configureVaultFormUI('exists');
    } else {
      // Прежде чем разрешить создание новой галереи, подтверждаем отсутствие уже загруженных зашифрованных файлов и индекса
      const [existingFiles, existingIndex] = await Promise.all([
        adapter.listFiles(),
        typeof adapter.loadGalleryIndex === 'function' ? adapter.loadGalleryIndex() : Promise.resolve(null),
      ]);
      if ((Array.isArray(existingFiles) && existingFiles.length > 0) || existingIndex !== null) {
        state.vaultCheckState = 'orphaned_photos';
        state.vaultExists = true;
        state.vaultMeta = null;
        configureVaultFormUI('orphaned_photos');
      } else {
        state.vaultCheckState = 'confirmed_absent';
        state.vaultExists = false;
        state.vaultMeta = null;
        configureVaultFormUI('confirmed_absent');
      }
    }

    document.getElementById('vaultLoadingState')?.classList.add('hidden');
    document.getElementById('vaultErrorRetryState')?.classList.add('hidden');
    document.getElementById('vaultFormState')?.classList.remove('hidden');
    if (state.screen === 'vault') {
      if (state.vaultCheckState === 'orphaned_photos') {
        document.getElementById('restorePasswordInput')?.focus();
      } else {
        document.getElementById('vaultPassword')?.focus();
      }
    }
  } catch (err) {
    if (state.mode === 'gdrive' && isDrivePermissionError(err)) {
      await handleDrivePermissionMissing();
      return;
    }
    // Критическая защита от перезаписи хранилища: при сетевом сбое НЕ показываем форму создания новой галереи!
    state.vaultCheckState = 'error';
    state.vaultExists = false;
    state.vaultMeta = null;
    document.getElementById('vaultLoadingState')?.classList.add('hidden');
    document.getElementById('vaultFormState')?.classList.add('hidden');
    document.getElementById('vaultErrorRetryState')?.classList.remove('hidden');
    const detail = document.getElementById('vaultRetryErrorDetail');
    if (detail) {
      detail.textContent = `Ошибка проверки хранилища: ${err.message || 'Нет ответа от сервера'}`;
      detail.classList.remove('hidden');
    }
  }
}

function configureVaultFormUI(modeOrExists) {
  const mode =
    modeOrExists === true
      ? 'exists'
      : modeOrExists === false
        ? 'confirmed_absent'
        : modeOrExists || 'exists';

  const heading = document.getElementById('vaultHeading');
  const subtitle = document.getElementById('vaultSubtitle');
  const vaultForm = document.getElementById('vaultForm');
  const confirmField = document.getElementById('confirmPasswordField');
  const strengthRow = document.getElementById('strengthRow');
  const resetLinkWrap = document.getElementById('resetVaultLinkWrap');
  const recoveryBox = document.getElementById('recoveryRestoreBox');
  const submitBtn = document.getElementById('btnVaultSubmit');
  const passInput = document.getElementById('vaultPassword');
  const confirmInput = document.getElementById('vaultPasswordConfirm');

  if (passInput) passInput.value = '';
  if (confirmInput) confirmInput.value = '';

  if (mode === 'orphaned_photos') {
    if (heading) heading.textContent = 'Требуется резервный ключ';
    if (subtitle) {
      subtitle.textContent =
        'В папке найдены ваши зашифрованные фото, но файл настроек (vault-meta.json) отсутствует. Восстановите доступ по сохранённому резервному ключу ниже — создание нового ключа заблокировано, чтобы защитить ваши снимки.';
    }
    vaultForm?.classList.add('hidden');
    recoveryBox?.classList.remove('hidden');
    resetLinkWrap?.classList.remove('hidden');
  } else if (mode === 'exists') {
    if (heading) heading.textContent = 'Введите пароль';
    if (subtitle) subtitle.textContent = 'Введите пароль, который вы придумали при первом входе';
    vaultForm?.classList.remove('hidden');
    confirmField?.classList.add('hidden');
    strengthRow?.classList.add('hidden');
    recoveryBox?.classList.add('hidden');
    resetLinkWrap?.classList.remove('hidden');
    if (submitBtn) submitBtn.textContent = 'Открыть галерею';
  } else {
    if (heading) heading.textContent = 'Придумайте пароль';
    if (subtitle) {
      subtitle.textContent =
        'Этот пароль защитит все ваши фотографии. Придумайте отдельный пароль (отличный от пароля Google).';
    }
    vaultForm?.classList.remove('hidden');
    confirmField?.classList.remove('hidden');
    strengthRow?.classList.remove('hidden');
    recoveryBox?.classList.add('hidden');
    resetLinkWrap?.classList.add('hidden');
    if (submitBtn) submitBtn.textContent = 'Создать и открыть галерею';
  }
}

async function handleConfirmResetVault() {
  const modal = document.getElementById('confirmResetModal');
  const btn = document.getElementById('btnConfirmResetVault');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Очищаем…';
  }

  try {
    const adapter = getAdapter();
    if (typeof adapter.deleteAllVaultData === 'function') {
      await adapter.deleteAllVaultData();
    } else {
      await adapter.ensureVaultFolder();
      const oldFiles = await adapter.listFiles().catch(() => []);
      for (const f of oldFiles) {
        await adapter.deleteFile(f.id).catch(() => {});
      }
      await adapter.deleteVaultMeta().catch(() => {});
    }

    clearRamSecrets();
    state.vaultMeta = null;
    state.vaultExists = false;
    state.vaultCheckState = 'confirmed_absent';
    state.recoverySecret = '';
    showVaultError('');
    configureVaultFormUI('confirmed_absent');
    modal?.classList.add('hidden');
    document.getElementById('vaultPassword')?.focus();
  } catch (err) {
    showVaultError(`Не удалось сбросить альбом: ${err.message}`);
    modal?.classList.add('hidden');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Сбросить и задать новый';
    }
  }
}

async function handleVaultFormSubmit(e) {
  e.preventDefault();
  showVaultError('');

  const pass = (document.getElementById('vaultPassword')?.value || '').trim();
  const confirm = (document.getElementById('vaultPasswordConfirm')?.value || '').trim();
  const btn = document.getElementById('btnVaultSubmit');

  if (pass.length < 6) {
    showVaultError('Пароль должен содержать не менее 6 символов.');
    return;
  }

  if (!state.vaultExists) {
    if (state.vaultCheckState !== 'confirmed_absent') {
      showVaultError('Невозможно создать хранилище без подтверждённой проверки Google Диска. Нажмите «Повторить».');
      return;
    }
    if (pass !== confirm) {
      showVaultError('Пароли не совпадают. Проверьте ввод.');
      return;
    }
  }

  if (btn) {
    btn.disabled = true;
    btn.textContent = state.vaultExists ? 'Открываем галерею…' : 'Настраиваем защиту…';
  }

  try {
    const adapter = getAdapter();
    let justCreatedVault = false;
    if (state.vaultExists) {
      const meta = state.vaultMeta || (await adapter.loadVaultMeta());
      if (!meta) {
        throw new Error('Файл настроек альбома не найден. Попробуйте восстановление по резервному ключу.');
      }
      const { dek } = await unlockVaultKeyBundle(pass, meta);
      state.dek = dek;
      state.vaultMeta = meta;
      state.recoverySecret = await exportMasterRecoveryKey(dek);
    } else {
      // Повторная защита от гонки: убеждаемся, что vault-meta.json не появился на Диске до создания нового ключа
      const recheckMeta = await adapter.loadVaultMeta();
      if (recheckMeta) {
        state.vaultMeta = recheckMeta;
        state.vaultExists = true;
        state.vaultCheckState = 'exists';
        configureVaultFormUI('exists');
        showVaultError('На Google Диске уже найдена существующая галерея. Введите ваш действующий пароль.');
        return;
      }

      // 300 000 итераций PBKDF2-HMAC-SHA256: повышенная стойкость (>= 100 000 по ТЗ) и быстро на смартфонах
      const { dek, vaultMeta } = await createVaultKeyBundle(pass, 300000);
      await adapter.saveVaultMeta(vaultMeta, { overwriteExisting: false });
      state.dek = dek;
      state.vaultMeta = vaultMeta;
      state.recoverySecret = await exportMasterRecoveryKey(dek);
      state.vaultExists = true;
      state.vaultCheckState = 'exists';
      justCreatedVault = true;
    }

    showScreen('gallery');
    if (justCreatedVault) {
      openRecoveryOnboardingModal(state.recoverySecret);
    }
    await refreshGallery();
  } catch (err) {
    const msg = String(err.message || '');
    if (msg.includes('VAULT_META_ALREADY_EXISTS')) {
      await prepareVaultScreen();
      showVaultError('Обнаружено существующее хранилище. Введите ваш прежний пароль.');
    } else if (msg.includes('WRONG_PASSWORD') || msg.includes('UNWRAP_AUTH_FAILED')) {
      showVaultError('Неверный пароль. Попробуйте ещё раз.');
    } else {
      showVaultError(`Не удалось открыть галерею: ${msg}`);
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = state.vaultExists ? 'Открыть галерею' : 'Создать и открыть галерею';
    }
  }
}

/**
 * Безопасное восстановление доступа по резервному ключу (БЕЗ старого пароля для CPV1-KEY:...):
 * 1. Импортирует прямой 256-битный ключ восстановления CPV1-KEY:... (старый пароль не нужен!).
 * 2. Сначала проверяет, что ключ действительно расшифровывает существующую галерею (индекс или снимок).
 * 3. Если пользователь указал новый пароль — переобёртывает ключ и обновляет vault-meta.json (только после проверки!).
 * 4. Сохраняет обратную совместимость со старыми ключами CPV1-RECOVERY:... (не перезаписывая существующий vault-meta.json).
 */
async function handleExecuteRestore() {
  showVaultError('');
  const keyStr = (document.getElementById('restoreKeyInput')?.value || '').trim();
  const newPass = (document.getElementById('restorePasswordInput')?.value || '').trim();

  if (!keyStr) {
    showVaultError('Вставьте сохранённый резервный ключ восстановления (CPV1-KEY:...).');
    return;
  }

  const btn = document.getElementById('btnExecuteRestore');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Проверяем ключ…';
  }

  try {
    const adapter = getAdapter();
    await adapter.ensureVaultFolder();

    // Получаем актуальное состояние Диска БЕЗ глушения сетевых ошибок
    const [remoteMeta, remoteIndexBytes, remoteFiles] = await Promise.all([
      adapter.loadVaultMeta(),
      typeof adapter.loadGalleryIndex === 'function' ? adapter.loadGalleryIndex() : Promise.resolve(null),
      adapter.listFiles(),
    ]);

    const verifyDekAgainstRemoteData = async (candidateDek) => {
      if (remoteIndexBytes) {
        try {
          await unpackGalleryIndex(remoteIndexBytes, candidateDek);
          return true;
        } catch {
          throw new Error('RECOVERY_KEY_MISMATCH');
        }
      }
      if (Array.isArray(remoteFiles) && remoteFiles.length > 0) {
        const sampleBytes = await adapter.downloadFile(remoteFiles[0].id);
        try {
          await decryptCpv1(sampleBytes, candidateDek);
          return true;
        } catch {
          throw new Error('RECOVERY_KEY_MISMATCH');
        }
      }
      return false;
    };

    // Вариант 1: Прямой аварийный ключ восстановления CPV1-KEY:XXXX-... (старый пароль НЕ требуется!)
    if (isMasterRecoveryKey(keyStr)) {
      const dek = await importMasterRecoveryKey(keyStr);
      await verifyDekAgainstRemoteData(dek);

      if (newPass.length > 0 && newPass.length < 6) {
        throw new Error('NEW_PASSWORD_TOO_SHORT');
      }
      if (!remoteMeta && newPass.length < 6) {
        throw new Error('NEW_PASSWORD_REQUIRED');
      }

      let activeMeta = remoteMeta;
      if (newPass.length >= 6) {
        // Пользователь задал новый пароль — переобёртываем проверенный DEK новым паролем
        const { vaultMeta: rewrapped } = await rewrapVaultKeyBundle(dek, newPass, 300000);
        await adapter.saveVaultMeta(rewrapped, { overwriteExisting: Boolean(remoteMeta) });
        activeMeta = rewrapped;
      }

      state.dek = dek;
      state.vaultMeta = activeMeta;
      state.vaultExists = true;
      state.vaultCheckState = 'exists';
      state.recoverySecret = await exportMasterRecoveryKey(dek);

      showScreen('gallery');
      await refreshGallery();
      if (newPass.length >= 6) {
        showUploadPill('Доступ восстановлен и новый пароль сохранён', 100, 3600);
      }
      return;
    }

    // Вариант 2: Обратная совместимость со старыми ключами формата CPV1-RECOVERY:...
    if (!newPass) {
      throw new Error('LEGACY_KEY_NEEDS_PASSWORD');
    }

    const { dek, vaultMeta } = await unlockVaultKeyBundle(newPass, keyStr);
    const verifiedAgainstData = await verifyDekAgainstRemoteData(dek);

    if (remoteMeta) {
      if (!verifiedAgainstData) {
        const sameCipher =
          remoteMeta.wrappedKey?.ciphertextBase64 &&
          remoteMeta.wrappedKey.ciphertextBase64 === vaultMeta.wrappedKey?.ciphertextBase64;
        if (!sameCipher) {
          let sameDek = false;
          try {
            const unlockedRemote = await unlockVaultKeyBundle(newPass, remoteMeta);
            sameDek = await areDeksEqual(dek, unlockedRemote.dek);
          } catch {
            sameDek = false;
          }
          if (!sameDek) {
            throw new Error('RECOVERY_META_CONFLICT');
          }
        }
      }
    } else {
      await adapter.saveVaultMeta(vaultMeta, { overwriteExisting: false });
    }

    const activeMeta = remoteMeta || vaultMeta;
    state.dek = dek;
    state.vaultMeta = activeMeta;
    state.vaultExists = true;
    state.vaultCheckState = 'exists';
    state.recoverySecret = await exportMasterRecoveryKey(dek);

    showScreen('gallery');
    await refreshGallery();
  } catch (err) {
    const msg = String(err.message || '');
    if (msg === 'NEW_PASSWORD_TOO_SHORT') {
      showVaultError('Новый пароль должен содержать не менее 6 символов.');
    } else if (msg === 'NEW_PASSWORD_REQUIRED') {
      showVaultError('Задайте новый пароль (от 6 символов), чтобы сохранить восстановленный доступ.');
    } else if (msg === 'LEGACY_KEY_NEEDS_PASSWORD') {
      showVaultError('Для старого формата ключа (CPV1-RECOVERY) введите пароль в поле ниже.');
    } else if (msg === 'INVALID_MASTER_RECOVERY_KEY' || msg === 'NOT_A_MASTER_RECOVERY_KEY') {
      showVaultError('Неверный формат резервного ключа. Проверьте, что код CPV1-KEY:... скопирован полностью.');
    } else if (msg === 'RECOVERY_KEY_MISMATCH') {
      showVaultError(
        'Этот резервный ключ не подходит к фотографиям в вашей галерее (ключ от другой галереи). Данные на Google Диске не изменены.'
      );
    } else if (msg === 'RECOVERY_META_CONFLICT') {
      showVaultError(
        'На Google Диске уже хранятся другие настройки ключа (vault-meta.json). Чтобы защитить данные, перезапись отменена.'
      );
    } else if (msg.includes('WRONG_PASSWORD') || msg.includes('UNWRAP_AUTH_FAILED')) {
      showVaultError('Неверный пароль для этого резервного ключа.');
    } else {
      showVaultError(`Не удалось восстановить доступ: ${msg}`);
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Восстановить доступ';
    }
  }
}

// ============================================================================
// ЗАШИФРОВАННЫЙ ИНДЕКС ГАЛЕРЕИ, ЛЕНИВЫЕ МИНИАТЮРЫ И ЗАГРУЗКА ОРИГИНАЛА ПО ЗАПРОСУ
// ============================================================================

const thumbLoadQueue = [];
const thumbQueuedIds = new Set();
let activeThumbWorkers = 0;
let thumbObserver = null;

function getPreviewUrl(item) {
  return item?.thumbUrl || item?.fullUrl || '';
}

function serializeIndexEntries() {
  const entries = {};
  for (const item of state.itemCache.values()) {
    entries[item.id] = {
      id: item.id,
      storageName: item.storageName || '',
      thumbId: item.thumbId || null,
      encryptedSize: Number(item.encryptedSize || 0),
      metadata: {
        name: item.metadata?.name || 'photo.jpg',
        mimeType: item.metadata?.mimeType || 'image/jpeg',
        size: Number(item.metadata?.size || 0),
        timestamp: item.createdAt || item.metadata?.timestamp || new Date().toISOString(),
        sha256: item.sha256 || item.metadata?.sha256 || '',
        ...(item.metadata?.width ? { width: Number(item.metadata.width) } : {}),
        ...(item.metadata?.height ? { height: Number(item.metadata.height) } : {}),
        ...(item.metadata?.album ? { album: String(item.metadata.album) } : {}),
        ...(item.metadata?.camera ? { camera: String(item.metadata.camera) } : {}),
        ...(item.metadata?.dateSource ? { dateSource: String(item.metadata.dateSource) } : {}),
      },
    };
  }
  return { entries };
}

function persistGalleryIndex() {
  const adapter = getAdapter();
  if (!state.dek || typeof adapter.saveGalleryIndex !== 'function') {
    return Promise.resolve();
  }
  const activeDek = state.dek;
  state.indexSaveChain = state.indexSaveChain
    .catch(() => {})
    .then(async () => {
      if (!state.dek || state.dek !== activeDek) return;
      const packet = await packGalleryIndex(serializeIndexEntries(), activeDek);
      await adapter.saveGalleryIndex(packet);
    })
    .catch(() => {
      // Не прерываем работу UI при временной ошибке обновления индекса
    });
  return state.indexSaveChain;
}

function applyPreviewUrlToDom(itemId, url) {
  if (!url) return;
  const escapedId = typeof CSS !== 'undefined' && CSS.escape ? CSS.escape(itemId) : itemId;
  const nodes = document.querySelectorAll(`[data-thumb-id="${escapedId}"]`);
  for (const el of nodes) {
    const img = el.querySelector('img');
    if (img && img.src !== url) {
      img.src = url;
    }
    el.classList.remove('is-loading-thumb');
  }
}

function resetThumbObserver() {
  if (thumbObserver) {
    thumbObserver.disconnect();
    thumbObserver = null;
  }
  thumbLoadQueue.length = 0;
  thumbQueuedIds.clear();
}

function ensureThumbObserver() {
  if (thumbObserver || typeof IntersectionObserver === 'undefined') return thumbObserver;
  const root = document.getElementById('galleryMain') || null;
  thumbObserver = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const el = entry.target;
        const itemId = el.getAttribute('data-thumb-id');
        thumbObserver?.unobserve(el);
        if (!itemId) continue;
        const item = state.itemCache.get(itemId);
        if (!item) continue;
        const readyUrl = getPreviewUrl(item);
        if (readyUrl) {
          applyPreviewUrlToDom(itemId, readyUrl);
        } else {
          enqueueThumbLoad(itemId);
        }
      }
    },
    { root, rootMargin: '250px 0px', threshold: 0.01 }
  );
  return thumbObserver;
}

function observeThumbElement(el, item) {
  const readyUrl = getPreviewUrl(item);
  if (readyUrl) {
    const img = el.querySelector('img');
    if (img) img.src = readyUrl;
    el.classList.remove('is-loading-thumb');
    return;
  }
  el.setAttribute('data-thumb-id', item.id);
  if (!item.thumbId) {
    // У файла нет отдельной миниатюры — не скачиваем оригинал в сетке, пока пользователь сам не откроет снимок
    el.classList.remove('is-loading-thumb');
    return;
  }
  el.classList.add('is-loading-thumb');
  const obs = ensureThumbObserver();
  if (obs) {
    obs.observe(el);
  } else {
    enqueueThumbLoad(item.id);
  }
}

function enqueueThumbLoad(itemId) {
  if (!itemId || thumbQueuedIds.has(itemId)) return;
  const item = state.itemCache.get(itemId);
  if (!item || getPreviewUrl(item) || !item.thumbId) return;
  thumbQueuedIds.add(itemId);
  thumbLoadQueue.push(itemId);
  pumpThumbQueue();
}

function pumpThumbQueue() {
  while (activeThumbWorkers < DOWNLOAD_CONCURRENCY && thumbLoadQueue.length > 0 && state.dek) {
    const nextId = thumbLoadQueue.shift();
    activeThumbWorkers++;
    loadThumbnailForItem(nextId)
      .catch(() => {})
      .finally(() => {
        activeThumbWorkers--;
        thumbQueuedIds.delete(nextId);
        pumpThumbQueue();
      });
  }
}

async function loadThumbnailForItem(itemId) {
  const item = state.itemCache.get(itemId);
  if (!item || !state.dek) return null;
  if (item.thumbUrl) return item.thumbUrl;
  if (!item.thumbId) return item.fullUrl || null;
  if (item._thumbPromise) return item._thumbPromise;

  const adapter = getAdapter();
  const activeDek = state.dek;

  item._thumbPromise = (async () => {
    try {
      const rawThumbBytes = await adapter.downloadFile(item.thumbId);
      if (!state.dek || state.dek !== activeDek) return null;
      let thumbBytes;
      let mimeType = 'image/jpeg';
      try {
        const unpacked = await unpackPhotoContainer(rawThumbBytes, activeDek);
        thumbBytes = unpacked.data;
        mimeType = unpacked.metadata?.mimeType || 'image/jpeg';
      } catch {
        thumbBytes = await decryptCpv1(rawThumbBytes, activeDek);
      }
      if (!state.dek || state.dek !== activeDek) return null;
      const url = URL.createObjectURL(new Blob([thumbBytes], { type: mimeType }));
      item.thumbUrl = url;
      applyPreviewUrlToDom(item.id, url);
      return url;
    } catch (err) {
      if (state.mode === 'gdrive' && isDrivePermissionError(err)) {
        await handleDrivePermissionMissing();
      }
      return null;
    } finally {
      item._thumbPromise = null;
    }
  })();

  return item._thumbPromise;
}

/**
 * Скачивает и расшифровывает полноразмерный оригинал ОДНОГО снимка строго по требованию
 * (только при открытии в Lightbox или при нажатии «Скачать»).
 */
async function ensureFullImageLoaded(item) {
  if (!item || !state.dek) return null;
  if (item.fullUrl) return item.fullUrl;
  if (item._fullPromise) return item._fullPromise;

  const adapter = getAdapter();
  const activeDek = state.dek;

  item._fullPromise = (async () => {
    try {
      const rawCpv1Bytes = await adapter.downloadFile(item.id);
      if (!state.dek || state.dek !== activeDek) return null;

      let metadata;
      let imageBytes;
      let sha256;
      try {
        const unpacked = await unpackPhotoContainer(rawCpv1Bytes, activeDek);
        metadata = unpacked.metadata;
        imageBytes = unpacked.data;
        sha256 = unpacked.sha256;
      } catch {
        imageBytes = await decryptCpv1(rawCpv1Bytes, activeDek);
        sha256 = await computeSha256Hex(imageBytes);
        metadata = {
          ...(item.metadata || {}),
          name: item.metadata?.name || item.storageName?.replace(/\.(cpv1|enc)$/, '') || 'photo.jpg',
          mimeType: item.metadata?.mimeType || 'image/jpeg',
          size: imageBytes.byteLength,
          timestamp: item.createdAt || new Date().toISOString(),
          sha256,
        };
      }

      if (!state.dek || state.dek !== activeDek) return null;

      const exifInfo = parseExifMetadata(imageBytes);
      const nameDate = parseDateFromFilename(metadata.name);
      const effectiveDate =
        exifInfo.takenAt || nameDate || metadata.timestamp || item.createdAt || new Date().toISOString();
      const effectiveDateSource =
        exifInfo.dateSource || (nameDate ? 'filename' : metadata.dateSource || 'file_modified');

      item.metadata = {
        ...item.metadata,
        ...metadata,
        timestamp: effectiveDate,
        dateSource: effectiveDateSource,
        camera: metadata.camera || exifInfo.camera || item.metadata?.camera || '',
        size: imageBytes.byteLength,
      };
      item.createdAt = effectiveDate;
      item.sha256 = sha256;
      item.encryptedSize = rawCpv1Bytes.byteLength;

      const blob = new Blob([imageBytes], { type: item.metadata.mimeType || 'image/jpeg' });
      item.fullUrl = URL.createObjectURL(blob);
      if (!item.thumbUrl) {
        applyPreviewUrlToDom(item.id, item.fullUrl);
      }
      return item.fullUrl;
    } catch (err) {
      if (state.mode === 'gdrive' && isDrivePermissionError(err)) {
        await handleDrivePermissionMissing();
        return null;
      }
      throw err;
    } finally {
      item._fullPromise = null;
    }
  })();

  return item._fullPromise;
}

// ============================================================================
// ЗАГРУЗКА ФОТОГРАФИЙ И ЦЕЛЫХ ПАПОК В GOOGLE ДИСК (С СОЗДАНИЕМ ЗАШИФРОВАННОЙ МИНИАТЮРЫ)
// ============================================================================

async function uploadSelectedFiles(rawFiles) {
  if (!state.dek) return;
  const imageFiles = Array.from(rawFiles || []).filter(isImageFile);

  if (imageFiles.length === 0) {
    showUploadPill('Не найдено поддерживаемых изображений', 100, 3200);
    return;
  }

  const total = imageFiles.length;
  let uploadedCount = 0;
  let skippedTooBig = 0;
  let failedCount = 0;

  showUploadPill(`Подготовка к загрузке (${total})…`, 5);

  const adapter = getAdapter();

  for (let i = 0; i < total; i++) {
    const file = imageFiles[i];
    const pct = Math.round(((i + 0.3) / total) * 100);
    showUploadPill(`Загрузка фотографий: ${i + 1} из ${total}…`, pct);

    // В локальном режиме проверяем лимит сервера; на реальном Google Диске resumable upload поддерживает большие фото
    if (state.mode === 'sandbox' && file.size > state.maxUploadBytes) {
      skippedTooBig++;
      continue;
    }

    try {
      const [arrayBuf, thumbInfo] = await Promise.all([
        file.arrayBuffer(),
        generateThumbnailAndDimensions(file),
      ]);
      const plainBytes = new Uint8Array(arrayBuf);
      const album = extractAlbumFromFile(file);
      // Извлекаем реальную дату съёмки из EXIF (DateTimeOriginal) или имени файла для таймлайна
      const photoMeta = resolvePhotoMetadata(plainBytes, file);
      const photoDate = photoMeta.takenAt;
      const mimeType = file.type || 'image/jpeg';

      // 1. Шифруем и загружаем лёгкую миниатюру (до отправки в Drive — 100% E2EE)
      let thumbId = null;
      let thumbSize = 0;
      let thumbUrl = '';
      if (thumbInfo.thumbBytes && typeof adapter.uploadThumbnail === 'function') {
        const { packet: thumbPacket } = await packPhotoContainer(thumbInfo.thumbBytes, state.dek, {
          name: 'thumb.jpg',
          mimeType: thumbInfo.thumbMimeType,
          timestamp: photoDate,
        });
        const uploadedThumb = await adapter.uploadThumbnail(thumbPacket);
        thumbId = uploadedThumb?.id || null;
        if (thumbId) {
          thumbSize = thumbPacket.byteLength;
          state.folderAuxBytes = (state.folderAuxBytes || 0) + thumbSize;
          adapter.lastThumbSizes?.set(thumbId, thumbSize);
        }
        if (thumbInfo.thumbBlob) {
          thumbUrl = URL.createObjectURL(thumbInfo.thumbBlob);
        }
      }

      // 2. Шифруем и загружаем полноразмерный оригинал .cpv1
      const { packet, metadata, sha256 } = await packPhotoContainer(plainBytes, state.dek, {
        name: file.name,
        mimeType,
        timestamp: photoDate,
        width: thumbInfo.width,
        height: thumbInfo.height,
        album,
        camera: photoMeta.camera,
        dateSource: photoMeta.dateSource,
      });

      // Zero-Knowledge: в облаке используем случайное обезличенное имя файла — оригинальное имя, дата и камера зашифрованы внутри .cpv1
      const opaqueName =
        state.mode === 'gdrive'
          ? `cpv1_${crypto.randomUUID()}.cpv1`
          : `${file.name.replace(/[^a-zA-Z0-9._-]/g, '_')}.cpv1`;
      const uploaded = await adapter.uploadFile(opaqueName, packet, { kind: 'photo' });

      // Сразу кладём в локальный кэш ObjectURL, чтобы не скачивать только что загруженное фото обратно с Диска
      const fullUrl = URL.createObjectURL(new Blob([plainBytes], { type: mimeType }));
      const newItem = {
        id: uploaded.id,
        storageName: uploaded.name || opaqueName,
        thumbId,
        thumbSize,
        encryptedSize: packet.byteLength,
        createdAt: metadata.timestamp,
        metadata,
        sha256,
        thumbUrl: thumbUrl || fullUrl,
        fullUrl,
      };
      state.itemCache.set(newItem.id, newItem);
      state.items.unshift(newItem);
      state.items.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
      uploadedCount++;
      renderCurrentView();

      if (uploadedCount % 5 === 0) {
        await persistGalleryIndex();
      }
    } catch (err) {
      if (state.mode === 'gdrive' && isDrivePermissionError(err)) {
        document.getElementById('uploadPill')?.classList.add('hidden');
        await handleDrivePermissionMissing();
        return;
      }
      failedCount++;
    }
  }

  if (uploadedCount > 0) {
    await persistGalleryIndex();
  }

  let summary = `Готово: загружено ${uploadedCount} из ${total}`;
  if (skippedTooBig > 0) summary += ` (пропущено больших: ${skippedTooBig})`;
  if (failedCount > 0) summary += ` (ошибок: ${failedCount})`;
  showUploadPill(summary, 100, 3800);

  // Обновляем квоту Google Диска в фоне
  if (state.mode === 'gdrive') {
    adapter.getStorageQuota().then((q) => {
      if (q) {
        state.quota = { limit: q.limit, usage: q.usage };
        updateCountsAndStorage();
      }
    });
  }
}

// Рекурсивное чтение папок при перетаскивании мышкой (Drag & Drop папок на ПК)
async function readDroppedItems(dataTransfer) {
  const items = Array.from(dataTransfer?.items || []);
  const entries = items
    .map((it) => (typeof it.webkitGetAsEntry === 'function' ? it.webkitGetAsEntry() : null))
    .filter(Boolean);

  if (entries.length === 0) {
    return Array.from(dataTransfer?.files || []);
  }

  const files = [];
  async function walkEntry(entry, prefix = '') {
    if (entry.isFile) {
      const file = await new Promise((resolve) => entry.file(resolve, () => resolve(null)));
      if (file) {
        if (prefix) {
          try {
            file._relativePath = `${prefix}/${file.name}`;
          } catch {
            // ignore
          }
        }
        files.push(file);
      }
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const readBatch = () =>
        new Promise((resolve) => reader.readEntries(resolve, () => resolve([])));
      let batch = await readBatch();
      while (batch.length > 0) {
        for (const child of batch) {
          await walkEntry(child, prefix ? `${prefix}/${entry.name}` : entry.name);
        }
        batch = await readBatch();
      }
    }
  }

  for (const entry of entries) {
    await walkEntry(entry, '');
  }
  return files;
}

// ============================================================================
// ОТКРЫТИЕ ГАЛЕРЕИ: ТОЛЬКО ЗАШИФРОВАННЫЙ ИНДЕКС + МИНИАТЮРЫ ВИДИМЫХ ФОТО + МИГРАЦИЯ СТАРЫХ ФОТО
// ============================================================================

async function migrateLegacyPhotos(legacyFiles) {
  if (!state.dek || legacyFiles.length === 0) return;
  const adapter = getAdapter();
  const activeDek = state.dek;
  let migratedCount = 0;

  let cursor = 0;
  const worker = async () => {
    while (cursor < legacyFiles.length && state.dek === activeDek) {
      const f = legacyFiles[cursor++];
      try {
        const rawCpv1Bytes = await adapter.downloadFile(f.id);
        if (state.dek !== activeDek) return;

        let metadata;
        let imageBytes;
        let sha256;
        try {
          const unpacked = await unpackPhotoContainer(rawCpv1Bytes, activeDek);
          metadata = unpacked.metadata;
          imageBytes = unpacked.data;
          sha256 = unpacked.sha256;
        } catch {
          imageBytes = await decryptCpv1(rawCpv1Bytes, activeDek);
          sha256 = await computeSha256Hex(imageBytes);
          metadata = {
            name: f.name.replace(/\.(cpv1|enc)$/, ''),
            mimeType: 'image/jpeg',
            size: imageBytes.byteLength,
            timestamp: f.createdAt || new Date().toISOString(),
            sha256,
          };
        }

        if (state.dek !== activeDek) return;

        const exifInfo = parseExifMetadata(imageBytes);
        const nameDate = parseDateFromFilename(metadata.name);
        const effectiveDate =
          exifInfo.takenAt || nameDate || metadata.timestamp || f.createdAt || new Date().toISOString();
        const effectiveDateSource =
          exifInfo.dateSource || (nameDate ? 'filename' : metadata.dateSource || 'file_modified');
        if (exifInfo.camera && !metadata.camera) metadata.camera = exifInfo.camera;
        metadata.timestamp = effectiveDate;
        metadata.dateSource = effectiveDateSource;

        const fullBlob = new Blob([imageBytes], { type: metadata.mimeType || 'image/jpeg' });
        const thumbInfo = await generateThumbnailAndDimensions(fullBlob);
        if (thumbInfo.width && !metadata.width) metadata.width = thumbInfo.width;
        if (thumbInfo.height && !metadata.height) metadata.height = thumbInfo.height;

        // Создаём и загружаем зашифрованную миниатюру один раз, чтобы при следующих открытиях оригинал больше не скачивался!
        let thumbId = null;
        let thumbSize = 0;
        let thumbUrl = '';
        if (thumbInfo.thumbBytes && typeof adapter.uploadThumbnail === 'function') {
          try {
            const { packet: thumbPacket } = await packPhotoContainer(thumbInfo.thumbBytes, activeDek, {
              name: 'thumb.jpg',
              mimeType: thumbInfo.thumbMimeType,
              timestamp: effectiveDate,
            });
            const uploadedThumb = await adapter.uploadThumbnail(thumbPacket);
            thumbId = uploadedThumb?.id || null;
            if (thumbId) {
              thumbSize = thumbPacket.byteLength;
              state.folderAuxBytes = (state.folderAuxBytes || 0) + thumbSize;
              adapter.lastThumbSizes?.set(thumbId, thumbSize);
            }
            if (thumbInfo.thumbBlob) {
              thumbUrl = URL.createObjectURL(thumbInfo.thumbBlob);
            }
          } catch {
            // Если миниатюру не удалось сохранить, фото всё равно остаётся в индексе и галерее
          }
        }

        if (state.dek !== activeDek) {
          if (thumbUrl) URL.revokeObjectURL(thumbUrl);
          return;
        }

        const fullUrl = URL.createObjectURL(fullBlob);
        const item = {
          id: f.id,
          storageName: f.name,
          thumbId,
          thumbSize,
          encryptedSize: rawCpv1Bytes.byteLength,
          createdAt: effectiveDate,
          metadata,
          sha256,
          thumbUrl: thumbUrl || fullUrl,
          fullUrl,
        };

        state.itemCache.set(item.id, item);
        state.items = Array.from(state.itemCache.values()).sort(
          (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
        );
        migratedCount++;
        renderCurrentView();

        if (migratedCount % 5 === 0) {
          await persistGalleryIndex();
        }
      } catch {
        // Безопасно пропускаем повреждённый файл, никогда не удаляем данные пользователя
      }
    }
  };

  const workers = [];
  const poolSize = Math.min(DOWNLOAD_CONCURRENCY, legacyFiles.length);
  for (let w = 0; w < poolSize; w++) {
    workers.push(worker());
  }
  await Promise.all(workers);

  if (migratedCount > 0 && state.dek === activeDek) {
    await persistGalleryIndex();
  }
}

async function refreshGallery() {
  if (!state.dek) return;
  const adapter = getAdapter();
  const activeDek = state.dek;

  state.isLoadingGallery = true;
  if (state.items.length === 0) {
    renderSkeletons(8);
  }

  try {
    // 1. Загружаем ТОЛЬКО список ID файлов и компактный зашифрованный индекс gallery-index.cpv1 (БЕЗ скачивания оригиналов!)
    const [remoteFiles, rawIndexBytes] = await Promise.all([
      adapter.listFiles(),
      typeof adapter.loadGalleryIndex === 'function' ? adapter.loadGalleryIndex().catch(() => null) : Promise.resolve(null),
    ]);

    if (state.dek !== activeDek) return;

    state.folderAuxBytes = typeof adapter.lastFolderAuxBytes === 'number' ? adapter.lastFolderAuxBytes : 0;

    const remoteMap = new Map(remoteFiles.map((f) => [f.id, f]));
    let indexedEntries = {};
    if (rawIndexBytes) {
      try {
        const unpackedIndex = await unpackGalleryIndex(rawIndexBytes, activeDek);
        indexedEntries = unpackedIndex.entries || {};
      } catch {
        indexedEntries = {};
      }
    }

    // Очищаем кэш от файлов, удалённых с другого устройства
    for (const [cachedId, cachedItem] of state.itemCache.entries()) {
      if (!remoteMap.has(cachedId)) {
        if (cachedItem.thumbUrl) URL.revokeObjectURL(cachedItem.thumbUrl);
        if (cachedItem.fullUrl && cachedItem.fullUrl !== cachedItem.thumbUrl) {
          URL.revokeObjectURL(cachedItem.fullUrl);
        }
        state.itemCache.delete(cachedId);
      }
    }

    // 2. Мгновенно наполняем галерею и таймлайн из зашифрованного индекса (0 скачанных полноразмерных фото!)
    let indexHasStaleEntries = false;
    for (const [entryId, entry] of Object.entries(indexedEntries)) {
      if (!remoteMap.has(entryId)) {
        indexHasStaleEntries = true;
        continue;
      }
      const remoteInfo = remoteMap.get(entryId);
      const existing = state.itemCache.get(entryId);
      const meta = {
        ...(entry.metadata || {}),
        name: entry.metadata?.name || remoteInfo.name.replace(/\.(cpv1|enc)$/, ''),
        timestamp: entry.metadata?.timestamp || remoteInfo.createdAt || new Date().toISOString(),
      };
      state.itemCache.set(entryId, {
        id: entryId,
        storageName: entry.storageName || remoteInfo.name,
        thumbId: entry.thumbId || existing?.thumbId || null,
        encryptedSize: Number(entry.encryptedSize || remoteInfo.size || 0),
        createdAt: meta.timestamp,
        metadata: meta,
        sha256: meta.sha256 || existing?.sha256 || null,
        thumbUrl: existing?.thumbUrl || '',
        fullUrl: existing?.fullUrl || '',
      });
    }

    state.items = Array.from(state.itemCache.values()).sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );

    // Сразу рисуем таймлайн и сетку — IntersectionObserver подгрузит миниатюры ТОЛЬКО видимых снимков!
    state.isLoadingGallery = false;
    renderCurrentView();

    if (indexHasStaleEntries) {
      persistGalleryIndex();
    }

    // 3. Одноразовая миграция для уже загруженных ранее (legacy) фото, которых ещё нет в gallery-index.cpv1
    const legacyFiles = remoteFiles.filter((f) => !indexedEntries[f.id] && !state.itemCache.has(f.id));
    if (legacyFiles.length > 0) {
      await migrateLegacyPhotos(legacyFiles);
    }
  } catch (err) {
    if (state.mode === 'gdrive' && isDrivePermissionError(err)) {
      await handleDrivePermissionMissing();
      return;
    }
    showUploadPill(`Ошибка синхронизации: ${err.message}`, 100, 4000);
    state.isLoadingGallery = false;
    renderCurrentView();
  } finally {
    state.isLoadingGallery = false;
  }
}

// ============================================================================
// РЕНДЕРИНГ: СЕТКА ФОТО, АЛЬБОМЫ, СКЕЛЕТОНЫ И ПУСТОЕ СОСТОЯНИЕ
// ============================================================================

function renderSkeletons(count = 8) {
  const container = document.getElementById('galleryContainer');
  if (!container) return;
  container.innerHTML = '';
  const grid = document.createElement('div');
  grid.className = 'photo-grid';
  for (let i = 0; i < count; i++) {
    const sk = document.createElement('div');
    sk.className = 'skeleton-tile';
    grid.appendChild(sk);
  }
  container.appendChild(grid);
}

function getAlbumsList() {
  const map = new Map();
  for (const item of state.items) {
    const albumName = (item.metadata.album || '').trim() || 'Загруженные фото';
    if (!map.has(albumName)) {
      map.set(albumName, { name: albumName, items: [], coverItem: item });
    }
    map.get(albumName).items.push(item);
  }
  return Array.from(map.values()).sort((a, b) => b.items.length - a.items.length);
}

function updateCountsAndStorage() {
  const total = state.items.length;
  const favCount = state.items.filter((i) => state.favorites.has(i.sha256 || i.id)).length;
  const albumsCount = getAlbumsList().length;

  const elP = document.getElementById('countPhotos');
  const elF = document.getElementById('countFavorites');
  const elA = document.getElementById('countAlbums');
  if (elP) elP.textContent = String(total);
  if (elF) elF.textContent = String(favCount);
  if (elA) elA.textContent = String(albumsCount);

  const storageText = document.getElementById('storageText');
  const galleryBytes = state.items.reduce((sum, i) => sum + (i.encryptedSize || 0), 0);
  const folderBytes = galleryBytes + (state.folderAuxBytes || 0);
  if (storageText) {
    if (state.mode === 'gdrive') {
      storageText.textContent = `Занято ${formatBytes(folderBytes)} на Google Диске`;
    } else {
      storageText.textContent = `Занято ${formatBytes(folderBytes)} (${pluralPhotos(total)})`;
    }
  }
}

function setActiveTab(tab, albumName = null) {
  state.tab = tab;
  state.selectedAlbum = albumName;
  state.selectedPeriod = null;

  // Подсветка в десктопном сайдбаре и мобильной нижней панели
  document.getElementById('navPhotos')?.classList.toggle('active', tab === 'photos');
  document.getElementById('navFavorites')?.classList.toggle('active', tab === 'favorites');
  document.getElementById('navAlbums')?.classList.toggle('active', tab === 'albums');

  document.getElementById('mobNavPhotos')?.classList.toggle('active', tab === 'photos');
  document.getElementById('mobNavFavorites')?.classList.toggle('active', tab === 'favorites');
  document.getElementById('mobNavAlbums')?.classList.toggle('active', tab === 'albums');

  const heading = document.getElementById('viewHeading');
  const backBtn = document.getElementById('btnAlbumBack');
  if (tab === 'albums' && albumName) {
    if (heading) heading.textContent = albumName;
    backBtn?.classList.remove('hidden');
  } else {
    backBtn?.classList.add('hidden');
    if (heading) {
      heading.textContent =
        tab === 'favorites' ? 'Избранное' : tab === 'albums' ? 'Альбомы' : 'Все фото';
    }
  }

  renderCurrentView();
}

function renderCurrentView() {
  updateCountsAndStorage();

  const galleryEl = document.getElementById('galleryContainer');
  const albumsEl = document.getElementById('albumsContainer');
  if (!galleryEl || !albumsEl) return;

  // Вкладка «Альбомы» (если не выбран конкретный альбом)
  if (state.tab === 'albums' && !state.selectedAlbum) {
    document.getElementById('timelineBar')?.classList.add('hidden');
    galleryEl.classList.add('hidden');
    albumsEl.classList.remove('hidden');
    renderAlbumsGrid(albumsEl);
    return;
  }

  albumsEl.classList.add('hidden');
  galleryEl.classList.remove('hidden');
  renderPhotosGrid(galleryEl);
}

const MONTH_NAMES_RU = [
  'Январь',
  'Февраль',
  'Март',
  'Апрель',
  'Май',
  'Июнь',
  'Июль',
  'Август',
  'Сентябрь',
  'Октябрь',
  'Ноябрь',
  'Декабрь',
];

function matchesSelectedPeriod(item, period) {
  if (!period) return true;
  const d = new Date(item.createdAt);
  if (Number.isNaN(d.getTime())) return false;
  if (period.type === 'year') return d.getFullYear() === period.year;
  if (period.type === 'month') return d.getFullYear() === period.year && d.getMonth() === period.month;
  if (period.type === 'day') {
    return d.getFullYear() === period.year && d.getMonth() === period.month && d.getDate() === period.day;
  }
  return true;
}

function renderTimelineBar(baseItems) {
  const bar = document.getElementById('timelineBar');
  if (!bar) return;

  if (!baseItems || baseItems.length === 0) {
    bar.classList.add('hidden');
    bar.innerHTML = '';
    state.selectedPeriod = null;
    return;
  }

  // Если выбранный ранее период стал пустым (например, после удаления фото) — сбрасываем фильтр
  if (state.selectedPeriod && !baseItems.some((item) => matchesSelectedPeriod(item, state.selectedPeriod))) {
    state.selectedPeriod = null;
  }

  const yearCounts = new Map();
  const monthCounts = new Map(); // "YYYY-MM" -> { year, month, count }
  const dayCounts = new Map(); // "YYYY-MM-DD" -> { year, month, day, count, dateObj }

  for (const item of baseItems) {
    const d = new Date(item.createdAt);
    if (Number.isNaN(d.getTime())) continue;
    const y = d.getFullYear();
    const m = d.getMonth();
    const day = d.getDate();

    yearCounts.set(y, (yearCounts.get(y) || 0) + 1);

    const mKey = `${y}-${String(m).padStart(2, '0')}`;
    if (!monthCounts.has(mKey)) monthCounts.set(mKey, { year: y, month: m, count: 0 });
    monthCounts.get(mKey).count++;

    const dKey = `${mKey}-${String(day).padStart(2, '0')}`;
    if (!dayCounts.has(dKey)) dayCounts.set(dKey, { year: y, month: m, day, count: 0, dateObj: d });
    dayCounts.get(dKey).count++;
  }

  const years = Array.from(yearCounts.keys()).sort((a, b) => b - a);
  const months = Array.from(monthCounts.values()).sort((a, b) => b.year - a.year || b.month - a.month);
  const days = Array.from(dayCounts.values()).sort(
    (a, b) => b.year - a.year || b.month - a.month || b.day - a.day
  );

  bar.classList.remove('hidden');
  bar.innerHTML = '';

  const addChip = (label, isActive, onClick) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `timeline-chip ${isActive ? 'active' : ''}`;
    btn.textContent = label;
    btn.addEventListener('click', onClick);
    bar.appendChild(btn);
  };

  // Режим 1: Фотографии за несколько лет
  if (years.length > 1) {
    const activeYear =
      state.selectedPeriod && (state.selectedPeriod.type === 'year' || state.selectedPeriod.type === 'month')
        ? state.selectedPeriod.year
        : null;
    const monthsInActiveYear = activeYear !== null ? months.filter((m) => m.year === activeYear) : [];

    // Если пользователь выбрал конкретный год и в нём > 1 месяца — показываем месяцы этого года + кнопку «← Все годы»
    if (activeYear !== null && monthsInActiveYear.length > 1) {
      addChip('← Все годы', false, () => {
        state.selectedPeriod = null;
        renderCurrentView();
      });
      addChip(`${activeYear} (${yearCounts.get(activeYear)})`, state.selectedPeriod?.type === 'year', () => {
        state.selectedPeriod = { type: 'year', year: activeYear };
        renderCurrentView();
      });
      for (const mo of monthsInActiveYear) {
        const isActive =
          state.selectedPeriod?.type === 'month' &&
          state.selectedPeriod.year === mo.year &&
          state.selectedPeriod.month === mo.month;
        addChip(`${MONTH_NAMES_RU[mo.month]} (${mo.count})`, isActive, () => {
          state.selectedPeriod = { type: 'month', year: mo.year, month: mo.month };
          renderCurrentView();
        });
      }
      return;
    }

    addChip(`Все (${baseItems.length})`, state.selectedPeriod === null, () => {
      state.selectedPeriod = null;
      renderCurrentView();
    });
    for (const yr of years) {
      const isActive = state.selectedPeriod?.type === 'year' && state.selectedPeriod.year === yr;
      addChip(`${yr} (${yearCounts.get(yr)})`, isActive, () => {
        state.selectedPeriod = { type: 'year', year: yr };
        renderCurrentView();
      });
    }
    return;
  }

  // Режим 2: Один год, несколько месяцев
  if (months.length > 1) {
    addChip(`Все (${baseItems.length})`, state.selectedPeriod === null, () => {
      state.selectedPeriod = null;
      renderCurrentView();
    });
    for (const mo of months) {
      const isActive =
        state.selectedPeriod?.type === 'month' &&
        state.selectedPeriod.year === mo.year &&
        state.selectedPeriod.month === mo.month;
      addChip(`${MONTH_NAMES_RU[mo.month]} ${mo.year} (${mo.count})`, isActive, () => {
        state.selectedPeriod = { type: 'month', year: mo.year, month: mo.month };
        renderCurrentView();
      });
    }
    return;
  }

  // Режим 3: Один месяц, несколько дней
  if (days.length > 1) {
    addChip(`Все (${baseItems.length})`, state.selectedPeriod === null, () => {
      state.selectedPeriod = null;
      renderCurrentView();
    });
    for (const dy of days) {
      const isActive =
        state.selectedPeriod?.type === 'day' &&
        state.selectedPeriod.year === dy.year &&
        state.selectedPeriod.month === dy.month &&
        state.selectedPeriod.day === dy.day;
      const shortDay = dy.dateObj.toLocaleDateString('ru-RU', { day: 'numeric', month: 'short' });
      addChip(`${shortDay} (${dy.count})`, isActive, () => {
        state.selectedPeriod = { type: 'day', year: dy.year, month: dy.month, day: dy.day };
        renderCurrentView();
      });
    }
    return;
  }

  // Режим 4: Все фото за один день — оставляем аккуратный чип периода, чтобы таймлайн не исчезал
  if (months.length === 1) {
    const only = months[0];
    addChip(`${MONTH_NAMES_RU[only.month]} ${only.year} • ${pluralPhotos(baseItems.length)}`, true, () => {
      state.selectedPeriod = null;
      renderCurrentView();
    });
  }
}

function renderAlbumsGrid(container) {
  if (thumbObserver) thumbObserver.disconnect();
  container.innerHTML = '';
  const albums = getAlbumsList();

  if (albums.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">${ICONS.folder}</div>
        <h3>Альбомов пока нет</h3>
        <p>Загрузите папку с фотографиями — она автоматически появится здесь как отдельный альбом.</p>
        <div class="empty-actions">
          <button id="btnEmptyAlbumsFolder" class="btn btn-primary" type="button">Загрузить папку</button>
        </div>
      </div>
    `;
    document.getElementById('btnEmptyAlbumsFolder')?.addEventListener('click', () => {
      document.getElementById('folderFileInput')?.click();
    });
    return;
  }

  const grid = document.createElement('div');
  grid.className = 'albums-grid';

  for (const album of albums) {
    const card = document.createElement('div');
    card.className = 'album-card';
    card.addEventListener('click', () => setActiveTab('albums', album.name));

    const cover = document.createElement('div');
    cover.className = 'album-cover';
    const img = document.createElement('img');
    img.alt = album.name;
    img.loading = 'lazy';
    img.decoding = 'async';
    cover.appendChild(img);
    if (album.coverItem) {
      observeThumbElement(cover, album.coverItem);
    }

    const nameEl = document.createElement('div');
    nameEl.className = 'album-name';
    nameEl.textContent = album.name;

    const metaEl = document.createElement('div');
    metaEl.className = 'album-meta';
    metaEl.textContent = pluralPhotos(album.items.length);

    card.append(cover, nameEl, metaEl);
    grid.appendChild(card);
  }

  container.appendChild(grid);
}

function renderPhotosGrid(container) {
  if (state.isLoadingGallery && state.items.length === 0) {
    renderSkeletons(8);
    return;
  }

  const q = state.searchQuery.trim().toLowerCase();
  const baseFiltered = state.items.filter((item) => {
    if (state.tab === 'favorites') {
      if (!state.favorites.has(item.sha256 || item.id)) return false;
    }
    if (state.tab === 'albums' && state.selectedAlbum) {
      const alb = (item.metadata.album || '').trim() || 'Загруженные фото';
      if (alb !== state.selectedAlbum) return false;
    }
    if (!q) return true;
    const byName = (item.metadata.name || '').toLowerCase().includes(q);
    const byAlbum = (item.metadata.album || '').toLowerCase().includes(q);
    const byCamera = (item.metadata.camera || '').toLowerCase().includes(q);
    const byDate = formatDateGroup(item.createdAt).toLowerCase().includes(q);
    const byYear = String(new Date(item.createdAt).getFullYear() || '').includes(q);
    return byName || byAlbum || byCamera || byDate || byYear;
  });

  renderTimelineBar(baseFiltered);

  const filtered =
    state.selectedPeriod === null
      ? baseFiltered
      : baseFiltered.filter((item) => matchesSelectedPeriod(item, state.selectedPeriod));

  state.filteredItems = filtered;
  if (thumbObserver) thumbObserver.disconnect();
  container.innerHTML = '';

  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';

    if (q) {
      empty.innerHTML = `
        <div class="empty-icon">${ICONS.search}</div>
        <h3>Ничего не найдено</h3>
        <p>По запросу «${escapeHtml(state.searchQuery)}» фотографий не найдено.</p>
        <div class="empty-actions">
          <button id="btnEmptyResetSearch" class="btn btn-outlined" type="button">Сбросить поиск</button>
        </div>
      `;
      container.appendChild(empty);
      document.getElementById('btnEmptyResetSearch')?.addEventListener('click', clearSearch);
      return;
    }

    if (state.tab === 'favorites') {
      empty.innerHTML = `
        <div class="empty-icon">${ICONS.starOutline}</div>
        <h3>В избранном пока пусто</h3>
        <p>Нажимайте на звёздочку на любимых снимках, чтобы быстро находить их здесь.</p>
      `;
      container.appendChild(empty);
      return;
    }

    empty.innerHTML = `
      <div class="empty-icon">${ICONS.photo}</div>
      <h3>Здесь появятся ваши фотографии</h3>
      <p>Загрузите снимки с телефона, компьютера или сразу целую папку — они автоматически сохранятся под защитой вашего пароля.</p>
      <div class="empty-actions">
        <button id="btnEmptyUploadPhotos" class="btn btn-primary" type="button">Выбрать фотографии</button>
        <button id="btnEmptyUploadFolder" class="btn btn-outlined" type="button">Загрузить папку</button>
        ${
          state.mode === 'sandbox'
            ? '<button id="btnEmptyAddSamples" class="btn btn-text" type="button">Добавить примеры фото</button>'
            : ''
        }
      </div>
    `;
    container.appendChild(empty);

    document.getElementById('btnEmptyUploadPhotos')?.addEventListener('click', () => {
      document.getElementById('photoFileInput')?.click();
    });
    document.getElementById('btnEmptyUploadFolder')?.addEventListener('click', () => {
      document.getElementById('folderFileInput')?.click();
    });
    document.getElementById('btnEmptyAddSamples')?.addEventListener('click', generateSamplePhotos);
    return;
  }

  // Группировка по датам съёмки
  const groups = new Map();
  for (const item of filtered) {
    const label = formatDateGroup(item.createdAt);
    if (!groups.has(label)) groups.set(label, []);
    groups.get(label).push(item);
  }

  const frag = document.createDocumentFragment();
  for (const [dateLabel, groupItems] of groups.entries()) {
    const section = document.createElement('section');
    section.className = 'date-section';

    const labelEl = document.createElement('div');
    labelEl.className = 'date-label';
    labelEl.innerHTML = `<span>${escapeHtml(dateLabel)}</span><span class="date-count">${pluralPhotos(groupItems.length)}</span>`;

    const gridEl = document.createElement('div');
    gridEl.className = 'photo-grid';

    for (const item of groupItems) {
      const idx = filtered.indexOf(item);
      const favKey = item.sha256 || item.id;
      const isFav = state.favorites.has(favKey);

      const tile = document.createElement('div');
      tile.className = `photo-tile ${isFav ? 'is-fav' : ''}`;
      tile.addEventListener('click', () => openLightbox(idx));

      const img = document.createElement('img');
      img.alt = item.metadata.name || 'Фотография';
      img.decoding = 'async';

      const overlay = document.createElement('div');
      overlay.className = 'tile-overlay';

      const topRow = document.createElement('div');
      topRow.className = 'tile-row';

      const favBtn = document.createElement('button');
      favBtn.type = 'button';
      favBtn.className = `tile-action-btn ${isFav ? 'fav-active' : ''}`;
      favBtn.title = isFav ? 'Убрать из избранного' : 'В избранное';
      favBtn.innerHTML = isFav ? ICONS.starFilled : ICONS.starOutline;
      favBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        toggleFavorite(favKey);
      });

      topRow.appendChild(favBtn);

      const bottomRow = document.createElement('div');
      bottomRow.className = 'tile-row';
      bottomRow.style.justifyContent = 'flex-end';

      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'tile-action-btn';
      dlBtn.title = 'Скачать фотографию';
      dlBtn.innerHTML = ICONS.download;
      dlBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        downloadOriginalPhoto(item);
      });

      bottomRow.appendChild(dlBtn);
      overlay.append(topRow, bottomRow);
      tile.append(img, overlay);
      observeThumbElement(tile, item);
      gridEl.appendChild(tile);
    }

    section.append(labelEl, gridEl);
    frag.appendChild(section);
  }

  container.appendChild(frag);
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function clearSearch() {
  state.searchQuery = '';
  const desktopInput = document.getElementById('searchInput');
  const mobInput = document.getElementById('mobileSearchInput');
  if (desktopInput) desktopInput.value = '';
  if (mobInput) mobInput.value = '';
  document.getElementById('btnClearSearch')?.classList.add('hidden');
  renderCurrentView();
}

// Генератор примеров фото (доступен только в локальном оффлайн-демо на ноутбуке)
async function generateSamplePhotos() {
  const scenes = [
    { name: 'Закат_в_горах.jpg', sky: ['#1E293B', '#9A3412', '#F97316', '#FDE047'], ridge: ['#431407', '#1E293B', '#0F172A'] },
    { name: 'Северное_сияние.jpg', sky: ['#020617', '#064E3B', '#0D9488', '#6EE7B7'], ridge: ['#064E3B', '#0F172A', '#020617'] },
    { name: 'Утро_у_озера.jpg', sky: ['#0C4A6E', '#0284C7', '#38BDF8', '#E0F2FE'], ridge: ['#334155', '#1E293B', '#0F172A'] },
    { name: 'Вечерний_горизонт.jpg', sky: ['#311042', '#701A75', '#DB2777', '#FBBF24'], ridge: ['#3B0764', '#1E1B4B', '#090D16'] },
  ];

  const files = [];
  for (let i = 0; i < scenes.length; i++) {
    const s = scenes[i];
    const c = document.createElement('canvas');
    c.width = 960;
    c.height = 640;
    const ctx = c.getContext('2d');
    const g = ctx.createLinearGradient(0, 0, 0, c.height);
    g.addColorStop(0, s.sky[0]);
    g.addColorStop(0.42, s.sky[1]);
    g.addColorStop(0.75, s.sky[2]);
    g.addColorStop(1, s.sky[3]);
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, c.width, c.height);

    const layers = [
      { base: c.height * 0.56, amp: 80, freq: 0.0055, seed: 1.3 + i, color: s.ridge[0] },
      { base: c.height * 0.69, amp: 58, freq: 0.0082, seed: 2.8 + i, color: s.ridge[1] },
      { base: c.height * 0.82, amp: 35, freq: 0.0112, seed: 4.5 + i, color: s.ridge[2] },
    ];
    for (const l of layers) {
      ctx.fillStyle = l.color;
      ctx.beginPath();
      ctx.moveTo(0, c.height);
      for (let x = 0; x <= c.width; x += 12) {
        const y = l.base - Math.sin(x * l.freq + l.seed) * l.amp - Math.cos(x * l.freq * 2.1 - l.seed) * (l.amp * 0.4);
        ctx.lineTo(x, y);
      }
      ctx.lineTo(c.width, c.height);
      ctx.closePath();
      ctx.fill();
    }

    const blob = await new Promise((r) => c.toBlob(r, 'image/jpeg', 0.92));
    const ts = i < 3 ? Date.now() - i * 60000 : Date.now() - 86400000;
    const f = new File([blob], s.name, { type: 'image/jpeg', lastModified: ts });
    f._relativePath = `Путешествия/${s.name}`;
    files.push(f);
  }
  await uploadSelectedFiles(files);
}

// ============================================================================
// ПОЛНОЭКРАННЫЙ ПРОСМОТРЩИК (СВАЙПЫ, ЗУМ, СКАЧИВАНИЕ, СВЕДЕНИЯ, УДАЛЕНИЕ)
// ============================================================================

async function downloadOriginalPhoto(item) {
  if (!item) return;
  try {
    let url = item.fullUrl;
    if (!url) {
      showUploadPill('Загрузка оригинала…', 40);
      url = await ensureFullImageLoaded(item);
      showUploadPill('Оригинал готов', 100, 1400);
    }
    if (!url) return;
    const a = document.createElement('a');
    a.href = url;
    a.download = item.metadata.name || 'photo.jpg';
    a.click();
  } catch (err) {
    showUploadPill(`Не удалось скачать оригинал: ${err.message}`, 100, 3200);
  }
}

function renderLightboxInfo(item) {
  const infoList = document.getElementById('lbInfoList');
  if (!infoList || !item) return;

  const resStr =
    item.metadata.width && item.metadata.height
      ? `${item.metadata.width} × ${item.metadata.height}`
      : 'Оригинал';
  const albumStr = item.metadata.album || 'Загруженные фото';
  const storageStr =
    state.mode === 'gdrive' ? 'Google Диск / CryptoPhotos_Vault' : 'Локальное хранилище';

  const cameraRow = item.metadata.camera
    ? `<li><strong>Камера</strong>${escapeHtml(item.metadata.camera)}</li>`
    : '';

  const src = item.metadata.dateSource || '';
  const dateLabelTitle =
    src === 'file_modified' || src === 'upload_time' ? 'Дата файла' : 'Дата съёмки';
  const dateSourceHintMap = {
    exif_original: 'из камеры (EXIF)',
    exif_digitized: 'из камеры (EXIF)',
    exif_modify: 'из метаданных (EXIF)',
    exif_gps: 'из GPS-данных (EXIF)',
    xmp: 'из метаданных (XMP)',
    png_time: 'из метаданных файла',
    filename: 'из названия файла',
    file_modified: 'EXIF отсутствует в файле',
    upload_time: 'дата загрузки (EXIF отсутствует)',
  };
  const dateHint = dateSourceHintMap[src]
    ? ` <span style="color: var(--text-muted); font-size: 12px;">• ${dateSourceHintMap[src]}</span>`
    : '';

  infoList.innerHTML = `
    <li><strong>Имя файла</strong>${escapeHtml(item.metadata.name)}</li>
    <li><strong>Альбом</strong>${escapeHtml(albumStr)}</li>
    <li><strong>${dateLabelTitle}</strong>${escapeHtml(formatFullDate(item.createdAt))}${dateHint}</li>
    ${cameraRow}
    <li><strong>Разрешение</strong>${escapeHtml(resStr)}</li>
    <li><strong>Размер</strong>${escapeHtml(formatBytes(item.metadata.size))}</li>
    <li><strong>Хранилище</strong>${escapeHtml(storageStr)}</li>
    <li><strong>Защита</strong><span style="color: var(--success); font-weight: 500;">Сквозное шифрование активно</span></li>
  `;
}

function openLightbox(index) {
  if (index < 0 || index >= state.filteredItems.length) return;
  state.modalIndex = index;
  state.modalZoomed = false;
  const loadSeq = ++state.lightboxLoadSeq;
  const item = state.filteredItems[index];

  const modal = document.getElementById('photoModal');
  const img = document.getElementById('lbImg');
  const loadingPill = document.getElementById('lbLoadingPill');
  const titleEl = document.getElementById('lbTitle');
  const dateEl = document.getElementById('lbDate');

  const initialUrl = item.fullUrl || item.thumbUrl || '';
  if (img) {
    img.src = initialUrl;
    img.style.transform = 'translate(0px, 0px) scale(1)';
  }
  if (titleEl) titleEl.textContent = item.metadata.name || 'Фотография';
  if (dateEl) dateEl.textContent = formatFullDate(item.createdAt);
  renderLightboxInfo(item);
  updateLightboxFavIcon();
  modal?.classList.remove('hidden');

  // Полноразмерный оригинал скачиваем и расшифровываем ТОЛЬКО при открытии снимка (по требованию)
  if (!item.fullUrl) {
    loadingPill?.classList.remove('hidden');
    ensureFullImageLoaded(item)
      .then((fullUrl) => {
        if (state.lightboxLoadSeq !== loadSeq || state.modalIndex !== index) return;
        loadingPill?.classList.add('hidden');
        if (fullUrl && img) {
          img.src = fullUrl;
        }
        if (dateEl) dateEl.textContent = formatFullDate(item.createdAt);
        renderLightboxInfo(item);
      })
      .catch((err) => {
        if (state.lightboxLoadSeq !== loadSeq) return;
        loadingPill?.classList.add('hidden');
        showUploadPill(`Не удалось загрузить оригинал: ${err.message}`, 100, 3200);
      });
  } else {
    loadingPill?.classList.add('hidden');
  }
}

function updateLightboxFavIcon() {
  const btn = document.getElementById('btnLbFav');
  if (!btn || state.modalIndex < 0) return;
  const item = state.filteredItems[state.modalIndex];
  if (!item) return;
  const isFav = state.favorites.has(item.sha256 || item.id);
  btn.innerHTML = isFav ? ICONS.starFilled : ICONS.starOutline;
  btn.style.color = isFav ? '#FBBC04' : '#FFFFFF';
}

function navigateLightbox(delta) {
  if (state.filteredItems.length <= 1) return;
  const next = (state.modalIndex + delta + state.filteredItems.length) % state.filteredItems.length;
  openLightbox(next);
}

function closeLightbox() {
  state.lightboxLoadSeq++;
  document.getElementById('photoModal')?.classList.add('hidden');
  document.getElementById('lbInfoDrawer')?.classList.add('hidden');
  document.getElementById('lbLoadingPill')?.classList.add('hidden');
  state.modalIndex = -1;
  state.modalZoomed = false;
}

function requestDeleteCurrentPhoto() {
  if (state.modalIndex < 0) return;
  const item = state.filteredItems[state.modalIndex];
  if (!item) return;
  state.pendingDeleteItem = item;
  const textEl = document.getElementById('confirmDeleteText');
  if (textEl) {
    textEl.textContent =
      state.mode === 'gdrive'
        ? `Фотография «${item.metadata.name}» будет удалена с вашего Google Диска.`
        : `Фотография «${item.metadata.name}» будет удалена из галереи.`;
  }
  document.getElementById('confirmDeleteModal')?.classList.remove('hidden');
}

async function executeConfirmedDelete() {
  const item = state.pendingDeleteItem;
  if (!item) return;
  state.pendingDeleteItem = null;
  document.getElementById('confirmDeleteModal')?.classList.add('hidden');

  const curIdx = state.modalIndex;
  try {
    const adapter = getAdapter();
    await adapter.deleteFile(item.id);
    if (item.thumbId) {
      await adapter.deleteFile(item.thumbId).catch(() => {});
      const thumbBytes = item.thumbSize || adapter.lastThumbSizes?.get(item.thumbId) || 0;
      if (thumbBytes > 0) {
        state.folderAuxBytes = Math.max(0, (state.folderAuxBytes || 0) - thumbBytes);
      }
      adapter.lastThumbSizes?.delete(item.thumbId);
    }
    if (item.thumbUrl) URL.revokeObjectURL(item.thumbUrl);
    if (item.fullUrl && item.fullUrl !== item.thumbUrl) URL.revokeObjectURL(item.fullUrl);
    state.itemCache.delete(item.id);
    state.items = state.items.filter((x) => x.id !== item.id);
    renderCurrentView();
    await persistGalleryIndex();

    if (state.filteredItems.length === 0) {
      closeLightbox();
    } else {
      openLightbox(Math.min(curIdx, state.filteredItems.length - 1));
    }
    showUploadPill('Фотография удалена', 100, 2400);
  } catch (err) {
    showUploadPill(`Не удалось удалить: ${err.message}`, 100, 3500);
  }
}

// Сенсорные жесты на телефоне (свайп влево/вправо, свайп вниз для закрытия, двойной тап для зума)
function initLightboxTouchGestures() {
  const stage = document.getElementById('lbStage');
  const img = document.getElementById('lbImg');
  if (!stage || !img) return;

  let startX = 0;
  let startY = 0;
  let dx = 0;
  let dy = 0;
  let tracking = false;
  let lastTapAt = 0;

  stage.addEventListener(
    'touchstart',
    (e) => {
      if (e.touches.length !== 1) return;
      const now = Date.now();
      if (now - lastTapAt < 280) {
        state.modalZoomed = !state.modalZoomed;
        img.style.transform = state.modalZoomed ? 'scale(2)' : 'scale(1)';
        lastTapAt = 0;
        return;
      }
      lastTapAt = now;
      if (state.modalZoomed) return;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      dx = 0;
      dy = 0;
      tracking = true;
      img.style.transition = 'none';
    },
    { passive: true }
  );

  stage.addEventListener(
    'touchmove',
    (e) => {
      if (!tracking || state.modalZoomed || e.touches.length !== 1) return;
      dx = e.touches[0].clientX - startX;
      dy = e.touches[0].clientY - startY;
      if (Math.abs(dx) > Math.abs(dy)) {
        img.style.transform = `translateX(${dx}px)`;
      } else if (dy > 0) {
        const scale = Math.max(0.75, 1 - dy / 600);
        img.style.transform = `translateY(${dy}px) scale(${scale})`;
      }
    },
    { passive: true }
  );

  stage.addEventListener('touchend', () => {
    if (!tracking) return;
    tracking = false;
    img.style.transition = 'transform 0.2s cubic-bezier(0.2, 0, 0, 1)';
    if (Math.abs(dx) > 65 && Math.abs(dx) > Math.abs(dy)) {
      navigateLightbox(dx < 0 ? 1 : -1);
    } else if (dy > 95 && dy > Math.abs(dx)) {
      closeLightbox();
    } else {
      img.style.transform = 'translate(0px, 0px) scale(1)';
    }
  });
}

// ============================================================================
// НАСТРОЙКИ: РЕЗЕРВНЫЙ КЛЮЧ, СМЕНА ПАРОЛЯ, БЛОКИРОВКА И ВЫХОД
// ============================================================================

function openRecoveryOnboardingModal(secret) {
  if (!secret) return;
  const modal = document.getElementById('recoveryOnboardingModal');
  const codeEl = document.getElementById('onboardRecoveryCode');
  const fb = document.getElementById('onboardRecoveryFeedback');
  if (codeEl) codeEl.value = secret;
  if (fb) {
    fb.textContent = '';
    fb.classList.add('hidden');
  }
  modal?.classList.remove('hidden');
}

function closeRecoveryOnboardingModal() {
  const modal = document.getElementById('recoveryOnboardingModal');
  const codeEl = document.getElementById('onboardRecoveryCode');
  if (codeEl) codeEl.value = '';
  modal?.classList.add('hidden');
}

function clearRamSecrets() {
  resetThumbObserver();
  closeRecoveryOnboardingModal();
  for (const item of state.itemCache.values()) {
    if (item.thumbUrl) URL.revokeObjectURL(item.thumbUrl);
    if (item.fullUrl && item.fullUrl !== item.thumbUrl) URL.revokeObjectURL(item.fullUrl);
  }
  state.itemCache.clear();
  state.items = [];
  state.filteredItems = [];
  state.folderAuxBytes = 0;
  state.dek = null;
  closeLightbox();
}

function handleLockGallery() {
  clearRamSecrets();
  document.getElementById('settingsModal')?.classList.add('hidden');
  document.getElementById('vaultErrorRetryState')?.classList.add('hidden');
  document.getElementById('vaultFormState')?.classList.remove('hidden');
  configureVaultFormUI('exists');
  showScreen('vault');
}

async function handleLogout() {
  clearRamSecrets();
  state.vaultMeta = null;
  state.vaultExists = false;
  state.vaultCheckState = 'unknown';
  state.recoverySecret = '';
  state.googleAccessToken = '';
  state.tokenExpiresAt = 0;
  state.quota = null;
  gdriveAdapter.resetFolderCache();

  try {
    if (!state.csrfToken) await fetchCsrfToken();
    await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'CPV1-Client',
        ...(state.csrfToken ? { 'X-CSRF-Token': state.csrfToken } : {}),
      },
      body: JSON.stringify({ state: state.csrfToken }),
    });
  } catch {
    // ignore
  }

  document.getElementById('settingsModal')?.classList.add('hidden');
  showDrivePermissionRecovery(false);
  showScreen('auth');
}

async function handleChangePassword() {
  const msgEl = document.getElementById('changePassMsg');
  const p1 = (document.getElementById('newPasswordInput')?.value || '').trim();
  const p2 = (document.getElementById('newPasswordConfirm')?.value || '').trim();
  const btn = document.getElementById('btnChangePassword');

  const setMsg = (text, isError) => {
    if (!msgEl) return;
    msgEl.textContent = text;
    msgEl.className = `alert-box ${isError ? 'alert-error' : 'alert-success'}`;
  };

  if (p1.length < 6) {
    setMsg('Новый пароль должен содержать не менее 6 символов.', true);
    return;
  }
  if (p1 !== p2) {
    setMsg('Пароли не совпадают.', true);
    return;
  }
  if (!state.dek) return;

  if (btn) btn.disabled = true;
  try {
    const { vaultMeta } = await rewrapVaultKeyBundle(state.dek, p1, 300000);
    await getAdapter().saveVaultMeta(vaultMeta, { overwriteExisting: true });
    state.vaultMeta = vaultMeta;
    state.recoverySecret = await exportMasterRecoveryKey(state.dek);
    document.getElementById('newPasswordInput').value = '';
    document.getElementById('newPasswordConfirm').value = '';
    setMsg('Пароль успешно обновлён. Ваш резервный ключ по-прежнему действителен.', false);
  } catch (err) {
    setMsg(`Не удалось обновить пароль: ${err.message}`, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ============================================================================
// ПРИВЯЗКА СОБЫТИЙ DOM
// ============================================================================

window.addEventListener('DOMContentLoaded', () => {
  // Экран 1 — Вход
  document.getElementById('btnSignInGoogle')?.addEventListener('click', () => handleSignInGoogle(false));
  document.getElementById('btnReconsentGoogle')?.addEventListener('click', () => handleSignInGoogle(true));
  document.getElementById('btnStartLocalDemo')?.addEventListener('click', handleStartLocalDemo);

  // Экран 2 — Пароль и защита при сетевых ошибках
  document.getElementById('vaultForm')?.addEventListener('submit', handleVaultFormSubmit);
  document.getElementById('btnSwitchAccount')?.addEventListener('click', handleLogout);
  document.getElementById('btnRetryVaultCheck')?.addEventListener('click', prepareVaultScreen);
  document.getElementById('btnRetrySwitchAccount')?.addEventListener('click', handleLogout);
  document.getElementById('btnToggleRecovery')?.addEventListener('click', () => {
    document.getElementById('recoveryRestoreBox')?.classList.toggle('hidden');
  });
  document.getElementById('btnExecuteRestore')?.addEventListener('click', handleExecuteRestore);

  // Сброс альбома (если пользователь забыл старый пароль)
  document.getElementById('btnResetVaultPrompt')?.addEventListener('click', () => {
    document.getElementById('confirmResetModal')?.classList.remove('hidden');
  });
  document.getElementById('btnCancelResetVault')?.addEventListener('click', () => {
    document.getElementById('confirmResetModal')?.classList.add('hidden');
  });
  document.getElementById('btnConfirmResetVault')?.addEventListener('click', handleConfirmResetVault);

  // Автоочистка криптоключей из оперативной памяти при закрытии вкладки
  window.addEventListener('pagehide', clearRamSecrets);

  // Показать/скрыть пароль и индикатор надежности
  document.getElementById('btnTogglePassEye')?.addEventListener('click', () => {
    const inp = document.getElementById('vaultPassword');
    if (inp) inp.type = inp.type === 'password' ? 'text' : 'password';
  });

  document.getElementById('vaultPassword')?.addEventListener('input', (e) => {
    if (state.vaultExists) return;
    const { pct, color, text } = evaluatePasswordStrength(e.target.value);
    const fill = document.getElementById('strengthFill');
    const lbl = document.getElementById('strengthLabel');
    if (fill) {
      fill.style.width = `${pct}%`;
      fill.style.backgroundColor = color;
    }
    if (lbl) lbl.textContent = text;
  });

  // Экран 3 — Навигация и верхняя панель
  document.getElementById('btnThemeToggle')?.addEventListener('click', toggleTheme);
  document.getElementById('btnRefresh')?.addEventListener('click', () => refreshGallery());
  document.getElementById('btnAlbumBack')?.addEventListener('click', () => setActiveTab('albums', null));

  // Десктопный сайдбар
  document.getElementById('navPhotos')?.addEventListener('click', () => setActiveTab('photos'));
  document.getElementById('navFavorites')?.addEventListener('click', () => setActiveTab('favorites'));
  document.getElementById('navAlbums')?.addEventListener('click', () => setActiveTab('albums'));
  document.getElementById('navSettings')?.addEventListener('click', () => {
    document.getElementById('settingsModal')?.classList.remove('hidden');
  });
  document.getElementById('btnTopAvatar')?.addEventListener('click', () => {
    document.getElementById('settingsModal')?.classList.remove('hidden');
  });

  // Мобильная нижняя навигация
  document.getElementById('mobNavPhotos')?.addEventListener('click', () => setActiveTab('photos'));
  document.getElementById('mobNavFavorites')?.addEventListener('click', () => setActiveTab('favorites'));
  document.getElementById('mobNavAlbums')?.addEventListener('click', () => setActiveTab('albums'));
  document.getElementById('mobNavSettings')?.addEventListener('click', () => {
    document.getElementById('settingsModal')?.classList.remove('hidden');
  });

  // Меню «Загрузить» на ПК
  const uploadDropdown = document.getElementById('uploadDropdown');
  document.getElementById('btnUploadMenu')?.addEventListener('click', (e) => {
    e.stopPropagation();
    uploadDropdown?.classList.toggle('hidden');
  });
  document.addEventListener('click', () => uploadDropdown?.classList.add('hidden'));

  document.getElementById('btnPickPhotos')?.addEventListener('click', () => {
    uploadDropdown?.classList.add('hidden');
    document.getElementById('photoFileInput')?.click();
  });
  document.getElementById('btnPickFolder')?.addEventListener('click', () => {
    uploadDropdown?.classList.add('hidden');
    document.getElementById('folderFileInput')?.click();
  });

  // Мобильная FAB-кнопка и шторка загрузки
  const mobSheet = document.getElementById('mobileUploadSheet');
  document.getElementById('mobileFabUpload')?.addEventListener('click', () => {
    mobSheet?.classList.remove('hidden');
  });
  mobSheet?.addEventListener('click', (e) => {
    if (e.target === mobSheet) mobSheet.classList.add('hidden');
  });
  document.getElementById('btnMobPickPhotos')?.addEventListener('click', () => {
    mobSheet?.classList.add('hidden');
    document.getElementById('photoFileInput')?.click();
  });
  document.getElementById('btnMobPickOriginals')?.addEventListener('click', () => {
    mobSheet?.classList.add('hidden');
    document.getElementById('rawFileInput')?.click();
  });
  document.getElementById('btnMobPickFolder')?.addEventListener('click', () => {
    mobSheet?.classList.add('hidden');
    document.getElementById('folderFileInput')?.click();
  });

  // Выбор файлов и папок
  const photoInput = document.getElementById('photoFileInput');
  const rawInput = document.getElementById('rawFileInput');
  const folderInput = document.getElementById('folderFileInput');
  photoInput?.addEventListener('change', async (e) => {
    await uploadSelectedFiles(e.target.files);
    photoInput.value = '';
  });
  rawInput?.addEventListener('change', async (e) => {
    await uploadSelectedFiles(e.target.files);
    rawInput.value = '';
  });
  folderInput?.addEventListener('change', async (e) => {
    await uploadSelectedFiles(e.target.files);
    folderInput.value = '';
  });

  // Drag & Drop файлов и целых папок в окно браузера
  const dropOverlay = document.getElementById('windowDropOverlay');
  window.addEventListener('dragover', (e) => {
    if (state.screen !== 'gallery' || !state.dek) return;
    e.preventDefault();
    dropOverlay?.classList.remove('hidden');
  });
  window.addEventListener('dragleave', (e) => {
    if (e.relatedTarget === null) dropOverlay?.classList.add('hidden');
  });
  window.addEventListener('drop', async (e) => {
    if (state.screen !== 'gallery' || !state.dek) return;
    e.preventDefault();
    dropOverlay?.classList.add('hidden');
    const files = await readDroppedItems(e.dataTransfer);
    await uploadSelectedFiles(files);
  });

  // Поиск (ПК и мобильный)
  const searchInput = document.getElementById('searchInput');
  const mobSearchInput = document.getElementById('mobileSearchInput');
  const clearBtn = document.getElementById('btnClearSearch');
  const handleSearch = (val) => {
    state.searchQuery = val || '';
    clearBtn?.classList.toggle('hidden', !state.searchQuery);
    if (state.tab === 'albums' && !state.selectedAlbum && state.searchQuery) {
      setActiveTab('photos');
    } else {
      renderCurrentView();
    }
  };
  searchInput?.addEventListener('input', (e) => handleSearch(e.target.value));
  mobSearchInput?.addEventListener('input', (e) => handleSearch(e.target.value));
  clearBtn?.addEventListener('click', clearSearch);

  document.getElementById('btnMobileSearchToggle')?.addEventListener('click', () => {
    const bar = document.getElementById('mobileSearchBar');
    bar?.classList.remove('hidden');
    mobSearchInput?.focus();
  });
  document.getElementById('btnCloseMobileSearch')?.addEventListener('click', () => {
    document.getElementById('mobileSearchBar')?.classList.add('hidden');
    clearSearch();
  });

  // Полноэкранный просмотрщик
  document.getElementById('btnCloseLightbox')?.addEventListener('click', closeLightbox);
  document.getElementById('btnLbPrev')?.addEventListener('click', () => navigateLightbox(-1));
  document.getElementById('btnLbNext')?.addEventListener('click', () => navigateLightbox(1));
  document.getElementById('btnLbFav')?.addEventListener('click', () => {
    const item = state.filteredItems[state.modalIndex];
    if (item) toggleFavorite(item.sha256 || item.id);
  });
  document.getElementById('btnLbDownload')?.addEventListener('click', () => {
    const item = state.filteredItems[state.modalIndex];
    if (item) downloadOriginalPhoto(item);
  });
  document.getElementById('btnLbInfo')?.addEventListener('click', () => {
    document.getElementById('lbInfoDrawer')?.classList.toggle('hidden');
  });
  document.getElementById('btnCloseInfoDrawer')?.addEventListener('click', () => {
    document.getElementById('lbInfoDrawer')?.classList.add('hidden');
  });
  document.getElementById('btnLbDelete')?.addEventListener('click', requestDeleteCurrentPhoto);
  initLightboxTouchGestures();

  // Подтверждение удаления
  document.getElementById('btnCancelDelete')?.addEventListener('click', () => {
    state.pendingDeleteItem = null;
    document.getElementById('confirmDeleteModal')?.classList.add('hidden');
  });
  document.getElementById('btnConfirmDelete')?.addEventListener('click', executeConfirmedDelete);

  // Настройки
  const settingsModal = document.getElementById('settingsModal');
  document.getElementById('btnCloseSettings')?.addEventListener('click', () => {
    settingsModal?.classList.add('hidden');
  });
  settingsModal?.addEventListener('click', (e) => {
    if (e.target === settingsModal) settingsModal.classList.add('hidden');
  });

  document.getElementById('btnCopyRecovery')?.addEventListener('click', async () => {
    if (!state.recoverySecret) return;
    const fb = document.getElementById('recoveryFeedback');
    try {
      await navigator.clipboard.writeText(state.recoverySecret);
      if (fb) {
        fb.textContent = 'Резервный ключ скопирован в буфер обмена.';
        fb.classList.remove('hidden');
      }
    } catch {
      if (fb) {
        fb.textContent = 'Нажмите «Скачать файлом», чтобы сохранить ключ.';
        fb.classList.remove('hidden');
      }
    }
  });

  document.getElementById('btnDownloadRecovery')?.addEventListener('click', () => {
    if (!state.recoverySecret) return;
    const blob = new Blob([state.recoverySecret + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'photovault-recovery-key.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    const fb = document.getElementById('recoveryFeedback');
    if (fb) {
      fb.textContent = 'Файл photovault-recovery-key.txt сохранён.';
      fb.classList.remove('hidden');
    }
  });

  // Модальное окно напоминания о сохранении резервного ключа (после создания нового альбома или пересоздания папки)
  document.getElementById('btnOnboardCopyRecovery')?.addEventListener('click', async () => {
    if (!state.recoverySecret) return;
    const fb = document.getElementById('onboardRecoveryFeedback');
    const codeEl = document.getElementById('onboardRecoveryCode');
    try {
      await navigator.clipboard.writeText(state.recoverySecret);
      if (fb) {
        fb.textContent = 'Код скопирован в буфер обмена.';
        fb.classList.remove('hidden');
      }
    } catch {
      if (codeEl) {
        codeEl.focus();
        codeEl.select();
      }
      if (fb) {
        fb.textContent = 'Выделите код выше или нажмите «Скачать (.txt)».';
        fb.classList.remove('hidden');
      }
    }
  });

  document.getElementById('btnOnboardDownloadRecovery')?.addEventListener('click', () => {
    if (!state.recoverySecret) return;
    const blob = new Blob([state.recoverySecret + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'photovault-recovery-key.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    const fb = document.getElementById('onboardRecoveryFeedback');
    if (fb) {
      fb.textContent = 'Файл photovault-recovery-key.txt сохранён.';
      fb.classList.remove('hidden');
    }
  });

  document.getElementById('btnOnboardDone')?.addEventListener('click', closeRecoveryOnboardingModal);

  document.getElementById('btnChangePassword')?.addEventListener('click', handleChangePassword);
  document.getElementById('btnLockGallery')?.addEventListener('click', handleLockGallery);
  document.getElementById('btnLogout')?.addEventListener('click', handleLogout);

  document.getElementById('btnCloseUploadPill')?.addEventListener('click', () => {
    document.getElementById('uploadPill')?.classList.add('hidden');
  });

  // Клавиатурная навигация в просмотрщике
  window.addEventListener('keydown', (e) => {
    const onboardModal = document.getElementById('recoveryOnboardingModal');
    if (onboardModal && !onboardModal.classList.contains('hidden')) {
      if (e.key === 'Escape') closeRecoveryOnboardingModal();
      return;
    }

    const confirmModal = document.getElementById('confirmDeleteModal');
    if (confirmModal && !confirmModal.classList.contains('hidden')) {
      if (e.key === 'Escape') confirmModal.classList.add('hidden');
      return;
    }

    if (settingsModal && !settingsModal.classList.contains('hidden')) {
      if (e.key === 'Escape') settingsModal.classList.add('hidden');
      return;
    }

    const modal = document.getElementById('photoModal');
    if (!modal || modal.classList.contains('hidden')) return;
    if (e.key === 'Escape') closeLightbox();
    else if (e.key === 'ArrowLeft') navigateLightbox(-1);
    else if (e.key === 'ArrowRight') navigateLightbox(1);
    else if (e.key === 'i' || e.key === 'I' || e.key === 'ш' || e.key === 'Ш') {
      document.getElementById('lbInfoDrawer')?.classList.toggle('hidden');
    }
  });

  initApp();
});
