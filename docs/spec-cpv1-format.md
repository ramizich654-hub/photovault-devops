# Спецификация формата зашифрованного контейнера `CPV1` (v1)

Все объекты данных (фотографии, метаданные снимков и манифесты), сохраняемые через `GoogleDriveAdapter` (`GoogleDriveStorageAdapter`) или `SandboxRestAdapter` (`SandboxStorageAdapter`), упаковываются в единый аутентифицированный бинарный контейнер **`CPV1`**.

---

## 1. Бинарная структура внешнего контейнера (`.cpv1` / `.enc`)

Каждый зашифрованный файл имеет обезличенное имя в облаке (`cpv1_<uuid>.cpv1`), MIME-тип `application/octet-stream` и состоит ровно из следующих последовательных полей:

| Смещение (байты) | Длина (байты) | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0..3` | `4` | `Magic` | ASCII-строка `"CPV1"` (`0x43 0x50 0x56 0x31`). Гарантирует отличие от сигнатур открытых изображений JPEG (`0xFF 0xD8 0xFF`), PNG (`0x89 0x50 0x4E 0x47`), GIF (`0x47 0x49 0x46`) и WebP (`RIFF....WEBP`). |
| `4` | `1` | `Version` | Версия формата: `0x01`. |
| `5..16` | `12` | `IV (Nonce)` | Случайный 96-битный вектор инициализации (`crypto.getRandomValues(new Uint8Array(12))`), уникальный для каждой операции шифрования. |
| `17..N-17` | `Переменная` | `Ciphertext` | Зашифрованные байты полезной нагрузки (`AES-256-GCM`). |
| `N-16..N-1` | `16` | `Auth Tag` | 128-битный тег аутентификации GCM (в `Web Crypto API` автоматически располагается в последних 16 байтах буфера `crypto.subtle.encrypt`). |

* **Накладные расходы криптоконтейнера:** $\text{Размер полезной нагрузки} + 5\text{ (AAD Header)} + 12\text{ (IV)} + 16\text{ (GCM Tag)} = \text{Размер} + 33\text{ байта}$.
* **Zero-Knowledge свойства на Google Диске:** в `appProperties` файла Google Drive записывается только `{ "format": "CPV1" }`; ни имя исходного файла, ни дата съёмки, ни модель камеры, ни `SHA-256` оригинала в открытом виде в Google Drive не передаются.

---

## 2. Защита открытого заголовка через AAD (Additional Authenticated Data)

Первые **5 байт** (`Magic` + `Version` = `0x43 0x50 0x56 0x31 0x01`) передаются в `AES-256-GCM` в качестве параметра `additionalData` (`AAD`):

```javascript
export const CPV1_AAD = new Uint8Array([0x43, 0x50, 0x56, 0x31, 0x01]);

const ciphertextWithTag = await crypto.subtle.encrypt(
  {
    name: 'AES-GCM',
    iv: iv12Bytes,
    additionalData: CPV1_AAD,
    tagLength: 128,
  },
  dekKey,
  plaintextBuffer
);
```

Если злоумышленник, сбой сети или ошибка хранилища изменит хотя бы **1 байт** в заголовке `CPV1\x01`, в `IV`, в шифротексте или в `GCM Tag`, вызов `crypto.subtle.decrypt` немедленно завершится ошибкой аутентификации.

---

## 3. Внутренняя структура фотоконтейнера (`packPhotoContainer` / `unpackPhotoContainer`)

При упаковке фотографии функцией `packPhotoContainer(imageBytes, dekKey, metadata)` до шифрования формируется внутренний конверт, связывающий защищённые метаданные снимка, контрольную сумму `SHA-256` и бинарные байты изображения:

| Смещение внутри Plaintext | Длина (байты) | Поле | Описание |
| :--- | :--- | :--- | :--- |
| `0..3` | `4` | `MetaLength` | Длина JSON-метаданных в байтах (`Uint32` Big-Endian). |
| `4..4+MetaLength-1` | `MetaLength` | `Metadata JSON` | UTF-8 JSON: `{ format: "CPV1-PHOTO", version: 1, name, mimeType, size, timestamp, sha256, width?, height?, album?, camera?, dateSource? }`. |
| `4+MetaLength..End` | `size` | `Image Bytes` | Исходные бинарные байты фотографии без изменений. |

Поля `timestamp`, `camera` и `dateSource` автоматически извлекаются на клиенте модулем `web/src/exif.js` (JPEG EXIF/XMP/GPS, PNG `eXIf`/`tIME`/`iTXt`, WebP `EXIF`/`XMP`, HEIC/HEIF/AVIF или имя файла) и хранятся **только внутри зашифрованного конверта**.

При распаковке (`unpackPhotoContainer`):
1. Проверяется сигнатура `"CPV1\x01"` и тег `AES-256-GCM` (включая `AAD`).
2. Извлекаются `Metadata JSON` и `Image Bytes`.
3. Вычисляется `SHA-256` от расшифрованных `Image Bytes` и сверяется с полем `metadata.sha256`. При несовпадении выбрасывается ошибка `SHA256_INTEGRITY_MISMATCH`.

---

## 4. Двухуровневая схема управления ключами (`vault-meta.json` и `Recovery Secret`)

Для того чтобы не перешифровывать гигабайты фотографий при смене пароля и обеспечить восстановление доступа в чистом браузере, используется схема **Key Wrapping**:

1. **KEK (Key Encryption Key):** выводится из пароля пользователя и 16-байтной случайной соли через `PBKDF2-HMAC-SHA256` (не менее `100 000` итераций; в UI используется `300 000` для баланса криптостойкости и плавности на смартфонах, по умолчанию в криптомодуле `600 000`).
2. **DEK (Data Encryption Key):** криптостойкий случайный 256-битный ключ `AES-256-GCM`, которым шифруются все фотографии.
3. **Key Wrapping:** ключ `DEK` шифруется ключом `KEK` через `AES-256-GCM` с `AAD = "CPV1\x01"`.
4. **Смена пароля без перешифровки (`rewrapVaultKeyBundle`):** генерируется новая 16-байтная соль, выводится новый `KEK`, существующий `DEK` переобёртывается новым `KEK` и обновляется `vault-meta.json` на месте (`PATCH` в Google Drive).

### Структура `vault-meta.json`
```json
{
  "format": "CPV1",
  "version": 1,
  "createdAt": "2026-11-22T12:00:00.000Z",
  "kdf": {
    "algorithm": "PBKDF2",
    "hash": "SHA-256",
    "iterations": 300000,
    "saltBase64": "r4nd0m16Byt3S4ltInB4s364=="
  },
  "wrappedKey": {
    "algorithm": "AES-256-GCM",
    "aadHex": "4350563101",
    "ivBase64": "12Byt3IvB4s364==",
    "ciphertextBase64": "48Byt3sOfWr4pp3dD3kAnd16Byt3GcmT4g=="
  }
}
```

### Формат строки `Recovery Secret` (`CPV1-RECOVERY:...`)
Функция `exportRecoverySecret(vaultMeta)` сериализует параметры соли, итераций и зашифрованного `DEK` в компактную строку формата `CPV1-RECOVERY:<Base64>`, которую пользователь может скопировать или скачать файлом `photovault-recovery-key.txt` для полного восстановления доступа к галерее в чистом браузере (`unlockVaultKeyBundle(password, recoverySecret)`).
