/**
 * Универсальный клиентский парсер даты съёмки и камеры (0 внешних зависимостей).
 * Поддерживает:
 * - JPEG EXIF (APP1 TIFF Little/Big-Endian: DateTimeOriginal, CreateDate, ModifyDate, GPSDateStamp, Make/Model)
 * - PNG (чанки eXIf, tIME, iTXt/tEXt XMP)
 * - WebP (RIFF чанки EXIF и XMP)
 * - HEIC / HEIF / AVIF (поиск встроенного блока Exif\0\0 и XMP в начале и конце файла)
 * - XMP XML (exif:DateTimeOriginal, photoshop:DateCreated, xmp:CreateDate, tiff:DateTime)
 * - Все популярные форматы имён файлов смартфонов и мессенджеров
 *   (IMG_YYYYMMDD_HHMMSS, PXL_..., IMG-YYYYMMDD-WA0001, WhatsApp Image, Telegram photo_..., Unix ms/sec)
 */

function readAscii(view, offset, length) {
  if (offset < 0 || length <= 0 || offset >= view.byteLength) return '';
  const end = Math.min(view.byteLength, offset + length);
  let out = '';
  for (let i = offset; i < end; i++) {
    const code = view.getUint8(i);
    if (code === 0) break;
    out += String.fromCharCode(code);
  }
  return out.trim();
}

function readTagString(view, tiffStart, entryOffset, littleEndian) {
  if (entryOffset + 12 > view.byteLength) return '';
  const type = view.getUint16(entryOffset + 2, littleEndian);
  const count = view.getUint32(entryOffset + 4, littleEndian);
  // Поддерживаем BYTE (1), ASCII (2), UNDEFINED (7) и UTF-8 (129, Exif 3.0)
  if ((type !== 1 && type !== 2 && type !== 7 && type !== 129) || count === 0 || count > 256) return '';
  if (count <= 4) {
    return readAscii(view, entryOffset + 8, count);
  }
  const valueOffset = tiffStart + view.getUint32(entryOffset + 8, littleEndian);
  return readAscii(view, valueOffset, count);
}

function readTagUint(view, entryOffset, littleEndian) {
  if (entryOffset + 12 > view.byteLength) return 0;
  const type = view.getUint16(entryOffset + 2, littleEndian);
  if (type === 3) return view.getUint16(entryOffset + 8, littleEndian);
  return view.getUint32(entryOffset + 8, littleEndian);
}

/**
 * Преобразует строку EXIF/ISO ("YYYY:MM:DD HH:MM:SS" или "YYYY-MM-DDTHH:MM:SS+05:00") в ISO-строку.
 */
export function parseExifDateString(rawStr, tzOffsetStr = '') {
  if (!rawStr || typeof rawStr !== 'string') return null;
  const trimmed = rawStr.trim();

  // Полный ISO-8601 с временной зоной (часто встречается в XMP: "2024-07-15T18:30:45+05:00" или "...Z")
  const isoWithTz = trimmed.match(
    /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})$/
  );
  if (isoWithTz) {
    const year = Number(isoWithTz[1]);
    if (year >= 1990 && year <= 2100) {
      const normalized = trimmed.replace(' ', 'T');
      const d = new Date(normalized);
      if (!Number.isNaN(d.getTime())) return d.toISOString();
    }
  }

  // Классический EXIF "YYYY:MM:DD HH:MM:SS" или "YYYY-MM-DD  8:30:45"
  const match = trimmed.match(/^(\d{4})[:\-](\d{1,2})[:\-](\d{1,2})(?:[ T]+(\d{1,2}):(\d{1,2})(?::(\d{1,2}))?)?/);
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = match[4] !== undefined ? Number(match[4]) : 12;
  const minute = match[5] !== undefined ? Number(match[5]) : 0;
  const second = match[6] !== undefined ? Number(match[6]) : 0;

  if (
    year < 1990 ||
    year > 2100 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return null;
  }

  const mmStr = String(month).padStart(2, '0');
  const ddStr = String(day).padStart(2, '0');
  const hhStr = String(hour).padStart(2, '0');
  const miStr = String(minute).padStart(2, '0');
  const ssStr = String(second).padStart(2, '0');

  // Проверяем, что дата календарно корректна (отсекаем, например, 31 февраля)
  const checkCal = new Date(year, month - 1, day, hour, minute, second);
  if (
    Number.isNaN(checkCal.getTime()) ||
    checkCal.getFullYear() !== year ||
    checkCal.getMonth() !== month - 1 ||
    checkCal.getDate() !== day
  ) {
    return null;
  }

  if (tzOffsetStr) {
    let cleanTz = tzOffsetStr.trim();
    if (/^[+-]\d{4}$/.test(cleanTz)) {
      cleanTz = `${cleanTz.slice(0, 3)}:${cleanTz.slice(3)}`;
    }
    if (/^([+-]\d{2}:\d{2}|Z)$/.test(cleanTz)) {
      const isoCandidate = `${year}-${mmStr}-${ddStr}T${hhStr}:${miStr}:${ssStr}${cleanTz}`;
      const d = new Date(isoCandidate);
      if (!Number.isNaN(d.getTime())) return d.toISOString();
    }
  }

  return checkCal.toISOString();
}

/**
 * Парсит TIFF-блок EXIF начиная со смещения tiffStart ("II" или "MM").
 */
function parseTiffExif(view, tiffStart) {
  const out = { takenAt: null, camera: '', dateSource: null };
  if (tiffStart < 0 || tiffStart + 8 > view.byteLength) return out;

  const byteOrder = view.getUint16(tiffStart, false);
  const littleEndian = byteOrder === 0x4949;
  if (!littleEndian && byteOrder !== 0x4d4d) return out;
  if (view.getUint16(tiffStart + 2, littleEndian) !== 0x002a) return out;

  const firstIfdOffset = view.getUint32(tiffStart + 4, littleEndian);
  const ifd0Pos = tiffStart + firstIfdOffset;
  if (ifd0Pos < tiffStart || ifd0Pos + 2 > view.byteLength) return out;

  let make = '';
  let model = '';
  let modifyDate = '';
  let dateTimeOriginal = '';
  let dateTimeDigitized = '';
  let offsetTimeOriginal = '';
  let offsetTimeDigitized = '';
  let exifIfdPointer = 0;
  let gpsIfdPointer = 0;

  const numIfd0 = Math.min(200, view.getUint16(ifd0Pos, littleEndian));
  for (let i = 0; i < numIfd0; i++) {
    const entryPos = ifd0Pos + 2 + i * 12;
    if (entryPos + 12 > view.byteLength) break;
    const tag = view.getUint16(entryPos, littleEndian);
    if (tag === 0x010f) make = readTagString(view, tiffStart, entryPos, littleEndian);
    else if (tag === 0x0110) model = readTagString(view, tiffStart, entryPos, littleEndian);
    else if (tag === 0x0132) modifyDate = readTagString(view, tiffStart, entryPos, littleEndian);
    else if (tag === 0x9003 && !dateTimeOriginal) dateTimeOriginal = readTagString(view, tiffStart, entryPos, littleEndian);
    else if (tag === 0x9004 && !dateTimeDigitized) dateTimeDigitized = readTagString(view, tiffStart, entryPos, littleEndian);
    else if (tag === 0x9011 && !offsetTimeOriginal) offsetTimeOriginal = readTagString(view, tiffStart, entryPos, littleEndian);
    else if (tag === 0x9012 && !offsetTimeDigitized) offsetTimeDigitized = readTagString(view, tiffStart, entryPos, littleEndian);
    else if (tag === 0x8769) exifIfdPointer = readTagUint(view, entryPos, littleEndian);
    else if (tag === 0x8825) gpsIfdPointer = readTagUint(view, entryPos, littleEndian);
  }

  if (exifIfdPointer > 0) {
    const exifIfdPos = tiffStart + exifIfdPointer;
    if (exifIfdPos >= tiffStart && exifIfdPos + 2 <= view.byteLength) {
      const numExif = Math.min(200, view.getUint16(exifIfdPos, littleEndian));
      for (let i = 0; i < numExif; i++) {
        const entryPos = exifIfdPos + 2 + i * 12;
        if (entryPos + 12 > view.byteLength) break;
        const tag = view.getUint16(entryPos, littleEndian);
        if (tag === 0x9003) dateTimeOriginal = readTagString(view, tiffStart, entryPos, littleEndian);
        else if (tag === 0x9004) dateTimeDigitized = readTagString(view, tiffStart, entryPos, littleEndian);
        else if (tag === 0x9011) offsetTimeOriginal = readTagString(view, tiffStart, entryPos, littleEndian);
        else if (tag === 0x9012) offsetTimeDigitized = readTagString(view, tiffStart, entryPos, littleEndian);
      }
    }
  }

  let gpsDateStamp = '';
  if (!dateTimeOriginal && !dateTimeDigitized && gpsIfdPointer > 0) {
    const gpsPos = tiffStart + gpsIfdPointer;
    if (gpsPos >= tiffStart && gpsPos + 2 <= view.byteLength) {
      const numGps = Math.min(100, view.getUint16(gpsPos, littleEndian));
      for (let i = 0; i < numGps; i++) {
        const entryPos = gpsPos + 2 + i * 12;
        if (entryPos + 12 > view.byteLength) break;
        const tag = view.getUint16(entryPos, littleEndian);
        if (tag === 0x001d) gpsDateStamp = readTagString(view, tiffStart, entryPos, littleEndian);
      }
    }
  }

  const parsedOriginal = parseExifDateString(dateTimeOriginal, offsetTimeOriginal);
  const parsedDigitized = parseExifDateString(dateTimeDigitized, offsetTimeDigitized || offsetTimeOriginal);
  const parsedModify = parseExifDateString(modifyDate, offsetTimeOriginal);
  const parsedGps = parseExifDateString(gpsDateStamp);

  if (parsedOriginal) {
    out.takenAt = parsedOriginal;
    out.dateSource = 'exif_original';
  } else if (parsedDigitized) {
    out.takenAt = parsedDigitized;
    out.dateSource = 'exif_digitized';
  } else if (parsedModify) {
    out.takenAt = parsedModify;
    out.dateSource = 'exif_modify';
  } else if (parsedGps) {
    out.takenAt = parsedGps;
    out.dateSource = 'exif_gps';
  }

  if (model) {
    out.camera =
      make && !model.toLowerCase().startsWith(make.toLowerCase()) ? `${make} ${model}` : model;
  } else if (make) {
    out.camera = make;
  }

  return out;
}

/**
 * Извлекает дату и камеру из XMP XML (используется в JPEG, PNG, WebP, HEIC, Photoshop/Lightroom/Google Photos).
 */
function parseXmpString(xmpText) {
  const out = { takenAt: null, camera: '', dateSource: null };
  if (!xmpText || xmpText.length < 20) return out;

  const patterns = [
    /exif:DateTimeOriginal=["']([^"']+)["']/i,
    /<exif:DateTimeOriginal>([^<]+)<\/exif:DateTimeOriginal>/i,
    /exif:DateTimeDigitized=["']([^"']+)["']/i,
    /<exif:DateTimeDigitized>([^<]+)<\/exif:DateTimeDigitized>/i,
    /photoshop:DateCreated=["']([^"']+)["']/i,
    /<photoshop:DateCreated>([^<]+)<\/photoshop:DateCreated>/i,
    /xmp:CreateDate=["']([^"']+)["']/i,
    /<xmp:CreateDate>([^<]+)<\/xmp:CreateDate>/i,
    /tiff:DateTime=["']([^"']+)["']/i,
    /<tiff:DateTime>([^<]+)<\/tiff:DateTime>/i,
    /<dc:date>[\s\S]*?<rdf:li>([^<]+)<\/rdf:li>/i,
    /xmp:ModifyDate=["']([^"']+)["']/i,
  ];

  for (const re of patterns) {
    const m = xmpText.match(re);
    if (m && m[1]) {
      const iso = parseExifDateString(m[1]);
      if (iso) {
        out.takenAt = iso;
        out.dateSource = 'xmp';
        break;
      }
    }
  }

  const modelMatch =
    xmpText.match(/tiff:Model=["']([^"']+)["']/i) || xmpText.match(/<tiff:Model>([^<]+)<\/tiff:Model>/i);
  if (modelMatch && modelMatch[1]) {
    out.camera = modelMatch[1].trim();
  }

  return out;
}

function scanBytesForXmp(bytes) {
  // Сканируем первые 256 КБ и последние 64 КБ (в HEIC/WebP XMP может быть в конце файла)
  const regions = [bytes.subarray(0, Math.min(bytes.byteLength, 262144))];
  if (bytes.byteLength > 262144) {
    regions.push(bytes.subarray(Math.max(262144, bytes.byteLength - 65536)));
  }

  const decoder = new TextDecoder('latin1');
  for (const region of regions) {
    const text = decoder.decode(region);
    const startIdx = text.indexOf('<x:xmpmeta');
    const rdfIdx = startIdx >= 0 ? startIdx : text.indexOf('<rdf:RDF');
    if (rdfIdx >= 0) {
      const endIdx = text.indexOf('</x:xmpmeta>', rdfIdx);
      const slice = text.slice(rdfIdx, endIdx > rdfIdx ? endIdx + 12 : rdfIdx + 16384);
      const parsed = parseXmpString(slice);
      if (parsed.takenAt || parsed.camera) return parsed;
    }
  }
  return { takenAt: null, camera: '', dateSource: null };
}

function scanBytesForEmbeddedExif(bytes) {
  // Поиск "Exif\0\0" (45 78 69 66 00 00) в начале (512 КБ) и в конце (256 КБ) файла (HEIC/HEIF/AVIF и нестандартные JPEG)
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const scanRange = (start, end) => {
    const safeEnd = Math.min(bytes.byteLength - 14, end);
    for (let i = Math.max(0, start); i < safeEnd; i++) {
      if (
        bytes[i] === 0x45 &&
        bytes[i + 1] === 0x78 &&
        bytes[i + 2] === 0x69 &&
        bytes[i + 3] === 0x66 &&
        bytes[i + 4] === 0x00 &&
        bytes[i + 5] === 0x00
      ) {
        const parsed = parseTiffExif(view, i + 6);
        if (parsed.takenAt || parsed.camera) return parsed;
      }
    }
    return null;
  };

  const head = scanRange(0, 524288);
  if (head) return head;
  if (bytes.byteLength > 524288) {
    const tail = scanRange(Math.max(524288, bytes.byteLength - 262144), bytes.byteLength);
    if (tail) return tail;
  }
  return { takenAt: null, camera: '', dateSource: null };
}

function parsePngMetadata(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 8; // После 8-байтной сигнатуры PNG
  let timeFallback = null;
  let xmpResult = null;

  while (pos + 12 <= view.byteLength) {
    const chunkLen = view.getUint32(pos, false);
    const chunkType = readAscii(view, pos + 4, 4);
    const dataStart = pos + 8;
    if (dataStart + chunkLen + 4 > view.byteLength) break;

    if (chunkType === 'eXIf' && chunkLen >= 8) {
      const tiffStart =
        readAscii(view, dataStart, 4) === 'Exif' ? dataStart + 6 : dataStart;
      const exif = parseTiffExif(view, tiffStart);
      if (exif.takenAt) return exif;
    } else if (chunkType === 'tIME' && chunkLen === 7) {
      const y = view.getUint16(dataStart, false);
      const mo = view.getUint8(dataStart + 2);
      const d = view.getUint8(dataStart + 3);
      const h = view.getUint8(dataStart + 4);
      const mi = view.getUint8(dataStart + 5);
      const s = view.getUint8(dataStart + 6);
      if (y >= 1990 && y <= 2100 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31) {
        timeFallback = new Date(Date.UTC(y, mo - 1, d, h, mi, s)).toISOString();
      }
    } else if ((chunkType === 'iTXt' || chunkType === 'tEXt') && chunkLen > 20 && chunkLen < 131072) {
      const text = new TextDecoder('latin1').decode(bytes.subarray(dataStart, dataStart + chunkLen));
      if (text.includes('xmp') || text.includes('DateTimeOriginal') || text.includes('CreateDate')) {
        const parsed = parseXmpString(text);
        if (parsed.takenAt) xmpResult = parsed;
      }
    } else if (chunkType === 'IEND') {
      break;
    }

    pos = dataStart + chunkLen + 4;
  }

  if (xmpResult) return xmpResult;
  if (timeFallback) return { takenAt: timeFallback, camera: '', dateSource: 'png_time' };
  return { takenAt: null, camera: '', dateSource: null };
}

function parseWebpMetadata(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 12; // После RIFF + size + WEBP
  let xmpFallback = null;

  while (pos + 8 <= view.byteLength) {
    const chunkId = readAscii(view, pos, 4);
    const chunkSize = view.getUint32(pos + 4, true);
    const dataStart = pos + 8;
    if (dataStart + chunkSize > view.byteLength) break;

    if (chunkId === 'EXIF' && chunkSize >= 8) {
      const hasExifPrefix = readAscii(view, dataStart, 4) === 'Exif';
      const parsed = parseTiffExif(view, hasExifPrefix ? dataStart + 6 : dataStart);
      if (parsed.takenAt) return parsed;
    } else if (chunkId === 'XMP ' && chunkSize > 20 && chunkSize < 131072) {
      const text = new TextDecoder('latin1').decode(bytes.subarray(dataStart, dataStart + chunkSize));
      const parsed = parseXmpString(text);
      if (parsed.takenAt) xmpFallback = parsed;
    }

    pos = dataStart + chunkSize + (chunkSize % 2);
  }

  return xmpFallback || { takenAt: null, camera: '', dateSource: null };
}

/**
 * Извлекает реальную дату съёмки и модель камеры из бинарных метаданных
 * JPEG (EXIF + XMP), PNG (eXIf/iTXt/tIME), WebP (EXIF/XMP) и HEIC/HEIF/AVIF.
 */
export function parseExifMetadata(input) {
  const empty = { takenAt: null, camera: '', dateSource: null };
  if (!input) return empty;

  const bytes =
    input instanceof Uint8Array
      ? input
      : input instanceof ArrayBuffer
        ? new Uint8Array(input)
        : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);

  if (bytes.byteLength < 12) return empty;

  // 1. PNG (89 50 4E 47)
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return parsePngMetadata(bytes);
  }

  // 2. WebP (RIFF....WEBP)
  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return parseWebpMetadata(bytes);
  }

  // 3. JPEG (FF D8)
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let offset = 2;
    let bestExif = empty;
    let xmpFallback = empty;

    while (offset + 4 <= view.byteLength) {
      if (view.getUint8(offset) !== 0xff) break;
      while (offset < view.byteLength && view.getUint8(offset) === 0xff) {
        offset++;
      }
      if (offset >= view.byteLength) break;

      const marker = view.getUint8(offset);
      offset++;

      if (marker === 0xda || marker === 0xd9) break;
      if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue;

      if (offset + 2 > view.byteLength) break;
      const segmentLength = view.getUint16(offset, false);
      if (segmentLength < 2 || offset + segmentLength > view.byteLength) break;

      if (marker === 0xe1 && segmentLength >= 16) {
        const header6 = readAscii(view, offset + 2, 6);
        if (header6 === 'Exif') {
          const parsed = parseTiffExif(view, offset + 8);
          if (parsed.takenAt) bestExif = parsed;
          else if (parsed.camera && !bestExif.camera) bestExif = { ...bestExif, camera: parsed.camera };
        } else {
          const header29 = readAscii(view, offset + 2, 29);
          if (header29.startsWith('http://ns.adobe.com/xap/')) {
            const xmpStr = new TextDecoder('latin1').decode(
              bytes.subarray(offset + 2 + 29, offset + segmentLength)
            );
            const parsedXmp = parseXmpString(xmpStr);
            if (parsedXmp.takenAt) xmpFallback = parsedXmp;
          }
        }
      }

      offset += segmentLength;
    }

    if (bestExif.takenAt) return bestExif;
    if (xmpFallback.takenAt) {
      return {
        takenAt: xmpFallback.takenAt,
        camera: bestExif.camera || xmpFallback.camera,
        dateSource: xmpFallback.dateSource,
      };
    }
    // Резервный поиск встроенного EXIF/XMP на случай нестандартного порядка маркеров JPEG
    const embeddedJpeg = scanBytesForEmbeddedExif(bytes);
    if (embeddedJpeg.takenAt) return embeddedJpeg;
    const xmpJpeg = scanBytesForXmp(bytes);
    if (xmpJpeg.takenAt) {
      return {
        takenAt: xmpJpeg.takenAt,
        camera: bestExif.camera || embeddedJpeg.camera || xmpJpeg.camera,
        dateSource: xmpJpeg.dateSource,
      };
    }
    return bestExif;
  }

  // 4. HEIC / HEIF / AVIF и прочие контейнеры: ищем встроенный Exif\0\0 или XMP
  const embedded = scanBytesForEmbeddedExif(bytes);
  if (embedded.takenAt) return embedded;
  const xmp = scanBytesForXmp(bytes);
  if (xmp.takenAt) return xmp;

  return empty;
}

/**
 * Распознаёт дату съёмки из всех популярных форматов имён файлов смартфонов и мессенджеров:
 * - IMG_20240715_183045.jpg / IMG_20240715_183045123.jpg / PXL_20250310_142211123.MP.jpg
 * - Screenshot_20250109-121530_Instagram.png
 * - IMG-20240715-WA0003.jpg (WhatsApp Android)
 * - WhatsApp Image 2024-06-12 at 14.33.10.jpeg
 * - photo_2023-11-04_19-20-11.jpg (Telegram)
 * - 2024-08-21 15-30-00.png / 20240821.jpg
 * - Unix timestamp в имени: FB_IMG_1715862345123.jpg / 1715862345123.jpg
 */
export function parseDateFromFilename(filename) {
  if (!filename || typeof filename !== 'string') return null;
  const base = filename.split(/[\\/]/).pop() || filename;

  // 1. YYYYMMDD[_-]HHMMSS (допускает миллисекунды, _01, .MP и др. суффиксы)
  let m = base.match(/(?:^|[^0-9])(20\d{2}|199\d)(\d{2})(\d{2})[_ -](\d{2})(\d{2})(\d{2})/);
  if (m) {
    const iso = parseExifDateString(`${m[1]}:${m[2]}:${m[3]} ${m[4]}:${m[5]}:${m[6]}`);
    if (iso) return iso;
  }

  // 2. YYYY-MM-DD [at|в] HH[:.-]?MM[:.-]?SS (WhatsApp, Telegram, MIUI/Android/Windows/macOS скриншоты)
  m = base.match(
    /(?:^|[^0-9])(20\d{2}|199\d)[._-](\d{2})[._-](\d{2})(?:[ _T-]+(?:(?:at|в)[ _]+)?(\d{2})[:._-]?(\d{2})(?:[:._-]?(\d{2}))?)?(?:[^0-9]|$)/i
  );
  if (m) {
    const hh = m[4] || '12';
    const mm = m[5] || '00';
    const ss = m[6] || '00';
    const iso =
      parseExifDateString(`${m[1]}:${m[2]}:${m[3]} ${hh}:${mm}:${ss}`) ||
      parseExifDateString(`${m[1]}:${m[2]}:${m[3]} 12:00:00`);
    if (iso) return iso;
  }

  // 3. YYYYMMDD без времени (WhatsApp Android: IMG-20240715-WA0003.jpg, VID-20230510-WA0001)
  m = base.match(/(?:^|[^0-9])(20\d{2}|199\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?:[^0-9]|$)/);
  if (m) {
    const iso = parseExifDateString(`${m[1]}:${m[2]}:${m[3]} 12:00:00`);
    if (iso) return iso;
  }

  // 4. 13-значный Unix timestamp в миллисекундах (2005–2035: 1104537600000 .. 2051222400000)
  m = base.match(/(?:^|[^0-9])(1\d{12})(?:[^0-9]|$)/);
  if (m) {
    const ms = Number(m[1]);
    if (ms >= 1104537600000 && ms <= 2051222400000) {
      const d = new Date(ms);
      if (!Number.isNaN(d.getTime())) return d.toISOString();
    }
  }

  // 5. Русский/европейский формат DD.MM.YYYY (например "Фото 15.07.2024.jpg")
  m = base.match(/(?:^|[^0-9])(0?[1-9]|[12]\d|3[01])\.(0?[1-9]|1[0-2])\.(20\d{2}|199\d)(?:[^0-9]|$)/);
  if (m) {
    const iso = parseExifDateString(`${m[3]}:${m[2].padStart(2, '0')}:${m[1].padStart(2, '0')} 12:00:00`);
    if (iso) return iso;
  }

  return null;
}

/**
 * Определяет наилучшую дату съёмки фотографии по приоритету:
 * 1. EXIF / XMP / PNG метаданные внутри файла.
 * 2. Дата в имени файла (IMG_..., PXL_..., IMG-YYYYMMDD-WA..., Telegram, Unix ms).
 * 3. file.lastModified (время модификации файла на устройстве).
 * 4. Текущее время.
 */
export function resolvePhotoMetadata(plainBytes, file) {
  const exif = parseExifMetadata(plainBytes);
  if (exif.takenAt) {
    return {
      takenAt: exif.takenAt,
      camera: exif.camera,
      dateSource: exif.dateSource,
    };
  }

  const fromName = parseDateFromFilename(file?.name || '');
  if (fromName) {
    return {
      takenAt: fromName,
      camera: exif.camera,
      dateSource: 'filename',
    };
  }

  if (file?.lastModified && Number.isFinite(file.lastModified) && file.lastModified > 0) {
    return {
      takenAt: new Date(file.lastModified).toISOString(),
      camera: exif.camera,
      dateSource: 'file_modified',
    };
  }

  return {
    takenAt: new Date().toISOString(),
    camera: exif.camera,
    dateSource: 'upload_time',
  };
}
