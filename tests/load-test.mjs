/**
 * Нагрузочное тестирование Backend API и конвейера валидации CPV1 (tests/load-test.mjs).
 *
 * Автоматически поднимает тестовый инстанс api/server.js, генерирует зашифрованные
 * контейнеры CPV1 и выполняет серию конкурентных операций (120 запросов):
 * - параллельная загрузка зашифрованных контейнеров .cpv1 (POST /api/sandbox/files);
 * - параллельное скачивание и проверка целостности CPV1 (GET /api/sandbox/files/:id);
 * - параллельные проверки блокировки открытого JPEG (негативный тест под нагрузкой);
 * - параллельные проверки здоровья сервиса (GET /api/health).
 *
 * Выводит итоговый отчет: общее время, RPS, средняя задержка, p50, p95, p99 и % успешных ответов.
 */

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { generateDek, packPhotoContainer, unpackPhotoContainer } from '../web/src/crypto/cpv1.js';
import { server, resetSandboxState } from '../api/server.js';

const TOTAL_OPERATIONS = Number(process.env.LOAD_TEST_OPS || 120);
const CONCURRENCY = Number(process.env.LOAD_TEST_CONCURRENCY || 20);

function percentile(sortedArray, p) {
  if (sortedArray.length === 0) return 0;
  const idx = Math.min(sortedArray.length - 1, Math.ceil((p / 100) * sortedArray.length) - 1);
  return sortedArray[idx];
}

async function runLoadTest() {
  process.env.LOG_SILENT = '1';
  resetSandboxState();

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Подготавливаем эталонный зашифрованный контейнер CPV1 (32 КБ синтетического фото)
    const dek = await generateDek();
    const syntheticPhoto = new Uint8Array(32 * 1024);
    syntheticPhoto.set([0xff, 0xd8, 0xff, 0xe0], 0);
    for (let i = 4; i < syntheticPhoto.length; i++) {
      syntheticPhoto[i] = i & 0xff;
    }

    const { packet: validCpv1Packet } = await packPhotoContainer(syntheticPhoto, dek, {
      name: 'loadtest_photo.jpg',
      mimeType: 'image/jpeg',
    });

    const plainJpegProbe = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]);

    const latenciesMs = [];
    let successCount = 0;
    let failureCount = 0;

    // Очередь задач для пула воркеров
    let nextTaskIndex = 0;
    const suiteStart = performance.now();

    async function executeSingleOperation(opIndex) {
      const opStart = performance.now();
      try {
        const mode = opIndex % 4;

        if (mode === 0 || mode === 1) {
          // 1. Загрузка валидного CPV1 контейнера + скачивание
          const upRes = await fetch(`${baseUrl}/api/sandbox/files`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/octet-stream',
              'X-Object-Name': `bench_${opIndex}.cpv1`,
            },
            body: validCpv1Packet,
          });
          assert.equal(upRes.status, 201);
          const upJson = await upRes.json();

          const dlRes = await fetch(`${baseUrl}/api/sandbox/files/${upJson.id}`);
          assert.equal(dlRes.status, 200);
          const dlBytes = new Uint8Array(await dlRes.arrayBuffer());
          assert.equal(dlBytes.byteLength, validCpv1Packet.byteLength);

          // На каждом 20-м запросе выполняем полную криптографическую распаковку и сверку SHA-256
          if (opIndex % 20 === 0) {
            const unpacked = await unpackPhotoContainer(dlBytes, dek);
            assert.equal(unpacked.data.byteLength, syntheticPhoto.byteLength);
          }
        } else if (mode === 2) {
          // 2. Проверка мгновенного отклонения незашифрованного JPEG под нагрузкой
          const rejRes = await fetch(`${baseUrl}/api/sandbox/files`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/octet-stream' },
            body: plainJpegProbe,
          });
          assert.equal(rejRes.status, 400);
          const rejJson = await rejRes.json();
          assert.equal(rejJson.code, 'UNENCRYPTED_MEDIA_REJECTED');
        } else {
          // 3. Проверка эндпоинта /api/health
          const hRes = await fetch(`${baseUrl}/api/health`);
          assert.equal(hRes.status, 200);
          const hJson = await hRes.json();
          assert.equal(hJson.status, 'ok');
        }

        const elapsed = performance.now() - opStart;
        latenciesMs.push(elapsed);
        successCount++;
      } catch (err) {
        failureCount++;
        console.error(`[LOAD TEST ERROR op=${opIndex}]`, err.message);
      }
    }

    async function worker() {
      while (true) {
        const current = nextTaskIndex++;
        if (current >= TOTAL_OPERATIONS) break;
        await executeSingleOperation(current);
      }
    }

    const workers = Array.from({ length: CONCURRENCY }, () => worker());
    await Promise.all(workers);

    const totalDurationMs = performance.now() - suiteStart;
    latenciesMs.sort((a, b) => a - b);

    const avgLatency =
      latenciesMs.reduce((acc, v) => acc + v, 0) / (latenciesMs.length || 1);
    const p50 = percentile(latenciesMs, 50);
    const p95 = percentile(latenciesMs, 95);
    const p99 = percentile(latenciesMs, 99);
    const rps = (TOTAL_OPERATIONS / (totalDurationMs / 1000)).toFixed(1);
    const successRate = ((successCount / TOTAL_OPERATIONS) * 100).toFixed(2);

    console.log('================================================================');
    console.log(' ОТЧЕТ НАГРУЗОЧНОГО ТЕСТИРОВАНИЯ CPV1 API (tests/load-test.mjs)');
    console.log('================================================================');
    console.log(` Всего операций:          ${TOTAL_OPERATIONS} (конкурентность: ${CONCURRENCY})`);
    console.log(` Размер CPV1 блоба:       ${validCpv1Packet.byteLength} байт (~32 КБ)`);
    console.log(` Общее время выполнения:  ${totalDurationMs.toFixed(2)} мс`);
    console.log(` Пропускная способность:  ${rps} оп/сек (RPS)`);
    console.log(` Средняя задержка (Avg):  ${avgLatency.toFixed(2)} мс`);
    console.log(` Медиана (p50):           ${p50.toFixed(2)} мс`);
    console.log(` Перцентиль p95:          ${p95.toFixed(2)} мс`);
    console.log(` Перцентиль p99:          ${p99.toFixed(2)} мс`);
    console.log(` Успешных ответов:        ${successCount}/${TOTAL_OPERATIONS} (${successRate}%)`);
    console.log('================================================================');

    assert.equal(failureCount, 0, 'Обнаружены ошибки при нагрузочном тестировании');
    assert.equal(successCount, TOTAL_OPERATIONS);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

runLoadTest().catch((err) => {
  console.error(err);
  process.exit(1);
});
