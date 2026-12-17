import { expect, test, type Page, type Route } from '@playwright/test';

const ABC_HASH = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const ANALYSIS_ID = 'file-analysis-1';
const UPLOAD_MAX_BYTES = 4 * 1024 * 1024;

function result(verdict: 'clean' | 'malicious', detections: number) {
  return {
    analysisId: ANALYSIS_ID,
    verdict,
    detections,
    suspiciousCount: 0,
    totalEngines: 3,
    engines: [
      { engine: 'Avast', category: 'harmless', result: 'clean' },
      { engine: 'MaliciousEngine', category: 'malicious', result: 'phishing' },
    ],
    details: {
      kind: 'file',
      name: 'server-name.txt',
      size: 3,
      mimeType: 'text/plain',
      sha256: ABC_HASH,
      sha1: null,
      md5: null,
    },
    permalink: null,
  };
}

function jsonBody(route: Route, body: unknown, status = 200): Promise<void> {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

async function mockLookup(page: Page, handler: (hash: string) => Promise<[unknown, number?]>) {
  let path = '';
  await page.route('**/api/files/**', async (route) => {
    path = route.request().url();
    const [body, status] = await handler(path.split('/').pop() ?? '');
    await jsonBody(route, body, status);
  });
  return () => path;
}

async function mockUpload(page: Page) {
  const requests: string[] = [];
  await page.route('**/api/files', async (route) => {
    if (route.request().method() !== 'POST') {
      return route.continue();
    }
    requests.push(route.request().postData() ?? '');
    await jsonBody(route, {
      kind: 'queued',
      analysisId: ANALYSIS_ID,
      pollAfterSeconds: 1,
      sha256: ABC_HASH,
    });
  });
  return requests;
}

async function mockAnalysis(page: Page, outcome: 'pending-then-done' | 'pending') {
  let polls = 0;
  await page.route('**/api/analysis/**', (route) => {
    polls += 1;
    if (outcome === 'pending' || polls === 1) {
      return jsonBody(route, { kind: 'pending', status: 'in-progress', pollAfterSeconds: 1 });
    }
    return jsonBody(route, { kind: 'completed', result: result('malicious', 1) });
  });
  return () => polls;
}

async function choose(page: Page, content: string | Buffer = 'abc', name = 'sample.txt') {
  await page.getByLabel('Choose a file').setInputFiles({
    name,
    mimeType: 'text/plain',
    buffer: typeof content === 'string' ? Buffer.from(content) : content,
  });
}

test.beforeEach(async ({ page }) => {
  await page.goto('/');
});

test('known file: hashes in the browser, looks up by SHA-256 and never uploads', async ({
  page,
}) => {
  const getPath = await mockLookup(page, async () => [
    { kind: 'found', result: result('clean', 0) },
  ]);
  const uploads = await mockUpload(page);

  await choose(page);

  await expect(page.locator('#results').getByText('Clean', { exact: true }).first()).toBeVisible();
  expect(getPath()).toContain(ABC_HASH);
  expect(uploads).toHaveLength(0);
  await expect(
    page.locator('#results').getByText(/Found by this file.*SHA-256 fingerprint/),
  ).toBeVisible();
});

test('unknown small file: confirms before a single upload, then polls to completion', async ({
  page,
}) => {
  await mockLookup(page, async () => [{ error: { code: 'not_found', message: 'no report' } }, 404]);
  const uploads = await mockUpload(page);
  const polls = await mockAnalysis(page, 'pending-then-done');

  await choose(page);

  await expect(page.getByText(/VirusTotal has no report for sample.txt/)).toBeVisible();
  expect(uploads).toHaveLength(0);

  await page.getByRole('button', { name: 'Upload and scan' }).click();
  await expect(
    page.locator('#results').getByText('Malicious', { exact: true }).first(),
  ).toBeVisible({ timeout: 10_000 });
  expect(uploads).toHaveLength(1);
  expect(uploads[0]).toContain('name="file"');
  expect(uploads[0]).toContain('name="consent"');
  expect(uploads[0]).toMatch(/name="consent"\r\n\r\ntrue/);
  expect(polls()).toBeGreaterThanOrEqual(2);
  await expect(page.getByText('This file was uploaded to VirusTotal for this scan.')).toBeVisible();
});

test('unknown small file: no upload request is made before the user confirms', async ({ page }) => {
  await mockLookup(page, async () => [{ error: { code: 'not_found', message: 'no report' } }, 404]);
  const uploads = await mockUpload(page);

  await choose(page);

  await expect(page.getByRole('button', { name: 'Upload and scan' })).toBeVisible();
  await page.waitForTimeout(250);
  expect(uploads).toHaveLength(0);
});

test('unknown file over the upload cap shows the large-file link and never uploads', async ({
  page,
}) => {
  await mockLookup(page, async () => [{ error: { code: 'not_found', message: 'no report' } }, 404]);
  const uploads = await mockUpload(page);
  await choose(page, Buffer.alloc(UPLOAD_MAX_BYTES + 1), 'big.bin');

  await expect(page.getByText(/can't be uploaded here/)).toBeVisible();
  const links = page.locator('a[href="https://www.virustotal.com/gui/home/upload"]');
  await expect(links).toHaveCount(1);
  await expect(links.first()).toHaveAttribute('target', '_blank');
  expect(uploads).toHaveLength(0);
});

test('cancel at confirm returns to idle without uploading', async ({ page }) => {
  await mockLookup(page, async () => [{ error: { code: 'not_found', message: 'no report' } }, 404]);
  const uploads = await mockUpload(page);
  await choose(page);
  await expect(page.getByText(/VirusTotal has no report for sample.txt/)).toBeVisible();

  await page.getByRole('button', { name: 'Cancel' }).click();

  await expect(page.getByText('Choose a file')).toBeVisible();
  expect(uploads).toHaveLength(0);
});

test('keyboard-only selection opens the file chooser', async ({ page }) => {
  await mockLookup(page, async () => [{ kind: 'found', result: result('clean', 0) }]);
  await mockUpload(page);

  const chooser = page.waitForEvent('filechooser');
  await page.getByLabel('Choose a file').focus();
  await page.keyboard.press('Enter');
  await (
    await chooser
  ).setFiles({
    name: 'sample.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('abc'),
  });

  await expect(page.locator('#results').getByText('Clean', { exact: true }).first()).toBeVisible();
});

test('dropping a file processes it', async ({ page }) => {
  await mockLookup(page, async () => [{ kind: 'found', result: result('clean', 0) }]);
  await mockUpload(page);

  await page.evaluate(() => {
    const zone = document.querySelector('#scan div.border-dashed, #scan div.border-solid');
    if (!zone) {
      throw new Error('drop zone not found');
    }
    const transfer = new DataTransfer();
    transfer.items.add(new File(['abc'], 'sample.txt', { type: 'text/plain' }));
    zone.dispatchEvent(
      new DragEvent('drop', { dataTransfer: transfer, bubbles: true, cancelable: true }),
    );
  });

  await expect(page.locator('#results').getByText('Clean', { exact: true }).first()).toBeVisible();
});

test('a lookup 429 enters busy and never auto-retries', async ({ page }) => {
  let lookups = 0;
  await page.route('**/api/files/**', async (route) => {
    lookups += 1;
    await route.fulfill({
      status: 429,
      contentType: 'application/json',
      headers: { 'retry-after': '2' },
      body: JSON.stringify({
        error: { code: 'rate_limited', message: 'raw', retryAfterSeconds: 2 },
      }),
    });
  });
  const uploads = await mockUpload(page);

  await choose(page);

  await expect(page.getByText(/The service is busy/)).toBeVisible();
  await page.waitForTimeout(2500);
  expect(lookups).toBe(1);
  expect(uploads).toHaveLength(0);
});

test('pastes a SHA-256 hash: lookup path, result and no upload', async ({ page }) => {
  const getPath = await mockLookup(page, async () => [
    { kind: 'found', result: result('clean', 0) },
  ]);
  const uploads = await mockUpload(page);

  await page.getByLabel('URL or file hash').fill(ABC_HASH);
  await page.getByRole('button', { name: 'Check' }).click();

  await expect(page.locator('#results').getByText(/Found by hash lookup/)).toBeVisible();
  expect(getPath()).toContain(ABC_HASH);
  expect(uploads).toHaveLength(0);
});

test('pastes an uppercase MD5 hash: path contains the lowercase hash', async ({ page }) => {
  const md5 = 'd'.repeat(32);
  const getPath = await mockLookup(page, async () => [
    { kind: 'found', result: result('clean', 0) },
  ]);
  const uploads = await mockUpload(page);

  await page.getByLabel('URL or file hash').fill(md5.toUpperCase());
  await page.getByRole('button', { name: 'Check' }).click();

  await expect(page.locator('#results')).toBeVisible();
  expect(getPath()).toContain(md5);
  expect(uploads).toHaveLength(0);
});

test('unknown hash shows hash_not_found with zero uploads', async ({ page }) => {
  await mockLookup(page, async () => [{ error: { code: 'not_found', message: 'no report' } }, 404]);
  const uploads = await mockUpload(page);

  await page.getByLabel('URL or file hash').fill(ABC_HASH);
  await page.getByRole('button', { name: 'Check' }).click();

  await expect(page.getByText(/VirusTotal has no report for this hash/)).toBeVisible();
  expect(uploads).toHaveLength(0);
  await expect(page.getByRole('button', { name: 'Upload and scan' })).toHaveCount(0);
});

test('invalid text shows the inline error with zero API requests', async ({ page }) => {
  let requests = 0;
  await page.route('**/api/**', (route) => {
    requests += 1;
    return route.abort();
  });

  await page.getByLabel('URL or file hash').fill('example.com');
  await page.getByRole('button', { name: 'Check' }).click();

  await expect(page.locator('#scan-query-error')).toContainText(
    'Enter a URL starting with http:// or https://',
  );
  expect(requests).toBe(0);
});

test('a hash lookup 429 enters busy with no auto-retry', async ({ page }) => {
  let lookups = 0;
  await page.route('**/api/files/**', (route) => {
    lookups += 1;
    return route.fulfill({
      status: 429,
      contentType: 'application/json',
      headers: { 'retry-after': '2' },
      body: JSON.stringify({
        error: { code: 'rate_limited', message: 'raw', retryAfterSeconds: 2 },
      }),
    });
  });
  const uploads = await mockUpload(page);

  await page.getByLabel('URL or file hash').fill(ABC_HASH);
  await page.getByRole('button', { name: 'Check' }).click();

  await expect(page.getByText(/The service is busy/)).toBeVisible();
  await page.waitForTimeout(2500);
  expect(lookups).toBe(1);
  expect(uploads).toHaveLength(0);
});
