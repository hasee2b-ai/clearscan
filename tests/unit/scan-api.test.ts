// @vitest-environment node
import { describe, expect, it, vi } from 'vitest';
import { createFetchScanApi, type FetchFn } from '@/features/scan/scan-api';
import type { ScanResult } from '@/types';

const result: ScanResult = {
  analysisId: 'analysis-1',
  verdict: 'clean',
  detections: 0,
  suspiciousCount: 0,
  totalEngines: 1,
  engines: [],
  details: { kind: 'url', url: 'https://example.com/', finalUrl: null },
  permalink: null,
};

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function clientReturning(response: Response) {
  const fetchFn = vi.fn<FetchFn>().mockResolvedValue(response);
  return { client: createFetchScanApi(fetchFn), fetchFn };
}

describe('fetch ScanApiClient', () => {
  it('maps a queued submit', async () => {
    const { client, fetchFn } = clientReturning(
      json({ kind: 'queued', analysisId: 'analysis-1', pollAfterSeconds: 9 }),
    );
    await expect(client.submitUrl('https://example.com/')).resolves.toEqual({
      kind: 'queued',
      analysisId: 'analysis-1',
      pollAfterSeconds: 9,
    });
    expect(fetchFn.mock.calls[0]?.[0]).toBe('/api/urls');
  });

  it('maps an immediate result and a pending/completed analysis', async () => {
    const submit = clientReturning(json({ kind: 'result', result }));
    await expect(submit.client.submitUrl('https://example.com/')).resolves.toEqual({
      kind: 'result',
      result,
    });

    const pending = clientReturning(
      json({ kind: 'pending', status: 'in-progress', pollAfterSeconds: 7 }),
    );
    await expect(pending.client.getAnalysis('analysis-1')).resolves.toEqual({
      kind: 'pending',
      status: 'in-progress',
      pollAfterSeconds: 7,
    });
    expect(pending.fetchFn.mock.calls[0]?.[0]).toBe('/api/analysis/analysis-1');

    const completed = clientReturning(json({ kind: 'completed', result }));
    await expect(completed.client.getAnalysis('analysis-1')).resolves.toEqual({
      kind: 'completed',
      result,
    });
  });

  it.each([
    [
      '400',
      json({ error: { code: 'invalid_input', message: 'upstream text' } }, 400),
      'invalid_input',
    ],
    [
      '429 body',
      json({ error: { code: 'rate_limited', message: 'raw', retryAfterSeconds: 12 } }, 429),
      'busy',
    ],
    [
      '429 header',
      json({ error: { code: 'rate_limited', message: 'raw' } }, 429, { 'retry-after': '6' }),
      'busy',
    ],
    ['429 fallback', json({ error: { code: 'rate_limited', message: 'raw' } }, 429), 'busy'],
    [
      'daily quota',
      json(
        { error: { code: 'provider_quota_exceeded', message: 'raw', retryAfterSeconds: 3600 } },
        429,
      ),
      'quota',
    ],
    ['502', json({ error: { code: 'provider_error', message: 'raw' } }, 502), 'unavailable'],
    ['503', json({ error: { code: 'service_unavailable', message: 'raw' } }, 503), 'unavailable'],
    ['404', json({ error: { code: 'not_found', message: 'raw' } }, 404), 'unknown'],
    ['500', json({ error: { code: 'internal_error', message: 'raw' } }, 500), 'unavailable'],
  ])('maps %s to a typed failure without leaking upstream text', async (_label, response, kind) => {
    const { client } = clientReturning(response);
    const outcome = await client.submitUrl('https://example.com/');
    expect(outcome.kind).toBe('failure');
    if (outcome.kind !== 'failure') {
      throw new Error('Expected failure');
    }
    expect(outcome.failure.kind).toBe(kind);
    expect(outcome.failure.message).not.toContain('raw');
    if (outcome.failure.kind === 'busy') {
      expect(outcome.failure.retryAfterSeconds).toBeGreaterThan(0);
    }
  });

  it('uses exactly the body retry-after when present', async () => {
    const { client } = clientReturning(
      json({ error: { code: 'rate_limited', message: 'raw', retryAfterSeconds: 12 } }, 429, {
        'retry-after': '6',
      }),
    );
    const outcome = await client.getAnalysis('analysis-1');
    if (outcome.kind !== 'failure' || outcome.failure.kind !== 'busy') {
      throw new Error('Expected busy failure');
    }
    expect(outcome.failure.retryAfterSeconds).toBe(12);
  });

  it.each([
    ['malformed JSON', new Response('{oops', { status: 200 })],
    ['unexpected shape', json({ kind: 'surprise' })],
  ])('returns unknown for %s instead of throwing', async (_label, response) => {
    const { client } = clientReturning(response);
    const outcome = await client.submitUrl('https://example.com/');
    expect(outcome).toEqual({
      kind: 'failure',
      failure: { kind: 'unknown', message: expect.any(String) },
    });
  });

  describe('file lookup and upload', () => {
    const HASH = 'a'.repeat(64);
    const uploadBody = {
      kind: 'queued',
      analysisId: 'analysis-1',
      pollAfterSeconds: 9,
      sha256: HASH,
    };

    it('maps a found report and the path', async () => {
      const { client, fetchFn } = clientReturning(json({ kind: 'found', result }));
      await expect(client.lookupByHash(HASH)).resolves.toEqual({ kind: 'found', result });
      expect(fetchFn.mock.calls[0]?.[0]).toBe(`/api/files/${HASH}`);
    });

    it('maps 404 not_found and malformed bodies', async () => {
      const notFound = clientReturning(
        json({ error: { code: 'not_found', message: 'no report' } }, 404),
      );
      await expect(notFound.client.lookupByHash(HASH)).resolves.toEqual({ kind: 'not_found' });

      const malformed = clientReturning(json({ kind: 'surprise' }));
      await expect(malformed.client.lookupByHash(HASH)).resolves.toMatchObject({
        kind: 'failure',
        failure: { kind: 'unknown' },
      });
    });

    it.each([
      [429, 'busy'],
      [413, 'too_large'],
      [411, 'unknown'],
      [415, 'unknown'],
      [502, 'unavailable'],
    ] as ReadonlyArray<readonly [number, string]>)(
      'maps lookup HTTP %i to %s',
      async (status, kind) => {
        const { client } = clientReturning(
          json({ error: { code: 'rate_limited', message: 'raw', retryAfterSeconds: 3 } }, status, {
            'retry-after': '3',
          }),
        );
        const outcome = await client.lookupByHash(HASH);
        expect(outcome).toMatchObject({ kind: 'failure', failure: { kind } });
      },
    );

    it('posts FormData with the file and consent and no manual Content-Type', async () => {
      const { client, fetchFn } = clientReturning(json(uploadBody));
      const file = new File(['hello'], 'sample.txt');
      await expect(client.uploadFile(file)).resolves.toEqual(uploadBody);
      const init = fetchFn.mock.calls[0]?.[1];
      expect(init?.method).toBe('POST');
      expect(init?.body).toBeInstanceOf(FormData);
      const form = init?.body as FormData;
      expect(form.get('file')).toBe(file);
      expect(form.get('consent')).toBe('true');
      expect([...form.keys()]).toEqual(['file', 'consent']);
      expect(Object.keys(init?.headers ?? {})).toHaveLength(0);
    });

    it('maps consent_required upload failures to the consent message', async () => {
      const { client } = clientReturning(
        json(
          {
            error: {
              code: 'consent_required',
              message: 'Confirm that you want to upload this file to VirusTotal.',
            },
          },
          400,
        ),
      );
      await expect(client.uploadFile(new File(['x'], 'a.txt'))).resolves.toEqual({
        kind: 'failure',
        failure: {
          kind: 'invalid_input',
          message: 'Confirm that you want to upload this file to VirusTotal.',
        },
      });
    });

    it.each([
      [413, 'too_large'],
      [429, 'busy'],
      [500, 'unavailable'],
      [411, 'unknown'],
      [415, 'unknown'],
    ] as ReadonlyArray<readonly [number, string]>)(
      'maps upload HTTP %i to %s',
      async (status, kind) => {
        const { client } = clientReturning(json({ error: { code: 'x', message: 'raw' } }, status));
        const outcome = await client.uploadFile(new File(['x'], 'a.txt'));
        expect(outcome).toMatchObject({ kind: 'failure', failure: { kind } });
        if (outcome.kind === 'failure') {
          expect(outcome.failure.message).not.toContain('raw');
        }
      },
    );

    it('maps network errors and aborts upload requests', async () => {
      const fetchFn = vi.fn<FetchFn>().mockRejectedValue(new Error('offline'));
      await expect(
        createFetchScanApi(fetchFn).uploadFile(new File(['x'], 'a.txt')),
      ).resolves.toMatchObject({
        kind: 'failure',
        failure: { kind: 'unavailable' },
      });

      const controller = new AbortController();
      const withSignal = vi.fn<FetchFn>().mockResolvedValue(json(uploadBody));
      await createFetchScanApi(withSignal).uploadFile(new File(['x'], 'a.txt'), controller.signal);
      expect(withSignal.mock.calls[0]?.[1].signal).toBe(controller.signal);
    });
  });

  it('maps network failures to unavailable and forwards AbortSignal', async () => {
    const fetchFn = vi.fn<FetchFn>().mockRejectedValue(new Error('offline'));
    const client = createFetchScanApi(fetchFn);
    await expect(client.submitUrl('https://example.com/')).resolves.toMatchObject({
      kind: 'failure',
      failure: { kind: 'unavailable' },
    });

    const controller = new AbortController();
    const withSignal = vi.fn<FetchFn>().mockResolvedValue(json({ kind: 'surprise' }));
    await createFetchScanApi(withSignal).getAnalysis('analysis-1', controller.signal);
    expect(withSignal.mock.calls[0]?.[1].signal).toBe(controller.signal);
  });
});
