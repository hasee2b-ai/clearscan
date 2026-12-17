// @vitest-environment node
import { beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { POST as uploadRoute, maxDuration } from '@/app/api/files/route';
import { UPLOAD_ROUTE_MAX_DURATION_SECONDS } from '@/lib/constants';
import { getConfiguredServerInfrastructure } from '@/server/container';
import type { ServerInfrastructure } from '@/server/container';
import { FileTooLargeError, QuotaExceededError, UpstreamError } from '@/server/errors';
import { InMemoryRateLimiter } from '@/server/rate-limit/in-memory-rate-limiter';

vi.mock('@/server/container', () => ({ getConfiguredServerInfrastructure: vi.fn() }));

const mockedInfra = vi.mocked(getConfiguredServerInfrastructure);
const SECRET = 'route_upload_secret_must_not_leak';
const UPSTREAM_TEXT = 'upstream detail that must not leak';
const FILE_NAME = 'sensitive-name.txt';
const SHA = 'b'.repeat(64);
const CONSENT_MESSAGE = 'Confirm that you want to upload this file to VirusTotal.';

let submitFile: MockInstance;

function limiter(maxRequests: number) {
  return new InMemoryRateLimiter({
    now: () => 0,
    windowMs: 60_000,
    maxRequests,
    maxKeys: 100,
    strategy: 'fixed',
  });
}

type FormField = readonly [string, File | string];

function multipart(options: {
  readonly fields?: ReadonlyArray<FormField>;
  readonly declaredLength?: string | null;
}): Request {
  const form = new FormData();
  for (const [name, value] of options.fields ?? []) {
    form.append(name, value);
  }
  const headers = new Headers();
  if (options.declaredLength !== null) {
    headers.set('content-length', options.declaredLength ?? '1024');
  }
  return new Request('https://clearscan.test/api/files', {
    method: 'POST',
    body: form,
    headers,
  });
}

function file(bytes: Uint8Array, name = FILE_NAME): File {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return new File([buffer], name, { type: 'text/plain' });
}

function withConsent(entries: ReadonlyArray<FormField>): ReadonlyArray<FormField> {
  return [...entries, ['consent', 'true']];
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  submitFile = vi.fn().mockResolvedValue({
    kind: 'queued',
    analysisId: 'analysis-1',
    pollAfterSeconds: 15,
    sha256: SHA,
  });
  mockedInfra.mockReset();
  mockedInfra.mockReturnValue({
    scanService: { submitFile },
    ipLimiters: {
      submit: limiter(10),
      lookup: limiter(10),
      poll: limiter(10),
      upload: limiter(10),
    },
  } as unknown as ServerInfrastructure);
});

describe('POST /api/files', () => {
  it('uses a Vercel Hobby-safe max duration', () => {
    expect(maxDuration).toBe(UPLOAD_ROUTE_MAX_DURATION_SECONDS);
    expect(maxDuration).toBeLessThanOrEqual(300);
  });

  it('returns the queued DTO with no-store when valid consent is supplied', async () => {
    const response = await uploadRoute(
      multipart({
        fields: [
          ['file', file(new Uint8Array([1, 2]))],
          ['consent', 'true'],
        ],
      }),
    );
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      kind: 'queued',
      analysisId: 'analysis-1',
      pollAfterSeconds: 15,
      sha256: SHA,
    });
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(submitFile).toHaveBeenCalledTimes(1);
    expect(submitFile).toHaveBeenCalledWith(FILE_NAME, new Uint8Array([1, 2]));
  });

  const consentFailures: ReadonlyArray<readonly [string, ReadonlyArray<FormField>]> = [
    ['missing consent', [['file', file(new Uint8Array([1]))]]],
    [
      'consent=false',
      [
        ['file', file(new Uint8Array([1]))],
        ['consent', 'false'],
      ],
    ],
    [
      'duplicate consent',
      [
        ['file', file(new Uint8Array([1]))],
        ['consent', 'true'],
        ['consent', 'true'],
      ],
    ],
  ];

  it.each(consentFailures)('rejects %s with consent_required', async (_label, fields) => {
    const response = await uploadRoute(multipart({ fields }));
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({
      error: { code: 'consent_required', message: CONSENT_MESSAGE },
    });
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(submitFile).not.toHaveBeenCalled();
  });

  it('rejects an extra field alongside valid consent with 400', async () => {
    const response = await uploadRoute(
      multipart({
        fields: [
          ['file', file(new Uint8Array([1]))],
          ['consent', 'true'],
          ['extra', 'value'],
        ],
      }),
    );
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: 'invalid_input' },
    });
    expect(submitFile).not.toHaveBeenCalled();
  });

  it('checks consent before reading the file bytes', async () => {
    const arrayBuffer = vi.spyOn(File.prototype, 'arrayBuffer');
    try {
      const response = await uploadRoute(
        multipart({ fields: [['file', file(new Uint8Array([1]))]] }),
      );
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toMatchObject({
        error: { code: 'consent_required' },
      });
      expect(arrayBuffer).not.toHaveBeenCalled();
      expect(submitFile).not.toHaveBeenCalled();
    } finally {
      arrayBuffer.mockRestore();
    }
  });

  it('rejects a non-multipart content type with 415', async () => {
    const request = new Request('https://clearscan.test/api/files', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': '20' },
      body: '{}',
    });
    const response = await uploadRoute(request);
    expect(response.status).toBe(415);
    expect(submitFile).not.toHaveBeenCalled();
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  it('rejects a missing Content-Length with 411', async () => {
    const response = await uploadRoute(
      multipart({
        fields: withConsent([['file', file(new Uint8Array([1]))]]),
        declaredLength: null,
      }),
    );
    expect(response.status).toBe(411);
    expect(submitFile).not.toHaveBeenCalled();
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  it('rejects an oversized declared length with 413 before reading the body', async () => {
    const response = await uploadRoute(
      multipart({
        fields: withConsent([['file', file(new Uint8Array([1]))]]),
        declaredLength: '99999999',
      }),
    );
    expect(response.status).toBe(413);
    expect(submitFile).not.toHaveBeenCalled();
    expect(await response.text()).toContain('The limit is 4 MB.');
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  const invalidFields: ReadonlyArray<readonly [string, ReadonlyArray<FormField>]> = [
    ['no file field', [['consent', 'true']]],
    [
      'two files',
      [
        ['file', file(new Uint8Array([1]))],
        ['file', file(new Uint8Array([2]))],
        ['consent', 'true'],
      ],
    ],
    [
      'wrong field name',
      [
        ['upload', file(new Uint8Array([1]))],
        ['consent', 'true'],
      ],
    ],
  ];

  it.each(invalidFields)('rejects %s with 400', async (_label, fields) => {
    const response = await uploadRoute(multipart({ fields }));
    expect(response.status).toBe(400);
    expect(submitFile).not.toHaveBeenCalled();
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  it('rejects an empty file with 400', async () => {
    const response = await uploadRoute(
      multipart({ fields: withConsent([['file', file(new Uint8Array(0))]]) }),
    );
    expect(response.status).toBe(400);
    expect(submitFile).not.toHaveBeenCalled();
  });

  it('rate-limits per IP with Retry-After before calling the service', async () => {
    mockedInfra.mockReturnValue({
      scanService: { submitFile },
      ipLimiters: {
        submit: limiter(10),
        lookup: limiter(10),
        poll: limiter(10),
        upload: limiter(1),
      },
    } as unknown as ServerInfrastructure);

    const fields = withConsent([['file', file(new Uint8Array([1]))]]);
    const first = await uploadRoute(multipart({ fields }));
    const second = await uploadRoute(multipart({ fields }));

    expect(first.status).toBe(200);
    expect(second.status).toBe(429);
    expect(second.headers.get('retry-after')).toBeTruthy();
    expect(second.headers.get('cache-control')).toBe('no-store');
    expect(submitFile).toHaveBeenCalledTimes(1);
  });

  it('rate-limits before checking consent', async () => {
    mockedInfra.mockReturnValue({
      scanService: { submitFile },
      ipLimiters: {
        submit: limiter(10),
        lookup: limiter(10),
        poll: limiter(10),
        upload: limiter(1),
      },
    } as unknown as ServerInfrastructure);

    const first = await uploadRoute(
      multipart({ fields: withConsent([['file', file(new Uint8Array([1]))]]) }),
    );
    const second = await uploadRoute(multipart({ fields: [['file', file(new Uint8Array([1]))]] }));

    expect(first.status).toBe(200);
    expect(second.status).toBe(429);
    expect(submitFile).toHaveBeenCalledTimes(1);
  });

  const errorCases: ReadonlyArray<readonly [() => Error, number]> = [
    [() => new FileTooLargeError(), 413],
    [() => new UpstreamError(500), 502],
    [() => new QuotaExceededError(), 429],
  ];

  it.each(errorCases)('maps errors to generic safe responses', async (makeError, status) => {
    submitFile.mockRejectedValue(makeError());
    const response = await uploadRoute(
      multipart({ fields: withConsent([['file', file(new Uint8Array([1]))]]) }),
    );
    expect(response.status).toBe(status);
    const body = await response.text();
    expect(body).not.toContain(FILE_NAME);
    expect(body).not.toContain(SHA);
    expect(body).not.toContain(SECRET);
    expect(body).not.toContain(UPSTREAM_TEXT);
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  it('never logs the file name, hash, bytes or key', async () => {
    submitFile.mockRejectedValue(new Error(`${SECRET} ${UPSTREAM_TEXT} ${FILE_NAME} ${SHA}`));
    await uploadRoute(
      multipart({ fields: withConsent([['file', file(new Uint8Array([1, 2, 3]))]]) }),
    );

    const output = vi
      .mocked(console.error)
      .mock.calls.map((call) => String(call[0]))
      .join('\n');
    expect(output).not.toContain(SECRET);
    expect(output).not.toContain(FILE_NAME);
    expect(output).not.toContain(SHA);
    expect(output).not.toContain(UPSTREAM_TEXT);
    expect(output).not.toContain('1,2,3');
  });
});
