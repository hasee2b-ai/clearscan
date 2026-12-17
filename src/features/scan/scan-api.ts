import { API_ROUTES, DEFAULT_RETRY_AFTER_SECONDS } from '@/lib/constants';
import {
  isAnalysisCompletedResponse,
  isAnalysisPendingResponse,
  isApiErrorBody,
  isFileLookupResponse,
  isUploadQueuedResponse,
  isUrlQueuedResponse,
  isUrlResultResponse,
} from '@/lib/type-guards';
import type { AnalysisStatus, ScanResult } from '@/types';
import type { ScanErrorKind } from './scan-machine';

export type ApiFailure =
  | { readonly kind: 'invalid_input'; readonly message: string }
  | { readonly kind: 'busy'; readonly retryAfterSeconds: number; readonly message: string }
  | { readonly kind: 'unavailable'; readonly message: string }
  | { readonly kind: 'quota'; readonly message: string }
  | { readonly kind: 'too_large'; readonly message: string }
  | { readonly kind: 'unknown'; readonly message: string };

export type SubmitOutcome =
  | { readonly kind: 'result'; readonly result: ScanResult }
  | { readonly kind: 'queued'; readonly analysisId: string; readonly pollAfterSeconds: number }
  | { readonly kind: 'failure'; readonly failure: ApiFailure };

export type AnalysisOutcome =
  | { readonly kind: 'pending'; readonly status: AnalysisStatus; readonly pollAfterSeconds: number }
  | { readonly kind: 'completed'; readonly result: ScanResult }
  | { readonly kind: 'failure'; readonly failure: ApiFailure };

export type LookupOutcome =
  | { readonly kind: 'found'; readonly result: ScanResult }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'failure'; readonly failure: ApiFailure };

export type UploadOutcome =
  | {
      readonly kind: 'queued';
      readonly analysisId: string;
      readonly pollAfterSeconds: number;
      readonly sha256: string;
    }
  | { readonly kind: 'failure'; readonly failure: ApiFailure };

export interface ScanApiClient {
  submitUrl(url: string, signal?: AbortSignal): Promise<SubmitOutcome>;
  lookupByHash(hash: string, signal?: AbortSignal): Promise<LookupOutcome>;
  uploadFile(file: File, signal?: AbortSignal): Promise<UploadOutcome>;
  getAnalysis(id: string, signal?: AbortSignal): Promise<AnalysisOutcome>;
}

export type FetchFn = (url: string, init: RequestInit) => Promise<Response>;

const MESSAGES = {
  invalid: 'Please check what you submitted and try again.',
  busy: 'The service is busy. Please try again shortly.',
  unavailable: 'The scan service is unavailable. Please try again later.',
  unknown: 'Something went wrong. Please try again.',
  tooLarge: 'This file is too large to upload here. The limit is 4 MB.',
  consent: 'Confirm that you want to upload this file to VirusTotal.',
} as const;

function readRetryAfter(response: Response, body: unknown): number {
  if (isApiErrorBody(body) && body.error.retryAfterSeconds !== undefined) {
    return body.error.retryAfterSeconds;
  }
  const header = response.headers.get('retry-after');
  const seconds = header === null ? Number.NaN : Number(header);
  return Number.isFinite(seconds) && seconds > 0 ? Math.ceil(seconds) : DEFAULT_RETRY_AFTER_SECONDS;
}

function failureFor(response: Response, body: unknown): ApiFailure {
  if (
    response.status === 429 &&
    isApiErrorBody(body) &&
    body.error.code === 'provider_quota_exceeded'
  ) {
    const retryAt = new Date(Date.now() + readRetryAfter(response, body) * 1000).toLocaleString();
    return {
      kind: 'quota',
      message: `The shared daily scan allowance is exhausted. You can retry after ${retryAt}. Cached reports remain available.`,
    };
  }
  if (response.status === 429) {
    return {
      kind: 'busy',
      retryAfterSeconds: readRetryAfter(response, body),
      message: MESSAGES.busy,
    };
  }
  if (response.status === 400) {
    if (isApiErrorBody(body) && body.error.code === 'consent_required') {
      return { kind: 'invalid_input', message: MESSAGES.consent };
    }
    return { kind: 'invalid_input', message: MESSAGES.invalid };
  }
  if (response.status === 413) {
    return { kind: 'too_large', message: MESSAGES.tooLarge };
  }
  if (response.status === 411 || response.status === 415) {
    return { kind: 'unknown', message: MESSAGES.unknown };
  }
  if (response.status >= 500) {
    return { kind: 'unavailable', message: MESSAGES.unavailable };
  }
  if (isApiErrorBody(body) && body.error.code === 'service_unavailable') {
    return { kind: 'unavailable', message: MESSAGES.unavailable };
  }
  return { kind: 'unknown', message: MESSAGES.unknown };
}

async function readBody(response: Response): Promise<unknown> {
  try {
    return (await response.json()) as unknown;
  } catch {
    return undefined;
  }
}

function networkFailure(): ApiFailure {
  return { kind: 'unavailable', message: MESSAGES.unavailable };
}

export function createFetchScanApi(fetchFn: FetchFn = fetch): ScanApiClient {
  async function request(
    path: string,
    init: RequestInit,
  ): Promise<{ response: Response; body: unknown } | ApiFailure> {
    try {
      const response = await fetchFn(path, init);
      return { response, body: await readBody(response) };
    } catch {
      return networkFailure();
    }
  }

  return {
    async submitUrl(url, signal): Promise<SubmitOutcome> {
      const result = await request(API_ROUTES.scanUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url }),
        signal,
      });
      if ('kind' in result) {
        return { kind: 'failure', failure: result };
      }
      const { response, body } = result;
      if (!response.ok) {
        return { kind: 'failure', failure: failureFor(response, body) };
      }
      if (isUrlResultResponse(body)) {
        return { kind: 'result', result: body.result };
      }
      if (isUrlQueuedResponse(body)) {
        return {
          kind: 'queued',
          analysisId: body.analysisId,
          pollAfterSeconds: body.pollAfterSeconds,
        };
      }
      return { kind: 'failure', failure: { kind: 'unknown', message: MESSAGES.unknown } };
    },

    async lookupByHash(hash, signal): Promise<LookupOutcome> {
      const result = await request(`${API_ROUTES.files}/${encodeURIComponent(hash)}`, {
        method: 'GET',
        signal,
      });
      if ('kind' in result) {
        return { kind: 'failure', failure: result };
      }
      const { response, body } = result;
      if (response.status === 404 && isApiErrorBody(body) && body.error.code === 'not_found') {
        return { kind: 'not_found' };
      }
      if (!response.ok) {
        return { kind: 'failure', failure: failureFor(response, body) };
      }
      if (isFileLookupResponse(body)) {
        return { kind: 'found', result: body.result };
      }
      return { kind: 'failure', failure: { kind: 'unknown', message: MESSAGES.unknown } };
    },

    async uploadFile(file, signal): Promise<UploadOutcome> {
      const form = new FormData();
      form.append('file', file);
      form.append('consent', 'true');
      const result = await request(API_ROUTES.files, {
        method: 'POST',
        body: form,
        signal,
      });
      if ('kind' in result) {
        return { kind: 'failure', failure: result };
      }
      const { response, body } = result;
      if (!response.ok) {
        return { kind: 'failure', failure: failureFor(response, body) };
      }
      if (isUploadQueuedResponse(body)) {
        return {
          kind: 'queued',
          analysisId: body.analysisId,
          pollAfterSeconds: body.pollAfterSeconds,
          sha256: body.sha256,
        };
      }
      return { kind: 'failure', failure: { kind: 'unknown', message: MESSAGES.unknown } };
    },

    async getAnalysis(id, signal): Promise<AnalysisOutcome> {
      const result = await request(`${API_ROUTES.analysis}/${encodeURIComponent(id)}`, {
        method: 'GET',
        signal,
      });
      if ('kind' in result) {
        return { kind: 'failure', failure: result };
      }
      const { response, body } = result;
      if (!response.ok) {
        return { kind: 'failure', failure: failureFor(response, body) };
      }
      if (isAnalysisCompletedResponse(body)) {
        return { kind: 'completed', result: body.result };
      }
      if (isAnalysisPendingResponse(body)) {
        return {
          kind: 'pending',
          status: body.status,
          pollAfterSeconds: body.pollAfterSeconds,
        };
      }
      return { kind: 'failure', failure: { kind: 'unknown', message: MESSAGES.unknown } };
    },
  };
}

/** Maps client failures into the reducer's generic error vocabulary. */
export function toScanErrorKind(failure: ApiFailure): ScanErrorKind {
  return failure.kind === 'busy' ? 'unknown' : failure.kind;
}
