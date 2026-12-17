/** Request/response contracts shared by our own API routes and the browser. */
import type { AnalysisStatus, ScanResult } from './domain';

export type ApiErrorCode =
  | 'invalid_input'
  | 'invalid_url'
  | 'file_too_large'
  | 'consent_required'
  | 'rate_limited'
  | 'provider_quota_exceeded'
  | 'provider_unavailable'
  | 'not_found'
  | 'internal_error'
  | 'provider_error'
  | 'service_unavailable';

export interface ApiErrorBody {
  readonly error: {
    readonly code: ApiErrorCode;
    readonly message: string;
    readonly retryAfterSeconds?: number;
  };
}

export interface FileLookupRequest {
  readonly sha256: string;
}

export interface UrlScanRequest {
  readonly url: string;
}

/** Responses from our own API routes (never raw VirusTotal JSON). */
export interface FileLookupResponse {
  readonly kind: 'found';
  readonly result: ScanResult;
}

export interface UrlResultResponse {
  readonly kind: 'result';
  readonly result: ScanResult;
}

export interface UrlQueuedResponse {
  readonly kind: 'queued';
  readonly analysisId: string;
  readonly pollAfterSeconds: number;
}

export interface UploadQueuedResponse {
  readonly kind: 'queued';
  readonly analysisId: string;
  readonly pollAfterSeconds: number;
  readonly sha256: string;
}

export interface AnalysisPendingResponse {
  readonly kind: 'pending';
  readonly status: AnalysisStatus;
  readonly pollAfterSeconds: number;
}

export interface AnalysisCompletedResponse {
  readonly kind: 'completed';
  readonly result: ScanResult;
}
