/** Single home for every number and route that is shared across layers. */
import type { EngineCategory } from '@/types';

export const APP_NAME = 'Clearscan';

/** Only HTTPS URLs verified with a plain unauthenticated GET may go here. */
export const VERIFIED_EXTERNAL_URLS = {
  virusTotal: 'https://www.virustotal.com',
  // Plain unauthenticated GET returned 200 on 2026-12-02.
  upstash: 'https://upstash.com',
} as const;

export const LIMITS = {
  sha256HexLength: 64,
  md5HexLength: 32,
  sha1HexLength: 40,
  maxUrlLength: 2048,
  /** Sane cap for VirusTotal analysis IDs (documented IDs are far shorter). */
  maxAnalysisIdLength: 256,
  /** VirusTotal's inline upload endpoint accepts files up to 32 MB. */
  maxFileBytes: 32 * 1024 * 1024,
} as const;

/** Vercel serverless bodies cap at ~4.5 MB; all uploads go through our backend. */
export const UPLOAD_MAX_BYTES = 4 * 1024 * 1024;
/** Chunked browser hashing never loads a whole file into memory. */
export const HASH_CHUNK_BYTES = 4 * 1024 * 1024;
export const HASH_MAX_BYTES = 1024 * 1024 * 1024;
export const UPLOAD_BODY_OVERHEAD_BYTES = 64 * 1024;
export const UPLOAD_TIMEOUT_MS = 15_000;
export const UPLOAD_DEDUPE_TTL_SECONDS = 10 * 60;
export const FILE_NAME_MAX_LENGTH = 120;
/** Vercel Hobby allows at most 300s; 60s comfortably covers the upstream timeout. */
export const UPLOAD_ROUTE_MAX_DURATION_SECONDS = 60;

/** One upstream poll per analysis per this interval; the server enforces pacing. */
export const MIN_POLL_INTERVAL_SECONDS = 15;

export const CACHE_TTL_SECONDS = {
  fileReport: 60 * 60,
  urlReport: 60 * 60,
  /** Brief negative cache avoids repeated lookups for brand-new files. */
  notFound: 30,
  /** Pending polls are served from cache for exactly the poll interval. */
  analysisPending: MIN_POLL_INTERVAL_SECONDS,
  analysisResult: 60 * 60,
} as const;

export const RATE_LIMITS = {
  submit: { windowMs: 60_000, maxRequests: 3 },
  lookup: { windowMs: 60_000, maxRequests: 10 },
  poll: { windowMs: 60_000, maxRequests: 20 },
  upload: { windowMs: 60_000, maxRequests: 2 },
} as const;

/** Overall client-side deadline for one URL scan before showing a timeout error. */
export const MAX_SCAN_WAIT_SECONDS = 180;
export const DEFAULT_RETRY_AFTER_SECONDS = 15;

export const POLLING = {
  minIntervalSeconds: MIN_POLL_INTERVAL_SECONDS,
  maxAttempts: 15,
  backoffMultiplier: 1.5,
  maxIntervalSeconds: 60,
} as const;

export const API_ROUTES = {
  scanFile: '/api/files',
  scanUrl: '/api/urls',
  analysis: '/api/analysis',
  files: '/api/files',
} as const;

export const VT_API_BASE_URL = 'https://www.virustotal.com/api/v3';
export const VIRUSTOTAL_UPLOAD_URL = 'https://www.virustotal.com/gui/home/upload';
export const VT_REPORT_BASE_URL = 'https://www.virustotal.com/gui/file';
export const VT_URL_REPORT_BASE_URL = 'https://www.virustotal.com/gui/url';

/** Verdict thresholds — every verdict decision uses these named values. */
export const VERDICT = {
  maliciousThreshold: 3,
} as const;

/** Exhaustive by type: adding an engine category must be handled here. */
export const ENGINE_RESULT_LABELS: Record<EngineCategory, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  harmless: 'Clean',
  undetected: 'Not detected',
  timeout: 'Timed out',
  'confirmed-timeout': 'Timed out',
  failure: 'Failed',
  'type-unsupported': 'Not supported',
};

/** Raw engine text that repeats the normalized label and is not worth showing. */
export const REDUNDANT_ENGINE_RESULTS = ['clean', 'unrated', 'suspicious', 'malicious'] as const;

export const API_ERROR_CODES = [
  'invalid_input',
  'invalid_url',
  'file_too_large',
  'consent_required',
  'rate_limited',
  'provider_quota_exceeded',
  'provider_unavailable',
  'not_found',
  'internal_error',
  'provider_error',
  'service_unavailable',
] as const;

export const ENGINE_CATEGORIES = [
  'malicious',
  'suspicious',
  'undetected',
  'harmless',
  'timeout',
  'confirmed-timeout',
  'failure',
  'type-unsupported',
] as const;

/**
 * The free key is shared by all visitors, so we stay slightly under VT's
 * published ~4/min and ~500/day limits.
 */
export const VT_QUOTA = {
  minuteWindowMs: 60_000,
  dayWindowMs: 24 * 60 * 60 * 1000,
  requestsPerMinute: 3,
  requestsPerDay: 450,
  keys: {
    minute: 'vt:global:minute',
    day: 'vt:global:day',
  },
} as const;

export const VT_REQUEST_TIMEOUT_MS = 8_000;
/** After an upstream 429/quota error, block all outbound calls for this long. */
export const VT_UPSTREAM_COOLDOWN_SECONDS = 60;

/** Longest-lived record we keep; derived so new TTLs raise it automatically. */
export const MAX_RETENTION_SECONDS = Math.max(
  ...Object.values(CACHE_TTL_SECONDS),
  UPLOAD_DEDUPE_TTL_SECONDS,
  VT_UPSTREAM_COOLDOWN_SECONDS,
);

export const CACHE_MAX_ENTRIES = 500;
export const RATE_LIMIT_MAX_KEYS = 10_000;

/** Redis (Upstash REST) limits. All are server-only. */
export const REDIS_TIMEOUT_MS = 800;
export const CACHE_MAX_VALUE_BYTES = 256 * 1024;
export const REDIS_FAILURE_THRESHOLD = 3;
export const REDIS_BREAKER_OPEN_SECONDS = 30;
