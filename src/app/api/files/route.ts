import { UPLOAD_BODY_OVERHEAD_BYTES, UPLOAD_MAX_BYTES } from '@/lib/constants';
import { getConfiguredServerInfrastructure } from '@/server/container';
import { badRequest, limitRequest, noStoreJson, toErrorResponse } from '../_shared/respond';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
// Next requires a literal here; tests assert it matches the shared constant.
export const maxDuration = 60;

export async function POST(request: Request): Promise<Response> {
  try {
    const infrastructure = getConfiguredServerInfrastructure();
    const limited = await limitRequest(
      infrastructure.ipLimiters.upload,
      request,
      infrastructure.trustProxy,
      infrastructure.clientIdentity,
    );
    if (limited) {
      return limited;
    }

    const contentType = request.headers.get('content-type') ?? '';
    if (!contentType.toLowerCase().startsWith('multipart/form-data')) {
      return noStoreJson(
        { error: { code: 'invalid_input', message: 'Expected a multipart upload.' } },
        415,
      );
    }

    const declared = request.headers.get('content-length')?.trim() ?? '';
    if (!/^\d+$/.test(declared)) {
      return noStoreJson(
        { error: { code: 'invalid_input', message: 'A Content-Length header is required.' } },
        411,
      );
    }
    if (Number(declared) > UPLOAD_MAX_BYTES + UPLOAD_BODY_OVERHEAD_BYTES) {
      return noStoreJson(
        {
          error: {
            code: 'file_too_large',
            message: 'This file is too large to upload here. The limit is 4 MB.',
          },
        },
        413,
      );
    }

    let form: FormData;
    try {
      form = await request.formData();
    } catch {
      return badRequest('Malformed upload.');
    }

    const consent = form.getAll('consent');
    if (consent.length !== 1 || consent[0] !== 'true') {
      return noStoreJson(
        {
          error: {
            code: 'consent_required',
            message: 'Confirm that you want to upload this file to VirusTotal.',
          },
        },
        400,
      );
    }

    const keys = [...form.keys()];
    if (
      keys.length !== 2 ||
      form.getAll('file').length !== 1 ||
      keys.some((key) => key !== 'file' && key !== 'consent')
    ) {
      return badRequest('Exactly one file field and one consent field are required.');
    }
    const entry = form.get('file');
    if (!(entry instanceof File)) {
      return badRequest('Exactly one file field is required.');
    }
    if (entry.size === 0) {
      return badRequest('The file is empty.');
    }
    if (entry.size > UPLOAD_MAX_BYTES) {
      return noStoreJson(
        {
          error: {
            code: 'file_too_large',
            message: 'This file is too large to upload here. The limit is 4 MB.',
          },
        },
        413,
      );
    }

    const outcome = await infrastructure.scanService.submitFile(
      entry.name,
      new Uint8Array(await entry.arrayBuffer()),
    );
    return noStoreJson({
      kind: 'queued',
      analysisId: outcome.analysisId,
      pollAfterSeconds: outcome.pollAfterSeconds,
      sha256: outcome.sha256,
    });
  } catch (error: unknown) {
    return toErrorResponse(error, 'POST /api/files');
  }
}
