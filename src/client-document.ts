import type { WPConfig } from "./config.js";
import { defaultGet, type HttpGet } from "./discovery.js";
import { redirectUri } from "./oauth.js";
import { validateTarget } from "./security.js";
const CLIENT_DOCUMENT_TIMEOUT_MS = 8000;
const CLIENT_DOCUMENT_MAX_BYTES = 256 * 1024;
export class ClientDocumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ClientDocumentError";
  }
}
/**
 * Called at login time only, right before the browser opens: fetches the client document at WP_OAUTH_CLIENT_ID and
 * fails early when its redirect_uris does not list the loopback redirect URI for WP_OAUTH_REDIRECT_PORT. Without this
 * check a changed port fails later, at the IndieAuth approval page, with an error that does not name the cause.
 *
 * Fails only on a definite mismatch (the document parsed and lists redirect_uris without our URI). A client ID the URL
 * safety rules do not allow this server to fetch (for example a container-internal host name that IndieAuth reaches
 * from inside Docker) is never fetched; the check is skipped with a log line. A document that cannot be fetched or
 * understood (network error, non-200, not JSON, no redirect_uris list) is likewise logged and the login continues: IndieAuth fetches the same document and
 * refuses a redirect URI it does not list, so a transient failure here must not block a login that would succeed.
 * One fetch per call; messages and log lines carry no URL, body or token.
 */
export async function checkClientDocument(
  config: WPConfig,
  opts: { http?: HttpGet; log?: (line: string) => void } = {}
): Promise<void> {
  const clientId = config.oauthClientId;
  if (!clientId) return;
  const log = opts.log ?? (() => undefined);
  try {
    await validateTarget(clientId, config);
  } catch {
    log("Client document check skipped: the client ID is not reachable under the URL safety rules. Continuing; WordPress will check it at approval.");
    return;
  }
  let status: number;
  let data: unknown;
  try {
    const res = await (opts.http ?? defaultGet)({
      method: "GET",
      url: clientId,
      headers: { Accept: "application/json" },
      maxRedirects: 0,
      timeout: CLIENT_DOCUMENT_TIMEOUT_MS,
      maxContentLength: CLIENT_DOCUMENT_MAX_BYTES,
      validateStatus: () => true,
    });
    status = res.status;
    data = res.data;
  } catch {
    log("Client document check skipped: the client document could not be fetched. Continuing; WordPress will check it at approval.");
    return;
  }
  if (typeof data === "string") {
    try {
      data = JSON.parse(data);
    } catch {
      data = undefined;
    }
  }
  const uris = status === 200 && data && typeof data === "object" ? (data as { redirect_uris?: unknown }).redirect_uris : undefined;
  if (!Array.isArray(uris)) {
    log(`Client document check skipped: no redirect_uris list could be read (status ${status}). Continuing; WordPress will check it at approval.`);
    return;
  }
  if (!uris.includes(redirectUri(config))) {
    throw new ClientDocumentError(
      `The client document at WP_OAUTH_CLIENT_ID does not list the redirect URI for WP_OAUTH_REDIRECT_PORT (127.0.0.1 port ${config.oauthRedirectPort}, path /callback), so WordPress would refuse the login. ` +
        "Set WP_OAUTH_REDIRECT_PORT to a port the document lists, or update the client document."
    );
  }
}
