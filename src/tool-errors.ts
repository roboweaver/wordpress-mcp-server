import { WPApiError } from "./wp-client.js";

export interface ToolErrorResult {
  [key: string]: unknown;
  content: Array<{ type: "text"; text: string }>;
  isError: true;
}

/**
 * The one place that turns a failed WordPress call into a tool reply. Always isError: true. Permission refusals
 * (401/403, or a list WordPress emptied for this token) say so and name the likely cause. The text carries only
 * the sanitized message, status and error code from WPApiError, never URLs, headers or response bodies.
 * Login-required errors keep their own message (the login or auto-login instructions).
 */
export function toolError(prefix: string, error: unknown): ToolErrorResult {
  let text: string;
  if (error instanceof WPApiError && error.isPermissionDenied) {
    const detail = [error.status && error.status !== 200 ? `status ${error.status}` : null, error.code].filter(Boolean).join(", ");
    const hint =
      error.endpoint === "users" && (error.hidden || (error.status === 403 && error.code === "rest_forbidden_context"))
        ? "Listing users with context=edit needs the opt-in `users` scope (add it to WP_OAUTH_SCOPE and log in again) and a WordPress role that allows it."
        : "The logged-in WordPress user or the granted OAuth scope does not allow this action.";
    text = `${prefix}: ${error.status === 401 ? "not authorized" : "permission denied"}${detail ? ` (${detail})` : ""}. ${error.message} ${hint}`;
  } else {
    text = `${prefix}: ${error instanceof Error ? error.message : String(error)}`;
  }
  return { content: [{ type: "text", text }], isError: true };
}
