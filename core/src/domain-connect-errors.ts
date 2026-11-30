/** The only upstream error strings allowed into Domain Connect attempts/failure
 * webhooks and shared provider-callback telemetry. This OAuth authorization-error
 * vocabulary is also consumed by UI's URL scrub through this dependency-free
 * subpath (never the core barrel). Descriptions and unknown codes are discarded. */
export const DOMAIN_CONNECT_ERROR_CODES = [
  "access_denied",
  "invalid_request",
  "unauthorized_client",
  "unsupported_response_type",
  "invalid_scope",
  "server_error",
  "temporarily_unavailable",
  "provider_error",
] as const;

export type DomainConnectErrorCode = (typeof DOMAIN_CONNECT_ERROR_CODES)[number];

export function domainConnectErrorCode(value: unknown): DomainConnectErrorCode {
  return DOMAIN_CONNECT_ERROR_CODES.find((code) => code === value) ?? "provider_error";
}

// Preserve retryability without retaining an upstream exception/cause/message.
const TRANSIENT_NETWORK_CODES = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "EPIPE",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENETDOWN",
  "EAI_AGAIN",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT",
  "UND_ERR_SOCKET",
]);

export function domainConnectNetworkCode(error: unknown, depth = 0): string | undefined {
  if (depth > 4 || typeof error !== "object" || error === null) return undefined;
  const code = "code" in error ? error.code : undefined;
  if (typeof code === "string" && TRANSIENT_NETWORK_CODES.has(code)) return code;
  return domainConnectNetworkCode("cause" in error ? error.cause : undefined, depth + 1);
}
