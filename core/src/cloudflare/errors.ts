import { readField } from "./upstream-json.ts";

/** Provider response text is never an error diagnostic. Only a bounded list
 * of integer Cloudflare codes and the HTTP status may leave this boundary. */
export class CloudflareUpstreamError extends Error {
  readonly status: number | undefined;
  readonly errorCodes: number[];

  constructor(message: string, status?: number, body?: unknown) {
    super(message);
    this.status = status;
    const errors = readField(body, "errors");
    this.errorCodes = [];
    if (Array.isArray(errors)) {
      for (const error of errors) {
        const code = readField(error, "code");
        if (typeof code === "number" && Number.isSafeInteger(code)) {
          this.errorCodes.push(code);
          if (this.errorCodes.length === 10) break;
        }
      }
    }
  }
}
