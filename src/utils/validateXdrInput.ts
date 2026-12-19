import { ErrorCode } from "../constants";

export interface XdrValidationResult {
  valid: boolean;
  error?: string;
  code?: ErrorCode;
}

export interface ValidateXdrOptions {
  /**
   * When false, the v0 envelope type check is skipped.
   * Pass `false` for non-transaction XDR types (ledger_key, operation,
   * auth_entry) whose first four bytes are legitimately 0x00000000.
   * Defaults to `true`.
   */
  checkEnvelopeVersion?: boolean;
}

const BASE64_RE = /^[A-Za-z0-9+/]+=*$/;
const MAX_XDR_BYTES = 100 * 1024;
// Base64 overhead: every 3 raw bytes become 4 base64 chars, plus up to 2
// padding chars. The safe upper bound on the encoded string length is:
//   ceil(MAX_XDR_BYTES * 4 / 3) + 4   (rounded up to the next multiple of 4)
const MAX_BASE64_LENGTH = Math.ceil((MAX_XDR_BYTES * 4) / 3) + 4;

export function validateXdrInput(
  xdr: unknown,
  options: ValidateXdrOptions = {},
): XdrValidationResult {
  const { checkEnvelopeVersion = true } = options;

  if (!xdr || typeof xdr !== "string") {
    return {
      valid: false,
      error: "Missing required field: xdr",
      code: ErrorCode.MISSING_XDR,
    };
  }
  if (!BASE64_RE.test(xdr)) {
    return {
      valid: false,
      error: "Invalid XDR: must be valid base64",
      code: ErrorCode.INVALID_XDR,
    };
  }

  // Check encoded length before decoding to avoid allocating a large buffer
  if (xdr.length > MAX_BASE64_LENGTH) {
    return {
      valid: false,
      error: "XDR too large: maximum 100kb",
      code: ErrorCode.INVALID_XDR,
    };
  }

  // Decode once and reuse the buffer for all subsequent checks
  let decodedBytes: Buffer;
  try {
    decodedBytes = Buffer.from(xdr, "base64");
  } catch {
    return {
      valid: false,
      error: "Invalid XDR: could not decode base64",
      code: ErrorCode.INVALID_XDR,
    };
  }

  if (decodedBytes.length > MAX_XDR_BYTES) {
    return {
      valid: false,
      error: "XDR too large: maximum 100kb",
      code: ErrorCode.INVALID_XDR,
    };
  }

  // Envelope version check — only relevant for TransactionEnvelope XDR.
  // LedgerKey (ACCOUNT=0), Operation (no source account=0), and
  // SorobanAuthorizationEntry (SOROBAN_CREDENTIALS_SOURCE_ACCOUNT=0) all
  // start with 0x00000000, so the check must be skipped for those types.
  if (checkEnvelopeVersion) {
    if (decodedBytes.length < 4) {
      return {
        valid: false,
        error: "Invalid XDR: payload too short",
        code: ErrorCode.INVALID_XDR,
      };
    }
    const envelopeType = decodedBytes.readInt32BE(0);
    if (envelopeType === 0) {
      return {
        valid: false,
        error: "Unsupported envelope type: TransactionEnvelopeV0",
        code: ErrorCode.UNSUPPORTED_ENVELOPE_TYPE,
      };
    }
  }

  return { valid: true };
}
