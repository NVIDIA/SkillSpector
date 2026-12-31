export const CREDENTIAL_REQUEST_TIMEOUT = 60_000;
export const getCredentialRequestOptions = () => typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
    ? { abortSignal: AbortSignal.timeout(CREDENTIAL_REQUEST_TIMEOUT) }
    : undefined;
