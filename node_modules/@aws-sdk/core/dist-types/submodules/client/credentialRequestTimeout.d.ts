/**
 * How long a credential source request can wait for a response, in milliseconds.
 *
 * @internal
 */
export declare const CREDENTIAL_REQUEST_TIMEOUT = 60000;
/**
 * Options for sending a credential source request that fail it after 60 seconds, for a request handler
 * that may be the caller client's, which by default doesn't time out a request the service accepts but
 * never responds to. Returns undefined where AbortSignal.timeout isn't available.
 *
 * @internal
 */
export declare const getCredentialRequestOptions: () => {
    abortSignal: AbortSignal;
} | undefined;
