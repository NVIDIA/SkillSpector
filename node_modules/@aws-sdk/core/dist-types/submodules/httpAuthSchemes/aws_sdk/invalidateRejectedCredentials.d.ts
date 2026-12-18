import type { HttpRequest as IHttpRequest, ResponseMetadata } from "@smithy/types";
/**
 * Reads the access key ID from a SigV4 or SigV4a `Authorization` header.
 *
 * @internal
 */
export declare const getSigningAccessKeyId: (request: IHttpRequest) => string | undefined;
/**
 * True if the service models this error.
 *
 * A modeled error is an instance of its own generated class, which has a static `shapeId` from the
 * service model.
 *
 * @internal
 */
export declare const isModeledError: (error: unknown) => boolean;
/**
 * On an unmodeled expired-token error, marks the signing credentials for refresh and sets
 * `$metadata.credentialsInvalidated`, so the retry strategy retries and the retry signs with new credentials.
 *
 * Skipped if the provider has no `invalidate` or the signing access key is unknown.
 *
 * @internal
 */
export declare const invalidateRejectedCredentials: (error: {
    name?: string;
    $metadata?: ResponseMetadata & {
        credentialsInvalidated?: true;
    };
}, credentials: unknown, signingAccessKeyId: string | undefined) => void;
