/**
 * Mandatory refresh window.
 * @internal
 */
export declare const MANDATORY_REFRESH_WINDOW = 60000;
/**
 * Lower bound of the jittered backoff applied after a failed refresh.
 * @internal
 */
export declare const REFRESH_BACKOFF_MIN = 60000;
/**
 * Largest upper bound of the backoff, reached once half the remaining lifetime exceeds it.
 * @internal
 */
export declare const REFRESH_BACKOFF_MAX = 600000;
/**
 * Smallest upper bound of the backoff, so retries near or past expiration stay jittered.
 * @internal
 */
export declare const REFRESH_BACKOFF_MIN_UPPER_BOUND = 90000;
/**
 * Lower bound of the short-lived cache applied to an unrecoverable error.
 * @internal
 */
export declare const UNRECOVERABLE_ERROR_CACHE_MIN = 1000;
/**
 * Upper bound of the short-lived cache applied to an unrecoverable error.
 * @internal
 */
export declare const UNRECOVERABLE_ERROR_CACHE_MAX = 5000;
/**
 * Upper bound of the backoff: half the remaining lifetime, kept between 90 seconds and 10 minutes.
 * @internal
 *
 * @param remainingMs - remaining lifetime of the cached credentials. Negative once expired,
 * `Infinity` when they have no expiration.
 */
export declare const refreshBackoffUpperBoundMs: (remainingMs: number) => number;
/**
 * Jittered wait before retrying a failed refresh, from 1 minute up to the upper bound above.
 * Credentials close to expiring are retried sooner.
 * @internal
 *
 * @param remainingMs - remaining lifetime of the cached credentials.
 */
export declare const refreshBackoffMs: (remainingMs: number) => number;
/**
 * Jittered 1 to 5 second window for re-raising a cached unrecoverable error.
 * @internal
 */
export declare const unrecoverableErrorCacheMs: () => number;
/**
 * Selects the effective advisory refresh window based on credential lifetime.
 * @internal
 *
 * @param lifetimeMs - credential lifetime when the credentials were obtained.
 */
export declare const selectAdvisoryWindowMs: (lifetimeMs: number) => number;
