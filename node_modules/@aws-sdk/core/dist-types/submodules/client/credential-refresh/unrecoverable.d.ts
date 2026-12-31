/**
 * Key of the unrecoverable marker. `Symbol.for` returns the same symbol in every copy of this
 * package, so an error marked by one copy is recognized by another.
 * @internal
 */
export declare const UNRECOVERABLE: unique symbol;
/**
 * An error with `[UNRECOVERABLE]: true` can't succeed on retry without external action, for example
 * by running `aws sso login`. The refresh lifecycle throws it right away instead of applying a backoff.
 *
 * @internal
 */
export interface RefreshUnrecoverableError {
    [UNRECOVERABLE]?: boolean;
}
/**
 * STS error codes that cannot succeed without external action.
 * @internal
 */
export declare const UNRECOVERABLE_STS_ERROR_CODES: string[];
/**
 * Marks `error` so the credential cache raises it to the caller straight away, instead of keeping
 * the cached credentials and backing off. Use it only when retrying cannot succeed without
 * external action, e.g. running `aws sso login`. Returns `error`, so callers can `throw mark(e)`.
 * @internal
 */
export declare const markUnrecoverable: <E>(error: E) => E;
/**
 * True if the error was marked by {@link markUnrecoverable}.
 * @internal
 */
export declare const isUnrecoverable: (error: unknown) => error is RefreshUnrecoverableError;
/**
 * Marks `error` when its STS error `Code` is in `UNRECOVERABLE_STS_ERROR_CODES`.
 * @internal
 */
export declare const markUnrecoverableStsError: <E>(error: E) => E;
