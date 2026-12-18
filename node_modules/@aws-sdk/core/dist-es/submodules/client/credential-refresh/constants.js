export const MANDATORY_REFRESH_WINDOW = 60_000;
export const REFRESH_BACKOFF_MIN = 60_000;
export const REFRESH_BACKOFF_MAX = 600_000;
export const REFRESH_BACKOFF_MIN_UPPER_BOUND = 90_000;
export const UNRECOVERABLE_ERROR_CACHE_MIN = 1_000;
export const UNRECOVERABLE_ERROR_CACHE_MAX = 5_000;
export const refreshBackoffUpperBoundMs = (remainingMs) => Math.max(REFRESH_BACKOFF_MIN_UPPER_BOUND, Math.min(Math.max(remainingMs, 0) / 2, REFRESH_BACKOFF_MAX));
export const refreshBackoffMs = (remainingMs) => REFRESH_BACKOFF_MIN + Math.floor(Math.random() * (refreshBackoffUpperBoundMs(remainingMs) - REFRESH_BACKOFF_MIN));
export const unrecoverableErrorCacheMs = () => UNRECOVERABLE_ERROR_CACHE_MIN +
    Math.floor(Math.random() * (UNRECOVERABLE_ERROR_CACHE_MAX - UNRECOVERABLE_ERROR_CACHE_MIN));
export const selectAdvisoryWindowMs = (lifetimeMs) => {
    if (lifetimeMs <= 20 * 60_000) {
        return 5 * 60_000;
    }
    if (lifetimeMs < 90 * 60_000) {
        return 15 * 60_000;
    }
    return 60 * 60_000;
};
