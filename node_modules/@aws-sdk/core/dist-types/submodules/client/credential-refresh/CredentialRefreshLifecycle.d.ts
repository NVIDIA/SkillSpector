import type { RuntimeConfigIdentityProvider } from "@aws-sdk/types";
import type { AwsCredentialIdentity } from "@smithy/types";
import type { CredentialRefreshCallOptions, CredentialRefreshProviderOptions } from "./types";
/**
 * State and logic of credential refresh lifecycle.
 *
 * @internal
 */
export declare class CredentialRefreshLifecycle<Identity extends AwsCredentialIdentity> {
    private cached;
    private obtainedWithoutExpiration;
    private effectiveAdvisoryWindowMs;
    private nextRefreshAllowedAt;
    private cachedError;
    private cachedErrorExpiresAt;
    private initialFetch;
    private readonly refreshLock;
    private generation;
    private readonly rejectedAccessKeyIds;
    private lastRefreshFailedUnrecoverably;
    private readonly source;
    private readonly logger;
    constructor({ source, logger, }: CredentialRefreshProviderOptions & {
        source: RuntimeConfigIdentityProvider<Identity>;
    });
    /**
     * Returns credentials for a provider call. Uses the cached credentials, refreshes them, or fetches the first set,
     * depending on how close they are to expiry.
     */
    getCredentials(options?: CredentialRefreshCallOptions): Promise<Identity>;
    /**
     * Called when a service rejects credentials. If they're still the cached ones, marks them expired so the next
     * call refreshes, or, while a refresh is running, records the key so that refresh checks it.
     */
    invalidate(rejectedIdentity: Pick<AwsCredentialIdentity, "accessKeyId">): void;
    private isStaticCredentials;
    private currentState;
    private refreshNeeded;
    private mandatoryRefreshNeeded;
    private refreshRateLimited;
    private unrecoverableErrorCached;
    private refreshUnlessInFlight;
    private storeCredentials;
    private warnRefreshFailed;
    private toSourceOptions;
    private enterRefreshBackoff;
    private cacheUnrecoverableError;
    /**
     * Calls the credential source once and updates the cache from the result. Must hold the refresh lock.
     * New credentials are stored. An unrecoverable error is cached and thrown. Any other failure, including
     * credentials that are already expired, have no expiration, or that a service rejected, starts the backoff
     * and returns the cached credentials, or throws if nothing is cached yet.
     *
     * @param options - caller options forwarded to the source.
     * @param hasCachedFallback - whether cached credentials exist to fall back on (false only on the initial fetch).
     */
    private callSourceAndApply;
    private fetchInitialCredentials;
    /**
     * Runs once the caller holds the refresh lock, for every refresh path.
     * The caller ahead may have refreshed, cached an unrecoverable error, or started the backoff while
     * this caller waited. Each check below handles one of those before the source is called.
     */
    private refreshUnderLock;
}
