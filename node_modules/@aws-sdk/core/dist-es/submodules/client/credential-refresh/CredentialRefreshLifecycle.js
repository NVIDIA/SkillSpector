import { CredentialsProviderError } from "@smithy/core/config";
import { classifyCredentialCacheState } from "./classifyCredentialCacheState";
import { MANDATORY_REFRESH_WINDOW, REFRESH_BACKOFF_MIN_UPPER_BOUND, unrecoverableErrorCacheMs, refreshBackoffMs, selectAdvisoryWindowMs, } from "./constants";
import { Mutex } from "./Mutex";
import { isUnrecoverable } from "./unrecoverable";
export class CredentialRefreshLifecycle {
    cached;
    obtainedWithoutExpiration = false;
    effectiveAdvisoryWindowMs;
    nextRefreshAllowedAt;
    cachedError;
    cachedErrorExpiresAt;
    initialFetch;
    refreshLock = new Mutex();
    generation = 0;
    rejectedAccessKeyIds = new Set();
    lastRefreshFailedUnrecoverably = false;
    source;
    logger;
    constructor({ source, logger, }) {
        this.source = source;
        this.logger = logger;
    }
    async getCredentials(options) {
        const callerRejectedAccessKeyId = options?.rejectedAccessKeyId;
        if (callerRejectedAccessKeyId !== undefined) {
            this.invalidate({ accessKeyId: callerRejectedAccessKeyId });
        }
        if (this.cached === undefined) {
            return this.fetchInitialCredentials(options);
        }
        if (options?.forceRefresh) {
            const observedGeneration = this.generation;
            return this.refreshLock.runExclusive(() => this.refreshUnderLock(options, () => this.generation === observedGeneration));
        }
        if (this.isStaticCredentials()) {
            return this.cached;
        }
        if (!this.refreshNeeded()) {
            return this.cached;
        }
        if (this.refreshRateLimited()) {
            return this.cached;
        }
        if (!this.mandatoryRefreshNeeded()) {
            const refresh = () => this.refreshUnderLock(options, () => this.refreshNeeded());
            if (this.lastRefreshFailedUnrecoverably) {
                return this.refreshUnlessInFlight(refresh, () => this.cached);
            }
            if (!this.refreshLock.isLocked) {
                this.refreshLock.runExclusive(refresh).catch(() => { });
            }
            return this.cached;
        }
        return this.refreshLock.runExclusive(() => this.refreshUnderLock(options, () => this.mandatoryRefreshNeeded()));
    }
    invalidate(rejectedIdentity) {
        if (this.cached === undefined) {
            return;
        }
        if (this.cached.accessKeyId !== rejectedIdentity.accessKeyId) {
            return;
        }
        this.rejectedAccessKeyIds.add(this.cached.accessKeyId);
        if (this.refreshLock.isLocked) {
            return;
        }
        const now = Date.now();
        this.cached = { ...this.cached, expiration: new Date(now) };
        if (this.nextRefreshAllowedAt !== undefined && this.nextRefreshAllowedAt > now + REFRESH_BACKOFF_MIN_UPPER_BOUND) {
            this.nextRefreshAllowedAt = now + refreshBackoffMs(0);
        }
    }
    isStaticCredentials() {
        return this.cached !== undefined && this.cached.expiration?.getTime?.() === undefined;
    }
    currentState() {
        return classifyCredentialCacheState(this.cached, Date.now(), {
            advisoryWindow: this.effectiveAdvisoryWindowMs,
            mandatoryWindow: MANDATORY_REFRESH_WINDOW,
        });
    }
    refreshNeeded() {
        const state = this.currentState();
        return state === "advisory" || state === "mandatory" || state === "expired";
    }
    mandatoryRefreshNeeded() {
        const state = this.currentState();
        return state === "mandatory" || state === "expired";
    }
    refreshRateLimited() {
        return this.nextRefreshAllowedAt !== undefined && Date.now() < this.nextRefreshAllowedAt;
    }
    unrecoverableErrorCached() {
        return this.cachedError !== undefined && Date.now() < this.cachedErrorExpiresAt;
    }
    async refreshUnlessInFlight(refresh, useCached) {
        if (this.refreshLock.isLocked) {
            return useCached();
        }
        return this.refreshLock.runExclusive(refresh);
    }
    storeCredentials(credentials) {
        this.cached = credentials;
        this.rejectedAccessKeyIds.clear();
        this.generation++;
        const expiresAtMs = credentials.expiration?.getTime?.();
        this.obtainedWithoutExpiration = expiresAtMs === undefined;
        this.effectiveAdvisoryWindowMs =
            expiresAtMs === undefined ? undefined : selectAdvisoryWindowMs(expiresAtMs - Date.now());
        this.nextRefreshAllowedAt = undefined;
        this.cachedError = undefined;
        this.cachedErrorExpiresAt = undefined;
        this.lastRefreshFailedUnrecoverably = false;
    }
    warnRefreshFailed(message) {
        const logger = this.logger;
        const useConsole = !logger || logger.constructor?.name === "NoOpLogger";
        (useConsole ? console : logger).warn?.(message);
    }
    toSourceOptions(options) {
        let sourceOptions = options;
        const cachedAccessKeyId = this.cached?.accessKeyId;
        if (cachedAccessKeyId !== undefined && this.rejectedAccessKeyIds.has(cachedAccessKeyId)) {
            sourceOptions = { ...sourceOptions, rejectedAccessKeyId: cachedAccessKeyId };
        }
        const expiresAtMs = this.cached?.expiration?.getTime?.();
        if (this.cached !== undefined && (expiresAtMs === undefined || expiresAtMs > Date.now())) {
            sourceOptions = { ...sourceOptions, cachedCredentialsValid: true };
        }
        return sourceOptions;
    }
    enterRefreshBackoff(reason) {
        const expiresAtMs = this.cached?.expiration?.getTime?.();
        const remainingMs = expiresAtMs === undefined ? Infinity : expiresAtMs - Date.now();
        const backoffMs = refreshBackoffMs(remainingMs);
        this.nextRefreshAllowedAt = Date.now() + backoffMs;
        this.lastRefreshFailedUnrecoverably = false;
        this.warnRefreshFailed(`Credential refresh failed: ${reason}. The SDK will continue using cached credentials. ` +
            `A refresh of these credentials will be attempted again after ${Math.round(backoffMs / 1000)} seconds.`);
    }
    cacheUnrecoverableError(error) {
        this.cachedError = error;
        this.cachedErrorExpiresAt = Date.now() + unrecoverableErrorCacheMs();
        this.lastRefreshFailedUnrecoverably = true;
    }
    async callSourceAndApply(options, hasCachedFallback) {
        let fresh;
        let failure;
        let reason = "the credential source did not return credentials";
        try {
            fresh = await this.source(this.toSourceOptions(options));
        }
        catch (error) {
            failure = error;
            reason = error?.message ?? String(error);
        }
        const freshExpiresAtMs = fresh?.expiration?.getTime?.();
        if (hasCachedFallback && freshExpiresAtMs !== undefined && freshExpiresAtMs <= Date.now()) {
            reason = "the credential source returned credentials that have already expired";
            fresh = undefined;
        }
        if (hasCachedFallback && fresh !== undefined && freshExpiresAtMs === undefined && !this.obtainedWithoutExpiration) {
            reason = "the credential source returned credentials without an expiration";
            fresh = undefined;
        }
        if (hasCachedFallback && fresh !== undefined && this.rejectedAccessKeyIds.has(fresh.accessKeyId)) {
            reason = "the credential source returned the credentials the service rejected";
            fresh = undefined;
        }
        if (fresh !== undefined) {
            this.storeCredentials(fresh);
            return fresh;
        }
        if (failure !== undefined && isUnrecoverable(failure)) {
            this.cacheUnrecoverableError(failure);
            throw failure;
        }
        if (!hasCachedFallback) {
            throw (failure ??
                new CredentialsProviderError("The credential source did not return credentials.", {
                    tryNextLink: false,
                    logger: this.logger,
                }));
        }
        const cachedExpiresAtMs = this.cached.expiration?.getTime?.();
        if (this.rejectedAccessKeyIds.has(this.cached.accessKeyId) &&
            (cachedExpiresAtMs === undefined || cachedExpiresAtMs > Date.now())) {
            this.cached = { ...this.cached, expiration: new Date(Date.now()) };
        }
        this.enterRefreshBackoff(reason);
        return this.cached;
    }
    fetchInitialCredentials(options) {
        this.initialFetch ??= this.refreshLock
            .runExclusive(async () => {
            if (this.cached !== undefined) {
                return this.cached;
            }
            if (this.unrecoverableErrorCached()) {
                throw this.cachedError;
            }
            return this.callSourceAndApply(options, false);
        })
            .finally(() => {
            this.initialFetch = undefined;
        });
        return this.initialFetch;
    }
    async refreshUnderLock(options, stillNeeded) {
        if (!stillNeeded()) {
            return this.cached;
        }
        if (this.unrecoverableErrorCached()) {
            throw this.cachedError;
        }
        if (this.refreshRateLimited()) {
            return this.cached;
        }
        return this.callSourceAndApply(options, true);
    }
}
