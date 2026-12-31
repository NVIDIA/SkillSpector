export const classifyCredentialCacheState = (credentials, nowMs, windows) => {
    if (!credentials) {
        return "none";
    }
    const expiresAtMs = credentials.expiration?.getTime?.();
    if (expiresAtMs !== undefined) {
        const remainingMs = expiresAtMs - nowMs;
        if (remainingMs <= 0) {
            return "expired";
        }
        if (remainingMs < windows.mandatoryWindow) {
            return "mandatory";
        }
        if (remainingMs < windows.advisoryWindow) {
            return "advisory";
        }
    }
    return "valid";
};
