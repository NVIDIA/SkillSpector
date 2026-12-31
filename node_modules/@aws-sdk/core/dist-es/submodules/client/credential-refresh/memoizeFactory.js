export const memoizeFactory = (factory) => {
    let resolved;
    let resolving;
    const provider = async (options) => {
        if (!resolved) {
            const attempt = (resolving ??= factory());
            try {
                resolved = await attempt;
            }
            finally {
                if (resolving === attempt) {
                    resolving = undefined;
                }
            }
        }
        return resolved(options);
    };
    provider.memoized = true;
    Object.defineProperty(provider, "invalidate", {
        get: () => resolved?.invalidate?.bind(resolved),
    });
    return provider;
};
