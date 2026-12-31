import { createCredentialRefreshProvider } from "./createCredentialRefreshProvider";
export const createProfileKeyedRefreshProvider = (resolveProfile, source, options = {}) => {
    const lifecycles = new Map();
    const lifecycleFor = (profile) => {
        let lifecycle = lifecycles.get(profile);
        if (!lifecycle) {
            lifecycle = createCredentialRefreshProvider(source, options);
            lifecycles.set(profile, lifecycle);
        }
        return lifecycle;
    };
    const provider = (async (callOptions) => lifecycleFor(resolveProfile(callOptions))(callOptions));
    provider.invalidate = (rejectedIdentity) => {
        for (const lifecycle of lifecycles.values()) {
            lifecycle.invalidate(rejectedIdentity);
        }
    };
    provider.memoized = true;
    return provider;
};
