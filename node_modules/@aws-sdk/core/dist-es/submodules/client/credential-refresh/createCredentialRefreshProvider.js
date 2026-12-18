import { CredentialRefreshLifecycle } from "./CredentialRefreshLifecycle";
export const createCredentialRefreshProvider = (source, options = {}) => {
    const lifecycle = new CredentialRefreshLifecycle({ source, logger: options.logger });
    const provider = ((callOptions) => lifecycle.getCredentials(callOptions));
    provider.invalidate = (rejectedIdentity) => lifecycle.invalidate(rejectedIdentity);
    provider.memoized = true;
    return provider;
};
