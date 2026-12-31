import { createCredentialRefreshProvider } from "@aws-sdk/core/client";
import { doesIdentityRequireRefresh, isIdentityExpired, memoizeIdentityProvider } from "@smithy/core";
import { getProfileName, parseKnownFiles } from "@smithy/core/config";
import { CREDENTIAL_REFRESH_SOURCES, getProfileCredentialSource, resolveProfileDataForSource, } from "./resolveProfileData";
export const fromIni = (init = {}) => {
    const selectedProviders = new Map();
    const initializing = new Map();
    const createSelectedProvider = async (profileName, providedProfiles) => {
        const initialProfiles = providedProfiles ?? (await parseKnownFiles(init));
        const sourceType = getProfileCredentialSource(initialProfiles[profileName], profileName, init.logger);
        let firstProfiles = initialProfiles;
        let selected;
        const source = async ({ callerClientConfig, rejectedAccessKeyId, cachedCredentialsValid, } = {}) => {
            init.logger?.debug("@aws-sdk/credential-provider-ini - fromIni");
            const profiles = firstProfiles ?? (await parseKnownFiles(init));
            firstProfiles = undefined;
            const currentType = getProfileCredentialSource(profiles[profileName], profileName, init.logger);
            if (currentType !== sourceType && currentType !== "unknown") {
                const credentials = await resolveProfileDataForSource(currentType, profileName, profiles, init, callerClientConfig);
                if (selectedProviders.get(profileName) === selected) {
                    selectedProviders.delete(profileName);
                }
                return credentials;
            }
            return resolveProfileDataForSource(sourceType, profileName, profiles, init, callerClientConfig, rejectedAccessKeyId, cachedCredentialsValid);
        };
        selected = CREDENTIAL_REFRESH_SOURCES.has(sourceType)
            ? createCredentialRefreshProvider(source, { logger: init.logger })
            : memoizeIdentityProvider(source, isIdentityExpired, doesIdentityRequireRefresh);
        return Object.assign(selected, { sourceType });
    };
    const getSelectedProvider = async (profileName) => {
        const selected = selectedProviders.get(profileName);
        if (selected) {
            return selected;
        }
        let pending = initializing.get(profileName);
        if (!pending) {
            pending = createSelectedProvider(profileName).then((created) => {
                if (created.sourceType !== "unknown") {
                    selectedProviders.set(profileName, created);
                }
                return created;
            });
            initializing.set(profileName, pending);
        }
        try {
            return await pending;
        }
        finally {
            if (initializing.get(profileName) === pending) {
                initializing.delete(profileName);
            }
        }
    };
    const provider = async (awsIdentityProperties = {}) => {
        const profileName = getProfileName({
            profile: init.profile ?? awsIdentityProperties.callerClientConfig?.profile,
        });
        return (await getSelectedProvider(profileName))(awsIdentityProperties);
    };
    provider.memoized = true;
    Object.defineProperty(provider, "invalidate", {
        get: () => {
            const refreshProviders = [...selectedProviders.values()].filter((selected) => typeof selected.invalidate === "function");
            return refreshProviders.length === 0
                ? undefined
                : (rejectedIdentity) => {
                    for (const selected of refreshProviders) {
                        selected.invalidate(rejectedIdentity);
                    }
                };
        },
    });
    return provider;
};
