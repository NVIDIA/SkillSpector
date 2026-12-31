import { CredentialsProviderError } from "@smithy/core/config";
import { isAssumeRoleProfile, resolveAssumeRoleCredentials } from "./resolveAssumeRoleCredentials";
import { isLoginProfile, resolveLoginCredentials } from "./resolveLoginCredentials";
import { isProcessProfile, resolveProcessCredentials } from "./resolveProcessCredentials";
import { isSsoProfile, resolveSsoCredentials } from "./resolveSsoCredentials";
import { isStaticCredsProfile, resolveStaticCredentials } from "./resolveStaticCredentials";
import { isWebIdentityProfile, resolveWebIdentityCredentials } from "./resolveWebIdentityCredentials";
export const getProfileCredentialSource = (data, profileName, logger) => {
    if (!data) {
        return "unknown";
    }
    if (isAssumeRoleProfile(data, { profile: profileName, logger })) {
        return "assumeRole";
    }
    if (isStaticCredsProfile(data)) {
        return "static";
    }
    if (isWebIdentityProfile(data)) {
        return "webIdentity";
    }
    if (isProcessProfile(data)) {
        return "process";
    }
    if (isSsoProfile(data)) {
        return "sso";
    }
    if (isLoginProfile(data)) {
        return "login";
    }
    return "unknown";
};
export const CREDENTIAL_REFRESH_SOURCES = new Set([
    "assumeRole",
    "webIdentity",
    "sso",
    "login",
]);
export const resolveProfileDataForSource = (source, profileName, profiles, options, callerClientConfig, rejectedAccessKeyId, cachedCredentialsValid) => resolveCredentialsForSource({
    source: profiles[profileName] ? source : "unknown",
    profileName,
    profiles,
    options,
    callerClientConfig,
    rejectedAccessKeyId,
    cachedCredentialsValid,
});
export const resolveProfileData = async (profileName, profiles, options, callerClientConfig, visitedProfiles = {}, isAssumeRoleRecursiveCall = false) => {
    const data = profiles[profileName];
    if (Object.keys(visitedProfiles).length > 0 && isStaticCredsProfile(data)) {
        return resolveStaticCredentials(data, options);
    }
    return resolveCredentialsForSource({
        source: isAssumeRoleRecursiveCall ? "assumeRole" : getProfileCredentialSource(data, profileName, options.logger),
        profileName,
        profiles,
        options,
        callerClientConfig,
        visitedProfiles,
    });
};
const resolveCredentialsForSource = async ({ source, profileName, profiles, options, callerClientConfig, visitedProfiles = {}, rejectedAccessKeyId, cachedCredentialsValid, }) => {
    const data = profiles[profileName];
    switch (source) {
        case "assumeRole":
            return resolveAssumeRoleCredentials(profileName, profiles, options, callerClientConfig, visitedProfiles, resolveProfileData);
        case "static":
            return resolveStaticCredentials(data, options);
        case "webIdentity":
            return resolveWebIdentityCredentials(data, options, callerClientConfig);
        case "process":
            return resolveProcessCredentials(options, profileName);
        case "sso":
            return resolveSsoCredentials(profileName, data, options, callerClientConfig, cachedCredentialsValid);
        case "login":
            return resolveLoginCredentials(profileName, options, callerClientConfig, rejectedAccessKeyId, cachedCredentialsValid);
        default:
            throw new CredentialsProviderError(`Could not resolve credentials using profile: [${profileName}] in configuration/credentials file(s).`, { logger: options.logger });
    }
};
