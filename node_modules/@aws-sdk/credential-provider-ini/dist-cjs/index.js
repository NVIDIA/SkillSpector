const { setCredentialFeature, markUnrecoverableStsError, createCredentialRefreshProvider } = require("@aws-sdk/core/client");
const { memoizeIdentityProvider, isIdentityExpired, doesIdentityRequireRefresh } = require("@smithy/core");
const { CredentialsProviderError, chain, getProfileName, parseKnownFiles } = require("@smithy/core/config");

const resolveCredentialSource = (credentialSource, profileName, logger) => {
    const sourceProvidersMap = {
        EcsContainer: async (options) => {
            const { fromHttp } = require('@aws-sdk/credential-provider-http');
            const { fromContainerMetadata } = require('@smithy/credential-provider-imds');
            logger?.debug("@aws-sdk/credential-provider-ini - credential_source is EcsContainer");
            return async () => chain(fromHttp(options ?? {}), fromContainerMetadata(options))().then(setNamedProvider);
        },
        Ec2InstanceMetadata: async (options) => {
            logger?.debug("@aws-sdk/credential-provider-ini - credential_source is Ec2InstanceMetadata");
            const { fromInstanceMetadataSource } = require('@smithy/credential-provider-imds');
            return async () => fromInstanceMetadataSource(options)().then(setNamedProvider);
        },
        Environment: async (options) => {
            logger?.debug("@aws-sdk/credential-provider-ini - credential_source is Environment");
            const { fromEnv } = require('@aws-sdk/credential-provider-env');
            return async () => fromEnv(options)().then(setNamedProvider);
        },
    };
    if (credentialSource in sourceProvidersMap) {
        return sourceProvidersMap[credentialSource];
    }
    else {
        throw new CredentialsProviderError(`Unsupported credential source in profile ${profileName}. Got ${credentialSource}, ` +
            `expected EcsContainer or Ec2InstanceMetadata or Environment.`, { logger });
    }
};
const setNamedProvider = (creds) => setCredentialFeature(creds, "CREDENTIALS_PROFILE_NAMED_PROVIDER", "p");

const isAssumeRoleProfile = (arg, { profile = "default", logger } = {}) => {
    return (Boolean(arg) &&
        typeof arg === "object" &&
        typeof arg.role_arn === "string" &&
        ["undefined", "string"].indexOf(typeof arg.role_session_name) > -1 &&
        ["undefined", "string"].indexOf(typeof arg.external_id) > -1 &&
        ["undefined", "string"].indexOf(typeof arg.mfa_serial) > -1 &&
        (isAssumeRoleWithSourceProfile(arg, { profile, logger }) || isCredentialSourceProfile(arg, { profile, logger })));
};
const isAssumeRoleWithSourceProfile = (arg, { profile, logger }) => {
    const withSourceProfile = typeof arg.source_profile === "string" && typeof arg.credential_source === "undefined";
    if (withSourceProfile) {
        logger?.debug?.(`    ${profile} isAssumeRoleWithSourceProfile source_profile=${arg.source_profile}`);
    }
    return withSourceProfile;
};
const isCredentialSourceProfile = (arg, { profile, logger }) => {
    const withProviderProfile = typeof arg.credential_source === "string" && typeof arg.source_profile === "undefined";
    if (withProviderProfile) {
        logger?.debug?.(`    ${profile} isCredentialSourceProfile credential_source=${arg.credential_source}`);
    }
    return withProviderProfile;
};
const resolveAssumeRoleCredentials = async (profileName, profiles, options, callerClientConfig, visitedProfiles = {}, resolveProfileData) => {
    options.logger?.debug("@aws-sdk/credential-provider-ini - resolveAssumeRoleCredentials (STS)");
    const profileData = profiles[profileName];
    const { source_profile, region } = profileData;
    if (!options.roleAssumer) {
        const { getDefaultRoleAssumer } = require('@aws-sdk/nested-clients/sts');
        options.roleAssumer = getDefaultRoleAssumer({
            ...options.clientConfig,
            credentialProviderLogger: options.logger,
            parentClientConfig: {
                ...callerClientConfig,
                ...options?.parentClientConfig,
                region: region ?? options?.parentClientConfig?.region ?? callerClientConfig?.region,
            },
        }, options.clientPlugins);
    }
    if (source_profile && source_profile in visitedProfiles) {
        throw new CredentialsProviderError(`Detected a cycle attempting to resolve credentials for profile` +
            ` ${getProfileName(options)}. Profiles visited: ` +
            Object.keys(visitedProfiles).join(", "), { logger: options.logger });
    }
    options.logger?.debug(`@aws-sdk/credential-provider-ini - finding credential resolver using ${source_profile ? `source_profile=[${source_profile}]` : `profile=[${profileName}]`}`);
    const sourceCredsProvider = source_profile
        ? resolveProfileData(source_profile, profiles, options, callerClientConfig, {
            ...visitedProfiles,
            [source_profile]: true,
        }, isCredentialSourceWithoutRoleArn(profiles[source_profile] ?? {}))
        : (await resolveCredentialSource(profileData.credential_source, profileName, options.logger)(options))();
    if (isCredentialSourceWithoutRoleArn(profileData)) {
        return sourceCredsProvider.then((creds) => setCredentialFeature(creds, "CREDENTIALS_PROFILE_SOURCE_PROFILE", "o"));
    }
    else {
        const params = {
            RoleArn: profileData.role_arn,
            RoleSessionName: profileData.role_session_name || `aws-sdk-js-${Date.now()}`,
            ExternalId: profileData.external_id,
            DurationSeconds: parseInt(profileData.duration_seconds || "3600", 10),
        };
        const { mfa_serial } = profileData;
        if (mfa_serial) {
            if (!options.mfaCodeProvider) {
                throw new CredentialsProviderError(`Profile ${profileName} requires multi-factor authentication, but no MFA code callback was provided.`, { logger: options.logger, tryNextLink: false });
            }
            params.SerialNumber = mfa_serial;
            params.TokenCode = await options.mfaCodeProvider(mfa_serial);
        }
        const sourceCreds = await sourceCredsProvider;
        return options.roleAssumer(sourceCreds, params)
            .then((creds) => setCredentialFeature(creds, "CREDENTIALS_PROFILE_SOURCE_PROFILE", "o"))
            .catch((error) => {
            throw markUnrecoverableStsError(error);
        });
    }
};
const isCredentialSourceWithoutRoleArn = (section) => {
    return !section.role_arn && !!section.credential_source;
};

const isLoginProfile = (data) => {
    return Boolean(data && data.login_session);
};
const resolveLoginCredentials = async (profileName, options, callerClientConfig, rejectedAccessKeyId, cachedCredentialsValid) => {
    const { fromLoginCredentials } = require('@aws-sdk/credential-provider-login');
    const properties = {
        callerClientConfig,
        rejectedAccessKeyId,
        cachedCredentialsValid,
    };
    const credentials = await fromLoginCredentials({
        ...options,
        profile: profileName,
    })(properties);
    return setCredentialFeature(credentials, "CREDENTIALS_PROFILE_LOGIN", "AC");
};

const isProcessProfile = (arg) => Boolean(arg) && typeof arg === "object" && typeof arg.credential_process === "string";
const resolveProcessCredentials = async (options, profile) => {
    const { fromProcess } = require('@aws-sdk/credential-provider-process');
    const credentials = await fromProcess({
        ...options,
        profile,
    })();
    return setCredentialFeature(credentials, "CREDENTIALS_PROFILE_PROCESS", "v");
};

const resolveSsoCredentials = async (profile, profileData, options = {}, callerClientConfig, cachedCredentialsValid) => {
    const { fromSSO } = require('@aws-sdk/credential-provider-sso');
    const properties = { callerClientConfig, cachedCredentialsValid };
    return fromSSO({
        profile,
        logger: options.logger,
        parentClientConfig: options.parentClientConfig,
        clientConfig: options.clientConfig,
    })(properties).then((creds) => {
        if (profileData.sso_session) {
            return setCredentialFeature(creds, "CREDENTIALS_PROFILE_SSO", "r");
        }
        else {
            return setCredentialFeature(creds, "CREDENTIALS_PROFILE_SSO_LEGACY", "t");
        }
    });
};
const isSsoProfile = (arg) => arg &&
    (typeof arg.sso_start_url === "string" ||
        typeof arg.sso_account_id === "string" ||
        typeof arg.sso_session === "string" ||
        typeof arg.sso_region === "string" ||
        typeof arg.sso_role_name === "string");

const isStaticCredsProfile = (arg) => Boolean(arg) &&
    typeof arg === "object" &&
    typeof arg.aws_access_key_id === "string" &&
    typeof arg.aws_secret_access_key === "string" &&
    ["undefined", "string"].indexOf(typeof arg.aws_session_token) > -1 &&
    ["undefined", "string"].indexOf(typeof arg.aws_account_id) > -1;
const resolveStaticCredentials = async (profile, options) => {
    options?.logger?.debug("@aws-sdk/credential-provider-ini - resolveStaticCredentials");
    const credentials = {
        accessKeyId: profile.aws_access_key_id,
        secretAccessKey: profile.aws_secret_access_key,
        sessionToken: profile.aws_session_token,
        ...(profile.aws_credential_scope && { credentialScope: profile.aws_credential_scope }),
        ...(profile.aws_account_id && { accountId: profile.aws_account_id }),
    };
    return setCredentialFeature(credentials, "CREDENTIALS_PROFILE", "n");
};

const isWebIdentityProfile = (arg) => Boolean(arg) &&
    typeof arg === "object" &&
    typeof arg.web_identity_token_file === "string" &&
    typeof arg.role_arn === "string" &&
    ["undefined", "string"].indexOf(typeof arg.role_session_name) > -1;
const resolveWebIdentityCredentials = async (profile, options, callerClientConfig) => {
    const { fromTokenFile } = require('@aws-sdk/credential-provider-web-identity');
    const credentials = await fromTokenFile({
        webIdentityTokenFile: profile.web_identity_token_file,
        roleArn: profile.role_arn,
        roleSessionName: profile.role_session_name,
        roleAssumerWithWebIdentity: options.roleAssumerWithWebIdentity,
        logger: options.logger,
        parentClientConfig: options.parentClientConfig,
    })({
        callerClientConfig,
    });
    return setCredentialFeature(credentials, "CREDENTIALS_PROFILE_STS_WEB_ID_TOKEN", "q");
};

const getProfileCredentialSource = (data, profileName, logger) => {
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
const CREDENTIAL_REFRESH_SOURCES = new Set([
    "assumeRole",
    "webIdentity",
    "sso",
    "login",
]);
const resolveProfileDataForSource = (source, profileName, profiles, options, callerClientConfig, rejectedAccessKeyId, cachedCredentialsValid) => resolveCredentialsForSource({
    source: profiles[profileName] ? source : "unknown",
    profileName,
    profiles,
    options,
    callerClientConfig,
    rejectedAccessKeyId,
    cachedCredentialsValid,
});
const resolveProfileData = async (profileName, profiles, options, callerClientConfig, visitedProfiles = {}, isAssumeRoleRecursiveCall = false) => {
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

const fromIni = (init = {}) => {
    const selectedProviders = new Map();
    const initializing = new Map();
    const createSelectedProvider = async (profileName, providedProfiles) => {
        const initialProfiles = (await parseKnownFiles(init));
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

exports.fromIni = fromIni;
