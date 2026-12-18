import { markUnrecoverable, setCredentialFeature } from "@aws-sdk/core/client";
import { fromSso as getSsoTokenProvider } from "@aws-sdk/token-providers";
import { CredentialsProviderError, getSSOTokenFromFile } from "@smithy/core/config";
const SHOULD_FAIL_CREDENTIAL_CHAIN = false;
export const resolveSSOCredentials = async ({ ssoStartUrl, ssoSession, ssoAccountId, ssoRegion, ssoRoleName, ssoClient, clientConfig, parentClientConfig, callerClientConfig, profile, filepath, configFilepath, ignoreCache, logger, cachedCredentialsValid, }) => {
    let token;
    const refreshMessage = `To refresh this SSO session run aws sso login with the corresponding profile.`;
    if (ssoSession) {
        try {
            const _token = await getSsoTokenProvider({
                profile,
                filepath,
                configFilepath,
                ignoreCache,
                clientConfig,
                parentClientConfig,
                logger,
            })({ callerClientConfig });
            token = {
                accessToken: _token.token,
                expiresAt: new Date(_token.expiration).toISOString(),
            };
        }
        catch (e) {
            const failure = e?.name === "TokenProviderError"
                ? await classifyTokenFailure(ssoSession, cachedCredentialsValid)
                : "recoverable";
            const message = failure === "expired" ? `${TOKEN_NOT_REFRESHED} ${e.message}` : e.message;
            const error = new CredentialsProviderError(message, { tryNextLink: SHOULD_FAIL_CREDENTIAL_CHAIN, logger });
            throw failure === "unrecoverable" ? markUnrecoverable(error) : error;
        }
    }
    else {
        try {
            token = await getSSOTokenFromFile(ssoStartUrl);
        }
        catch (e) {
            throw markUnrecoverable(new CredentialsProviderError(`The SSO session associated with this profile is invalid. ${refreshMessage}`, {
                tryNextLink: SHOULD_FAIL_CREDENTIAL_CHAIN,
                logger,
            }));
        }
        if (!token?.accessToken || Number.isNaN(new Date(token.expiresAt).getTime())) {
            throw markUnrecoverable(new CredentialsProviderError(`The SSO session associated with this profile is invalid. ${refreshMessage}`, {
                tryNextLink: SHOULD_FAIL_CREDENTIAL_CHAIN,
                logger,
            }));
        }
    }
    if (new Date(token.expiresAt).getTime() - Date.now() <= 0) {
        if (cachedCredentialsValid) {
            throw new CredentialsProviderError(`${TOKEN_NOT_REFRESHED} ${refreshMessage}`, {
                tryNextLink: SHOULD_FAIL_CREDENTIAL_CHAIN,
                logger,
            });
        }
        throw markUnrecoverable(new CredentialsProviderError(`The SSO session associated with this profile has expired. ${refreshMessage}`, {
            tryNextLink: SHOULD_FAIL_CREDENTIAL_CHAIN,
            logger,
        }));
    }
    const { accessToken } = token;
    const { SSOClient, GetRoleCredentialsCommand } = await import("./loadSso.js");
    const sso = ssoClient ||
        new SSOClient(Object.assign({}, clientConfig ?? {}, {
            logger: clientConfig?.logger ?? callerClientConfig?.logger ?? parentClientConfig?.logger,
            region: clientConfig?.region ?? ssoRegion,
            userAgentAppId: clientConfig?.userAgentAppId ?? callerClientConfig?.userAgentAppId ?? parentClientConfig?.userAgentAppId,
        }));
    let ssoResp;
    try {
        ssoResp = await sso.send(new GetRoleCredentialsCommand({
            accountId: ssoAccountId,
            roleName: ssoRoleName,
            accessToken,
        }));
    }
    catch (e) {
        const error = new CredentialsProviderError(e, {
            tryNextLink: SHOULD_FAIL_CREDENTIAL_CHAIN,
            logger,
        });
        throw e?.name === "UnauthorizedException" ? markUnrecoverable(error) : error;
    }
    const { roleCredentials: { accessKeyId, secretAccessKey, sessionToken, expiration, credentialScope, accountId } = {}, } = ssoResp;
    if (!accessKeyId || !secretAccessKey || !sessionToken || !expiration) {
        throw new CredentialsProviderError("SSO returns an invalid temporary credential.", {
            tryNextLink: SHOULD_FAIL_CREDENTIAL_CHAIN,
            logger,
        });
    }
    const credentials = {
        accessKeyId,
        secretAccessKey,
        sessionToken,
        expiration: new Date(expiration),
        ...(credentialScope && { credentialScope }),
        ...(accountId && { accountId }),
    };
    if (ssoSession) {
        setCredentialFeature(credentials, "CREDENTIALS_SSO", "s");
    }
    else {
        setCredentialFeature(credentials, "CREDENTIALS_SSO_LEGACY", "u");
    }
    return credentials;
};
const classifyTokenFailure = async (ssoSession, cachedCredentialsValid) => {
    let token;
    try {
        token = await getSSOTokenFromFile(ssoSession);
    }
    catch {
        return "unrecoverable";
    }
    const expiresAtMs = new Date(token?.expiresAt).getTime();
    if (!token?.accessToken || Number.isNaN(expiresAtMs)) {
        return "unrecoverable";
    }
    if (expiresAtMs > Date.now()) {
        return "recoverable";
    }
    return cachedCredentialsValid ? "expired" : "unrecoverable";
};
const TOKEN_NOT_REFRESHED = "The SSO token has expired and could not be refreshed.";
