import { setCredentialFeature } from "@aws-sdk/core/client";
export const isLoginProfile = (data) => {
    return Boolean(data && data.login_session);
};
export const resolveLoginCredentials = async (profileName, options, callerClientConfig, rejectedAccessKeyId, cachedCredentialsValid) => {
    const { fromLoginCredentials } = await import("@aws-sdk/credential-provider-login");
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
