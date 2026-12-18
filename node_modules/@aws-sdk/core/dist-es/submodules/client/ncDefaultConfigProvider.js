import { CREDENTIAL_REQUEST_TIMEOUT } from "./credentialRequestTimeout";
export const ncDefaultConfigProvider = (defaultConfigProvider) => async () => ({
    ...(await defaultConfigProvider()),
    requestTimeout: CREDENTIAL_REQUEST_TIMEOUT,
    throwOnRequestTimeout: true,
});
