export const UNRECOVERABLE = Symbol.for("unrecoverable");
export const UNRECOVERABLE_STS_ERROR_CODES = [
    "AccessDenied",
    "IDPRejectedClaim",
    "InvalidIdentityToken",
    "MalformedPolicyDocument",
    "PackedPolicyTooLarge",
    "RegionDisabledException",
];
export const markUnrecoverable = (error) => {
    if (error !== null && typeof error === "object" && Object.isExtensible(error)) {
        error[UNRECOVERABLE] = true;
    }
    return error;
};
export const isUnrecoverable = (error) => error?.[UNRECOVERABLE] === true;
export const markUnrecoverableStsError = (error) => {
    const code = error?.Code;
    return typeof code === "string" && UNRECOVERABLE_STS_ERROR_CODES.includes(code) ? markUnrecoverable(error) : error;
};
