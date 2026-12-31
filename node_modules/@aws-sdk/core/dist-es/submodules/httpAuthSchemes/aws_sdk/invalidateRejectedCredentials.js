const INVALID_CREDENTIAL_ERROR_CODES = ["ExpiredToken", "ExpiredTokenException"];
const SYNTHETIC_SHAPE_ID_PREFIX = "smithy.ts.sdk.synthetic.";
export const getSigningAccessKeyId = (request) => /Credential=([^/,\s]+)\//.exec(request.headers?.authorization ?? "")?.[1];
export const isModeledError = (error) => {
    let proto = error !== null && typeof error === "object" ? Object.getPrototypeOf(error) : null;
    while (proto && proto !== Object.prototype) {
        const ctor = proto.constructor;
        if (Object.prototype.hasOwnProperty.call(ctor, "shapeId")) {
            return !String(ctor.shapeId).startsWith(SYNTHETIC_SHAPE_ID_PREFIX);
        }
        proto = Object.getPrototypeOf(proto);
    }
    return false;
};
export const invalidateRejectedCredentials = (error, credentials, signingAccessKeyId) => {
    if (!INVALID_CREDENTIAL_ERROR_CODES.includes(error?.name ?? "") || isModeledError(error)) {
        return;
    }
    const invalidate = credentials?.invalidate;
    if (typeof invalidate !== "function" || signingAccessKeyId === undefined) {
        return;
    }
    invalidate({ accessKeyId: signingAccessKeyId });
    if (error.$metadata) {
        error.$metadata.credentialsInvalidated = true;
    }
};
