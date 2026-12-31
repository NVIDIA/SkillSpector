const DEFAULT_OPTIONS = {
    maxPendingBytes: 8 * 1024 * 1024,
};
export const resolveShaWebCryptoOptions = (options = {}) => ({
    maxPendingBytes: options.maxPendingBytes ?? DEFAULT_OPTIONS.maxPendingBytes,
});
