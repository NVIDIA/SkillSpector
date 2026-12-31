/**
 * Default request handler options of a nested client: the client's defaults mode options with a 60 second
 * request timeout, so a credential source that accepts the connection but never responds fails instead of
 * hanging credential resolution. The Node.js handler only throws on a request timeout with
 * throwOnRequestTimeout.
 *
 * @param defaultConfigProvider - resolves the client's defaults mode options.
 *
 * @internal
 */
export declare const ncDefaultConfigProvider: <T extends object>(defaultConfigProvider: () => Promise<T>) => () => Promise<Awaited<T> & {
    requestTimeout: number;
    throwOnRequestTimeout: boolean;
}>;
