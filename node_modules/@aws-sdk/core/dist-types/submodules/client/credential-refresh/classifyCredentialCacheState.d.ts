import type { AwsCredentialIdentity } from "@smithy/types";
import type { CredentialCacheState, CredentialCacheWindows } from "./types";
/**
 * Classifies cached credentials into one of the five cache states.
 *
 * @internal
 *
 * @param credentials - currently cached credentials, or undefined if none have been obtained.
 * @param nowMs - current time in milliseconds.
 * @param windows - the windows in effect for these credentials.
 */
export declare const classifyCredentialCacheState: (credentials: AwsCredentialIdentity | undefined, nowMs: number, windows: CredentialCacheWindows) => CredentialCacheState;
