import type { AwsIdentityProperties, RuntimeConfigIdentityProvider } from "@aws-sdk/types";
import type { AwsCredentialIdentity } from "@smithy/types";
import type { CredentialRefreshProvider, CredentialRefreshProviderOptions } from "./types";
/**
 * Keeps one credential cache per profile name. A provider that reads its profile from the calling
 * client needs this when it's shared by clients with different profiles, so each client gets its
 * own profile's credentials.
 *
 * @internal
 */
export declare const createProfileKeyedRefreshProvider: <Identity extends AwsCredentialIdentity>(resolveProfile: (options?: AwsIdentityProperties) => string, source: RuntimeConfigIdentityProvider<Identity>, options?: CredentialRefreshProviderOptions) => CredentialRefreshProvider<Identity>;
