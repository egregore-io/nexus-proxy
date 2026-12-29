export interface AccountBindingInfo {
  readonly accountRef: string;
  readonly provider: string;
}

export interface AccountBindingPort {
  getAccountBinding(params: { readonly agentId: string; readonly harness: string }): Promise<AccountBindingInfo | null>;
}

export interface SecretRefResolution {
  readonly value: string;
  readonly version: number;
}

export interface TaggedSecretValue {
  readonly tag: string;
  readonly value: string;
}

export interface SecretResolverPort {
  resolveRef(params: {
    readonly ref: string;
    readonly expectedVersion: number;
    readonly agentId: string;
    readonly bindingDigest: string;
    readonly destination: string;
    readonly method: string;
    readonly path: string;
  }): Promise<SecretRefResolution | null>;
  getTaggedSecretValues?(params: { readonly agentId: string }): Promise<readonly TaggedSecretValue[]>;
}

export function validateAccountBindingPort(port: AccountBindingPort | null | undefined): AccountBindingPort | null;
export function validateSecretResolverPort(port: SecretResolverPort | null | undefined): SecretResolverPort | null;
