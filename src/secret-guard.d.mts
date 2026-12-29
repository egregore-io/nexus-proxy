import type { TaggedSecretValue } from "./extension-ports.d.mts";

export interface SecretLeakHit {
  readonly tag: string;
  readonly location: string;
  readonly encoding: string;
}

export interface SecretLeakScanResult {
  readonly matched: boolean;
  readonly hits: readonly SecretLeakHit[];
}

export function scanForSecretLeaks(params: {
  readonly taggedSecrets?: readonly TaggedSecretValue[];
  readonly pathAndQuery?: string;
  readonly headers?: readonly string[];
  readonly bodyText?: string;
  readonly authorizedHeaderSlots?: readonly string[];
}): SecretLeakScanResult;
