export interface RedactedTrafficMarker {
  alias: string;
  token: string;
}

export interface RedactedAttemptRecord {
  attemptAlias: string;
  attemptOrdinal: number;
  routeAlias: string | null;
  agentAlias: string | null;
  harness: string;
  protocol: string;
  compactCall: boolean;
  requestModelAlias: string | null;
  responseModelAlias: string | null;
  hasSystemInstruction: boolean;
  requestRoles: string[];
  requestPartKinds: string[];
  requestMarkerCounts: Record<string, number>;
  requestMarkerOrder: string[];
  responseMarkerCounts: Record<string, number>;
  responseMarkerOrder: string[];
  requestBytes: number;
  responseBytes: number;
  submittedOffsetMs: number;
  writtenOffsetMs: number | null;
  firstResponseOffsetMs: number | null;
  lastResponseOffsetMs: number | null;
  completedOffsetMs: number | null;
  eventCount: number;
  deltaEventCount: number;
  toolCallEventCount: number;
  visibleCharCount: number;
  streamingObserved: boolean;
  statusCode: number | null;
  finishReason: string | null;
  upstreamState: string;
  downstreamState: string;
  incompleteDecoding: boolean;
}

export interface ModelTrafficAttemptHandle {
  attemptAlias: string;
  markWritten(atMs?: number): void;
  markFirstResponse(atMs?: number): void;
  observeEvent(evt: unknown, atMs?: number): void;
  markIncompleteDecoding(): void;
  finish(summary?: {
    statusCode?: number | null;
    bytesIn?: number;
    upstreamTerminated?: string;
    downstreamDelivered?: boolean;
    incompleteDecoding?: boolean;
    finishedAtMs?: number;
  }): void;
}

export interface ModelTrafficObserver {
  beginAttempt(input: {
    bindingId: string;
    agentId: string;
    harness: string;
    protocol: string;
    compactCall?: boolean;
    requestBytes?: number;
    bodyBuffer?: Buffer;
    submittedAtMs?: number;
  }): ModelTrafficAttemptHandle | null;
  compareVisibleOutput(attemptAlias: string, expectedText: string): {
    found: boolean;
    exactMatch: boolean;
    prefixMatch: boolean;
    actualChars: number;
    expectedChars: number;
  };
  snapshot(): RedactedAttemptRecord[];
}

export function createRedactedModelTrafficObserver(options?: {
  markers?: RedactedTrafficMarker[];
  modelAliases?: Record<string, string>;
  now?: () => number;
}): ModelTrafficObserver;

export function validateRedactorCanary(): { ok: true; attemptsChecked: number };
