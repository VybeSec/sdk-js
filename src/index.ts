import type { Platform, RawEvent } from "@vybesec/types";
import { captureWebVitals } from "./vitals";
import { ReplayCapture } from "./replay";

export type VybeSecConfig = {
  key: string;
  environment?: "production" | "staging" | "development";
  platform?: Platform;
  release?: string;
  userId?: string;
  sampleRate?: number;
  maxBuffer?: number;
  maxEventsPerMinute?: number;
  enableVitals?: boolean;
  enableReplay?: boolean;
};

type InternalConfig = VybeSecConfig & {
  ingestUrl: string;
  replayUrl: string;
};

const DEFAULT_INGEST_URL = "https://vybesec-ingest.hexeldigitalstudio.workers.dev";
const DEFAULT_REPLAY_URL = "https://vybesec-replay.hexeldigitalstudio.workers.dev";
const SESSION_KEY = "vybesec_session_id";

function getSessionId(): string {
  try {
    const existing = window.localStorage.getItem(SESSION_KEY);
    if (existing) return existing;
    const next = crypto.randomUUID();
    window.localStorage.setItem(SESSION_KEY, next);
    return next;
  } catch {
    return crypto.randomUUID();
  }
}

function getErrorMessage(error: unknown): string {
  if (error instanceof Error) return error.message || "Unknown error";
  if (typeof error === "string") return error;
  try {
    return JSON.stringify(error);
  } catch {
    return "Unknown error";
  }
}

function getErrorType(error: unknown): string {
  if (error instanceof Error && error.name) return error.name;
  return "Error";
}

function getStackTrace(error: unknown): string | undefined {
  if (error instanceof Error) return error.stack;
  return undefined;
}

function normalizeMessage(message: string): string {
  return message
    .replace(/0x[0-9a-f]+/gi, "0xADDR")
    .replace(/\d+:\d+/g, "L:C")
    .replace(/\"[^\"]{0,50}\"/g, '"VAL"');
}

type StackFrame = { file: string; fn: string };

function parseStackTrace(stack: string | undefined): StackFrame[] {
  if (!stack) return [];
  const lines = stack.split("\n");
  const frames: StackFrame[] = [];
  for (const line of lines) {
    const match = line.match(/at\\s+(.*?)(?:\\s+\\(|\\s)(.+?):\\d+:\\d+\\)?/);
    if (match) {
      frames.push({ fn: match[1] || "anonymous", file: match[2] || "unknown" });
    }
  }
  return frames;
}

async function sha256(input: string): Promise<string> {
  const buffer = new TextEncoder().encode(input);
  const hash = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function computeFingerprint(event: RawEvent): Promise<string> {
  const normalized = normalizeMessage(event.message ?? "");
  const frames = parseStackTrace(event.stackTrace)
    .slice(0, 3)
    .map((frame) => `${frame.file}:${frame.fn}`)
    .join("|");
  const errorType = event.errorType ?? "Error";
  const input = `${errorType}:${normalized}:${frames}`;
  const hash = await sha256(input);
  return hash.slice(0, 16);
}

function scrubSensitiveText(value?: string): string | undefined {
  if (!value) return value;
  const patterns = [
    /sk-[a-zA-Z0-9]{20,}/g,
    /pk_[a-zA-Z0-9]{20,}/g,
    /Bearer\s+[a-zA-Z0-9\-_.]{20,}/g,
    /password["']?\s*[:=]\s*["'][^"']+/gi
  ];
  let output = value;
  for (const pattern of patterns) {
    output = output.replace(pattern, "[REDACTED]");
  }
  return output;
}

const SENSITIVE_KEY = /(password|token|secret|api[_-]?key|authorization)/i;
const MAX_SCRUB_DEPTH = 3;

function scrubValue(value: unknown, depth = 0): unknown {
  if (depth >= MAX_SCRUB_DEPTH) return value;
  if (typeof value === "string") return scrubSensitiveText(value) ?? value;
  if (Array.isArray(value)) {
    return value.map((entry) => scrubValue(entry, depth + 1));
  }
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const next: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(record)) {
      if (SENSITIVE_KEY.test(key)) {
        next[key] = "[REDACTED]";
        continue;
      }
      next[key] = scrubValue(entry, depth + 1);
    }
    return next;
  }
  return value;
}

function scrubEvent(event: RawEvent): RawEvent {
  return {
    ...event,
    message: scrubSensitiveText(event.message) ?? event.message,
    stackTrace: scrubSensitiveText(event.stackTrace),
    tags: event.tags ? (scrubValue(event.tags) as Record<string, string>) : event.tags,
    extra: event.extra ? (scrubValue(event.extra) as Record<string, unknown>) : event.extra
  };
}

export class VybeSecSDK {
  private config: InternalConfig | null = null;
  private buffer: RawEvent[] = [];
  private eventTimestamps: number[] = [];
  private flushTimer?: number;
  private retryTimer?: number;
  private retryAttempt = 0;
  private isFlushing = false;
  private replayCapture?: ReplayCapture;
  private replayEnabled: boolean | null = null;
  private replayStarted = false;
  private pendingReplayFingerprint?: string;
  private sessionId?: string;

  init(config: VybeSecConfig) {
    this.config = {
      ...config,
      sampleRate: config.sampleRate ?? 1,
      maxBuffer: config.maxBuffer ?? 100,
      maxEventsPerMinute: config.maxEventsPerMinute ?? 120,
      ingestUrl: DEFAULT_INGEST_URL,
      replayUrl: DEFAULT_REPLAY_URL,
      enableVitals: config.enableVitals ?? true,
      enableReplay: config.enableReplay ?? true
    };

    if (typeof window === "undefined") return;

    this.sessionId = getSessionId();
    this.replayEnabled = null;
    this.replayStarted = false;

    if (this.config.enableReplay) {
      this.replayCapture = new ReplayCapture();
      void this.startReplay();
    }

    window.addEventListener("error", (event) => {
      this.captureError(event.error ?? event.message, {
        url: event.filename
      });
    });

    window.addEventListener("unhandledrejection", (event) => {
      this.captureError(event.reason);
    });

    this.patchFetch();
    this.patchXHR();
    this.trackNavigation();

    window.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "hidden") {
        this.flushBeacon();
      }
    });

    if (this.config.enableVitals) {
      void captureWebVitals((metric) => {
        this.captureEvent({
          type: "performance",
          message: metric.metricName,
          timestamp: Date.now(),
          sessionId: this.sessionId,
          extra: {
            metricName: metric.metricName,
            value: metric.value,
            rating: metric.rating
          }
        });
      });
    }

    if (this.flushTimer) {
      window.clearInterval(this.flushTimer);
    }
    if (this.retryTimer) {
      window.clearTimeout(this.retryTimer);
      this.retryTimer = undefined;
    }
    this.retryAttempt = 0;
    this.flushTimer = window.setInterval(() => this.flush(), 5000);
  }

  captureError(error: unknown, context?: Record<string, string>) {
    if (!this.config) return;
    if (!this.shouldAcceptEvent()) return;

    const event: RawEvent = scrubEvent({
      type: "error",
      message: getErrorMessage(error),
      stackTrace: getStackTrace(error),
      errorType: getErrorType(error),
      url: typeof window !== "undefined" ? window.location.href : undefined,
      sessionId:
        typeof window !== "undefined"
          ? this.sessionId ?? getSessionId()
          : undefined,
      userId: this.config.userId,
      timestamp: Date.now(),
      tags: {
        ...(context ?? {}),
        platform: this.config.platform ?? "other",
        environment: this.config.environment ?? "production",
        release: this.config.release ?? ""
      }
    });

    this.pushEvent(event);
    void this.flushReplayOnError(event);
  }

  captureEvent(event: RawEvent) {
    if (!this.config) return;
    if (!this.shouldAcceptEvent()) return;
    const enriched: RawEvent = scrubEvent({
      ...event,
      sessionId:
        event.sessionId ??
        (typeof window !== "undefined"
          ? this.sessionId ?? getSessionId()
          : undefined),
      userId: event.userId ?? this.config.userId,
      timestamp: event.timestamp ?? Date.now(),
      tags: {
        ...(event.tags ?? {}),
        platform: this.config.platform ?? "other",
        environment: this.config.environment ?? "production",
        release: this.config.release ?? ""
      }
    });

    this.pushEvent(enriched);
  }

  private pushEvent(event: RawEvent) {
    if (!this.config) return;
    const maxBuffer = this.config.maxBuffer ?? 100;
    if (maxBuffer <= 0) return;
    while (this.buffer.length >= maxBuffer) {
      this.buffer.shift();
    }
    this.buffer.push(event);
    if (this.buffer.length >= 10) {
      void this.flush();
    }
  }

  private async startReplay() {
    if (!this.replayCapture || this.replayStarted) return;
    await this.replayCapture.start();
    this.replayStarted = true;
  }

  private async flushReplayOnError(event: RawEvent) {
    if (!this.config) return;
    if (!this.replayCapture) return;
    const fingerprint = await computeFingerprint(event);
    if (this.replayEnabled === false) return;
    if (this.replayEnabled !== true) {
      this.pendingReplayFingerprint = fingerprint;
      void this.flush();
      return;
    }
    await this.replayCapture.flushOnError(
      {
        publicKey: this.config.key,
        sessionId: this.sessionId ?? getSessionId(),
        replayUrl: this.config.replayUrl
      },
      fingerprint
    );
  }

  private async flushPendingReplay() {
    if (!this.config) return;
    if (!this.replayCapture || !this.replayEnabled) return;
    if (!this.pendingReplayFingerprint) return;
    const fingerprint = this.pendingReplayFingerprint;
    this.pendingReplayFingerprint = undefined;
    await this.replayCapture.flushOnError(
      {
        publicKey: this.config.key,
        sessionId: this.sessionId ?? getSessionId(),
        replayUrl: this.config.replayUrl
      },
      fingerprint
    );
  }

  private async flush() {
    if (!this.config || this.isFlushing) return;
    if (!this.buffer.length) return;

    this.isFlushing = true;
    const events = this.buffer.splice(0);

    try {
      const response = await fetch(
        `${this.config.ingestUrl}/v1/events/${this.config.key}`,
        {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(events),
        keepalive: true
        }
      );
      if (response.ok) {
        const data = await response.json().catch(() => null);
        if (data && typeof data.replayEnabled === "boolean") {
          this.replayEnabled = data.replayEnabled;
          if (this.replayEnabled) {
            await this.startReplay();
            await this.flushPendingReplay();
          }
        }
      }
      this.retryAttempt = 0;
      if (this.retryTimer) {
        window.clearTimeout(this.retryTimer);
        this.retryTimer = undefined;
      }
    } catch {
      this.buffer.unshift(...events);
      this.scheduleRetry();
    } finally {
      this.isFlushing = false;
    }
  }

  private flushBeacon() {
    if (!this.config || !this.buffer.length) return;

    const events = this.buffer.splice(0);
    const payload = new Blob([JSON.stringify(events)], {
      type: "application/json"
    });

    if (navigator.sendBeacon) {
      navigator.sendBeacon(
        `${this.config.ingestUrl}/v1/events/${this.config.key}`,
        payload
      );
      return;
    }

    void fetch(`${this.config.ingestUrl}/v1/events/${this.config.key}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(events),
      keepalive: true
    });
  }

  private scheduleRetry() {
    if (typeof window === "undefined") return;
    const backoffMs = Math.min(30_000, 1000 * 2 ** this.retryAttempt);
    this.retryAttempt = Math.min(this.retryAttempt + 1, 5);
    if (this.retryTimer) {
      window.clearTimeout(this.retryTimer);
    }
    this.retryTimer = window.setTimeout(() => this.flush(), backoffMs);
  }

  private shouldAcceptEvent(): boolean {
    if (!this.config) return false;
    if (Math.random() > (this.config.sampleRate ?? 1)) return false;
    if (!this.consumeRateLimit()) return false;
    return true;
  }

  private consumeRateLimit(): boolean {
    if (!this.config) return false;
    const maxPerMinute = this.config.maxEventsPerMinute ?? 120;
    if (maxPerMinute <= 0) return false;

    const now = Date.now();
    const windowStart = now - 60_000;
    this.eventTimestamps = this.eventTimestamps.filter(
      (timestamp) => timestamp > windowStart
    );

    if (this.eventTimestamps.length >= maxPerMinute) {
      return false;
    }

    this.eventTimestamps.push(now);
    return true;
  }

  private patchFetch() {
    if (typeof window === "undefined" || !("fetch" in window)) return;

    const originalFetch = window.fetch.bind(window);
    window.fetch = async (...args) => {
      const start = Date.now();
      const response = await originalFetch(...args);
      const duration = Date.now() - start;

      try {
        const request = args[0];
        const method =
          (request instanceof Request
            ? request.method
            : args[1]?.method) ?? "GET";
        const url = request instanceof Request ? request.url : String(request);

        if (!response.ok) {
          this.captureEvent({
            type: "error",
            message: `Request failed with ${response.status}`,
            errorType: "HttpError",
            requestUrl: url,
            requestMethod: method,
            responseStatus: response.status,
            responseTimeMs: duration,
            url: typeof window !== "undefined" ? window.location.href : undefined,
            timestamp: Date.now()
          });
        }
      } catch {
        // ignore fetch instrumentation failures
      }

      return response;
    };
  }

  private patchXHR() {
          if (typeof window === "undefined" || !("XMLHttpRequest" in window)) return;
          const sdk = this;
          const proto = XMLHttpRequest.prototype as XMLHttpRequest & {
            __vsPatched?: boolean;
            __vsMeta?: { method: string; url: string };
          };

          if (proto.__vsPatched) return;
          proto.__vsPatched = true;

          const originalOpen = proto.open;
          // narrow the send signature to match what we'll call
          const originalSend = proto.send as (
            this: XMLHttpRequest,
            body?: Document | XMLHttpRequestBodyInit | null
          ) => void;

          proto.open = function (
            method: string,
            url: string,
            async?: boolean,
            user?: string | null,
            password?: string | null
          ) {
            const xhr = this as typeof proto;
            xhr.__vsMeta = { method, url: String(url) };
            return originalOpen.call(
              xhr,
              method,
              url,
              async ?? true,
              user ?? null,
              password ?? null
            );
          };

          // Accept any here and cast when calling the native send to avoid
          // TypeScript diagnostics around BodyInit / ReadableStream mismatch.
          proto.send = function (body?: any) {
            const xhr = this as typeof proto;
            const meta = xhr.__vsMeta;

          const startedAt = Date.now();
          const handleComplete = () => {
              try {
                if (!sdk.config || !meta) return;
                const status = xhr.status;
                if (status >= 400 || status === 0) {
                  sdk.captureEvent({
                    type: "error",
                    message: `XHR failed with ${status || "network error"}`,
                    errorType: "HttpError",
                    requestUrl: meta.url,
                    requestMethod: meta.method,
                    responseStatus: status || undefined,
                    responseTimeMs: Date.now() - startedAt,
                    url: typeof window !== "undefined" ? window.location.href : undefined,
                    timestamp: Date.now()
                  });
                }
              } finally {
                // clean up listeners to avoid leaks / duplicate reporting
                xhr.removeEventListener("loadend", handleComplete);
                xhr.removeEventListener("error", handleComplete);
              }
            };

            xhr.addEventListener("loadend", handleComplete);
            xhr.addEventListener("error", handleComplete);

            // Cast to the native expected type to satisfy the method signature.
            return originalSend.call(xhr, body as Document | XMLHttpRequestBodyInit | null);
          };
        }

  private trackNavigation() {
    if (typeof window === "undefined") return;
    const pushState = history.pushState;
    const replaceState = history.replaceState;

    const handleNavigation = () => {
      this.captureEvent({
        type: "info",
        message: `Navigation to ${window.location.href}`,
        url: window.location.href,
        timestamp: Date.now()
      });
    };

    history.pushState = function (...args) {
      const result = pushState.apply(this, args as never);
      handleNavigation();
      return result;
    };

    history.replaceState = function (...args) {
      const result = replaceState.apply(this, args as never);
      handleNavigation();
      return result;
    };

    window.addEventListener("popstate", handleNavigation);
  }
}

export const vybesec = new VybeSecSDK();
export const init = (config: VybeSecConfig) => vybesec.init(config);
export const captureError = (error: unknown) => vybesec.captureError(error);
export const captureEvent = (event: RawEvent) => vybesec.captureEvent(event);
