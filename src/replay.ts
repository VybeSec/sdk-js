const BUFFER_SECONDS = 60;
const MAX_EVENTS = 2000;

export type ReplayConfig = {
  publicKey: string;
  sessionId: string;
  replayUrl: string;
};

export class ReplayCapture {
  private events: { type: number; data: unknown; timestamp: number }[] = [];
  private stopFn?: () => void;
  private flushed = false;

  async start(): Promise<void> {
    if (this.stopFn) return;
    const { record } = await import("rrweb");
    this.stopFn = record({
      emit: (event) => {
        const now = Date.now();
        this.events.push(event);
        const cutoff = now - BUFFER_SECONDS * 1000;
        while (this.events.length > 0 && this.events[0].timestamp < cutoff) {
          this.events.shift();
        }
        if (this.events.length > MAX_EVENTS) {
          this.events = this.events.slice(-MAX_EVENTS);
        }
      },
      maskAllInputs: true,
      maskInputOptions: {
        password: true,
        email: true,
        tel: true,
        text: true,
        number: true,
        search: true,
        textarea: true,
        url: true
      },
      blockClass: "vybesec-block",
      blockSelector:
        '[data-vybesec-block],[data-sensitive="true"],input[name*="password" i],input[name*="token" i],input[name*="secret" i],input[name*="ssn" i],input[name*="card" i],input[name*="cvv" i]',
      maskTextClass: "vybesec-mask",
      maskTextSelector:
        '[data-vybesec-mask],[data-sensitive="true"],[data-private="true"]',
      ignoreClass: "vybesec-ignore",
      recordCrossOriginIframes: false,
      // Keep a fresh full snapshot in the rolling buffer so replays stay playable.
      checkoutEveryNms: 15_000,
      sampling: {
        mousemove: 100,
        scroll: 150,
        input: "last"
      }
    });
  }

  async flushOnError(
    config: ReplayConfig,
    errorFingerprint: string
  ): Promise<void> {
    if (this.flushed || this.events.length < 10) return;
    this.flushed = true;

    const payload = scrubReplayPayload(
      this.events.map((event) => JSON.stringify(event)).join("\n")
    );

    const blob = new Blob([payload], { type: "application/x-ndjson" });
    const url = new URL(
      `${config.replayUrl}/v1/replay/${config.publicKey}/${config.sessionId}`
    );
    if (errorFingerprint) {
      url.searchParams.set("fingerprint", errorFingerprint);
    }
    if (typeof window !== "undefined") {
      url.searchParams.set("urlPath", window.location.pathname);
    }

    if (navigator.sendBeacon) {
      const ok = navigator.sendBeacon(url.toString(), blob);
      if (ok) return;
    }

    await fetch(url.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/x-ndjson" },
      body: blob
    });
  }

  stop(): void {
    this.stopFn?.();
    this.stopFn = undefined;
  }
}

function scrubReplayPayload(payload: string): string {
  return payload
    .replace(
      /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
      "[email]"
    )
    .replace(/\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g, "[card]")
    .replace(/sk-[a-zA-Z0-9]{20,}/g, "[api-key]")
    .replace(/Bearer\\s[a-zA-Z0-9\\-_.]{20,}/g, "Bearer [token]")
    .replace(/\b\d{3}-\d{2}-\d{4}\b/g, "[ssn]");
}
