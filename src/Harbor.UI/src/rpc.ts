import { makeId } from './utils';

interface WebView2Host {
  webview?: {
    postMessage(message: string): void;
    addEventListener(type: 'message', listener: (ev: { data: unknown }) => void): void;
    removeEventListener(type: 'message', listener: (ev: { data: unknown }) => void): void;
  };
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (err: HarborRpcError) => void;
  timer: number;
}

export class HarborRpcError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'HarborRpcError';
    this.code = code;
  }
}

type EventHandler = (eventName: string, data: unknown) => void;

const pending = new Map<string, PendingRequest>();
const eventHandlers = new Set<EventHandler>();
let initialized = false;

function getWebView(): WebView2Host['webview'] | undefined {
  const w = window as unknown as { chrome?: WebView2Host };
  return w.chrome?.webview;
}

export function isNativeHostAvailable(): boolean {
  return Boolean(getWebView());
}

export function initRpcBridge(): void {
  if (initialized) return;
  const wv = getWebView();
  if (!wv) return;
  initialized = true;

  wv.addEventListener('message', (ev) => {
    const raw = ev.data;
    if (typeof raw !== 'string') return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return;
    }

    if (typeof parsed.event === 'string') {
      for (const handler of eventHandlers) {
        handler(parsed.event, parsed.data);
      }
      return;
    }

    const id = typeof parsed.id === 'string' ? parsed.id : '';
    const entry = pending.get(id);
    if (!entry) return;

    window.clearTimeout(entry.timer);
    pending.delete(id);

    if (parsed.ok === true) {
      entry.resolve(parsed.data);
    } else {
      const errObj = (parsed.error ?? {}) as { code?: unknown; message?: unknown };
      const code = typeof errObj.code === 'string' ? errObj.code : 'UNKNOWN_ERROR';
      const message = typeof errObj.message === 'string' ? errObj.message : 'Request failed.';
      entry.reject(new HarborRpcError(code, message));
    }
  });
}

export function subscribeHostEvents(handler: EventHandler): () => void {
  initRpcBridge();
  eventHandlers.add(handler);
  return () => {
    eventHandlers.delete(handler);
  };
}

export function rpcCall<T>(action: string, payload?: unknown, timeoutMs = 45_000): Promise<T> {
  initRpcBridge();
  const wv = getWebView();
  if (!wv) {
    return Promise.reject(
      new HarborRpcError('NO_HOST', 'Harbor native desktop host is not connected.')
    );
  }

  const id = makeId();
  return new Promise<T>((resolve, reject) => {
    const timer = window.setTimeout(() => {
      pending.delete(id);
      reject(new HarborRpcError('TIMEOUT', `Operation '${action}' timed out.`));
    }, timeoutMs);

    pending.set(id, {
      resolve: (data) => resolve(data as T),
      reject,
      timer
    });

    const msg = JSON.stringify({ id, action, payload: payload ?? {} });
    wv.postMessage(msg);
  });
}
