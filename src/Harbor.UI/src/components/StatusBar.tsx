import { ClipboardX, Lock } from 'lucide-react';
import type { ClipboardStatus } from '../types';

interface StatusBarProps {
  recordCount: number;
  clipboard: ClipboardStatus;
  onClearClipboard: () => void;
}

export function StatusBar({ recordCount, clipboard, onClearClipboard }: StatusBarProps) {
  return (
    <footer className="status-bar">
      <div className="status-group">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <span className="status-dot" />
          Encrypted locally · AES-256-GCM
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
          <Lock size={11} />
          Zero network access
        </span>
      </div>

      <div className="status-group">
        {clipboard.active && (
          <span className="status-clipboard-active tabular">
            Clipboard ({clipboard.label}) clears in {clipboard.remainingSeconds}s
            <button
              type="button"
              className="link-btn"
              onClick={onClearClipboard}
              style={{ display: 'inline-flex', alignItems: 'center', gap: 3, fontSize: 11 }}
            >
              <ClipboardX size={11} /> Clear
            </button>
          </span>
        )}
        <span className="tabular">
          {recordCount} {recordCount === 1 ? 'record' : 'records'}
        </span>
      </div>
    </footer>
  );
}
