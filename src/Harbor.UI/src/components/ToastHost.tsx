import { AlertCircle, CheckCircle2, Info } from 'lucide-react';
import type { ToastMessage } from '../types';

interface ToastHostProps {
  toasts: ToastMessage[];
}

export function ToastHost({ toasts }: ToastHostProps) {
  if (toasts.length === 0) return null;

  return (
    <div className="toast-host" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`}>
          {t.kind === 'error' ? (
            <AlertCircle size={15} />
          ) : t.kind === 'success' ? (
            <CheckCircle2 size={15} style={{ color: 'var(--accent)' }} />
          ) : (
            <Info size={15} style={{ color: 'var(--ink-muted)' }} />
          )}
          <span>{t.text}</span>
        </div>
      ))}
    </div>
  );
}
