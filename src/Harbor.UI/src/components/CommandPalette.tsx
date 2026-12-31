import { useEffect, useMemo, useState } from 'react';
import { CalendarClock, Eraser, Lock, Plus, Search, ShieldCheck } from 'lucide-react';
import { categoryIcon } from './Sidebar';
import type { VaultRecordView, WorkspaceTab } from '../types';
import { CATEGORY_META } from '../utils';

interface CommandPaletteProps {
  records: VaultRecordView[];
  onClose: () => void;
  onSelectRecord: (recordId: string) => void;
  onNavigate: (ws: WorkspaceTab) => void;
  onNewRecord: () => void;
  onLock: () => void;
}

interface PaletteItem {
  id: string;
  label: string;
  hint: string;
  group: 'Actions' | 'Records';
  run: () => void;
}

export function CommandPalette({
  records,
  onClose,
  onSelectRecord,
  onNavigate,
  onNewRecord,
  onLock
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);

  const items = useMemo<PaletteItem[]>(() => {
    const actions: PaletteItem[] = [
      { id: 'act-new', label: 'New Vault Record', hint: 'Ctrl+N', group: 'Actions', run: () => { onClose(); onNewRecord(); } },
      { id: 'act-radar', label: 'Open Expiry Radar', hint: 'Workspace', group: 'Actions', run: () => { onClose(); onNavigate('radar'); } },
      { id: 'act-redactor', label: 'Open Privacy Redactor', hint: 'Workspace', group: 'Actions', run: () => { onClose(); onNavigate('redactor'); } },
      { id: 'act-security', label: 'Open Security Center', hint: 'Audit & Backup', group: 'Actions', run: () => { onClose(); onNavigate('security'); } },
      { id: 'act-lock', label: 'Lock Vault Immediately', hint: 'Ctrl+L', group: 'Actions', run: () => { onClose(); onLock(); } }
    ];

    const recordItems: PaletteItem[] = records.map(({ record }) => ({
      id: `rec-${record.id}`,
      label: record.title,
      hint: CATEGORY_META[record.category].shortLabel,
      group: 'Records',
      run: () => { onClose(); onSelectRecord(record.id); }
    }));

    const q = query.trim().toLowerCase();
    const combined = [...actions, ...recordItems];
    if (!q) return combined.slice(0, 12);
    return combined.filter((it) => it.label.toLowerCase().includes(q) || it.hint.toLowerCase().includes(q)).slice(0, 16);
  }, [records, query, onClose, onNewRecord, onNavigate, onLock, onSelectRecord]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((i) => (items.length ? (i + 1) % items.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((i) => (items.length ? (i - 1 + items.length) % items.length : 0));
    } else if (e.key === 'Enter' && items[activeIndex]) {
      e.preventDefault();
      items[activeIndex].run();
    } else if (e.key === 'Escape') {
      onClose();
    }
  };

  return (
    <div className="overlay-backdrop" style={{ alignItems: 'flex-start' }} onClick={onClose} role="dialog" aria-modal="true" aria-label="Command Palette">
      <div className="palette-card" onClick={(e) => e.stopPropagation()}>
        <div className="palette-input-wrap">
          <Search size={16} style={{ color: 'var(--ink-muted)' }} />
          <input
            className="palette-input"
            placeholder="Jump to a record, workspace, or action..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            autoFocus
          />
          <span className="kbd-hint">Esc</span>
        </div>
        <div className="palette-results">
          {items.length === 0 ? (
            <div style={{ padding: '20px', textAlign: 'center', color: 'var(--ink-muted)', fontSize: 12.5 }}>
              No matching records or commands.
            </div>
          ) : (
            items.map((item, idx) => {
              const rec = item.id.startsWith('rec-')
                ? records.find((r) => `rec-${r.record.id}` === item.id)?.record
                : null;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`palette-item ${idx === activeIndex ? 'active' : ''}`}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.run}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 9, fontSize: 13 }}>
                    {rec ? categoryIcon(rec.category, 14) :
                      item.id === 'act-new' ? <Plus size={14} /> :
                      item.id === 'act-radar' ? <CalendarClock size={14} /> :
                      item.id === 'act-redactor' ? <Eraser size={14} /> :
                      item.id === 'act-security' ? <ShieldCheck size={14} /> :
                      <Lock size={14} />}
                    {item.label}
                  </span>
                  <span className="kbd-hint">{item.hint}</span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
