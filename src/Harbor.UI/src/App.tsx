import { useCallback, useEffect, useMemo, useState } from 'react';
import { EyeOff } from 'lucide-react';
import { CommandPalette } from './components/CommandPalette';
import { LockScreen } from './components/LockScreen';
import { RadarView } from './components/RadarView';
import { RecordEditor } from './components/RecordEditor';
import { RedactorView } from './components/RedactorView';
import { SecurityView } from './components/SecurityView';
import { Sidebar } from './components/Sidebar';
import { StatusBar } from './components/StatusBar';
import { ToastHost } from './components/ToastHost';
import { VaultView } from './components/VaultView';
import { isNativeHostAvailable, rpcCall, subscribeHostEvents } from './rpc';
import type {
  CategoryFilter,
  ClipboardStatus,
  RadarSummary,
  ToastMessage,
  VaultCategory,
  VaultRecord,
  VaultRecordView,
  VaultStatusDto,
  WorkspaceTab
} from './types';
import { CATEGORY_ORDER, makeId } from './utils';

const EMPTY_CLIPBOARD: ClipboardStatus = { active: false, remainingSeconds: 0, totalSeconds: 0, label: '' };

export function App() {
  const [status, setStatus] = useState<VaultStatusDto | null>(null);
  const [initError, setInitError] = useState<string | null>(null);
  const [theme, setTheme] = useState<'light' | 'dark'>('light');
  const [workspace, setWorkspace] = useState<WorkspaceTab>('vault');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('ALL');
  const [records, setRecords] = useState<VaultRecordView[]>([]);
  const [radar, setRadar] = useState<RadarSummary | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editingRecord, setEditingRecord] = useState<VaultRecord | null | undefined>(undefined);
  const [showPalette, setShowPalette] = useState(false);
  const [pendingRedactAttId, setPendingRedactAttId] = useState<string | null>(null);
  const [clipboard, setClipboard] = useState<ClipboardStatus>(EMPTY_CLIPBOARD);
  const [windowFocused, setWindowFocused] = useState(true);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const notify = useCallback((kind: ToastMessage['kind'], text: string) => {
    const id = makeId();
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  }, []);

  // Apply CSS theme attribute + sync native Windows 11 DWM chrome
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    if (isNativeHostAvailable()) {
      void rpcCall('app.setTheme', { theme }).catch(() => {});
    }
  }, [theme]);

  const loadUnlockedData = useCallback(async () => {
    const [list, sum] = await Promise.all([
      rpcCall<VaultRecordView[]>('records.list'),
      rpcCall<RadarSummary>('radar.summary')
    ]);
    setRecords(list);
    setRadar(sum);
    setSelectedId((cur) => cur && list.some((r) => r.record.id === cur) ? cur : list[0]?.record.id ?? null);
  }, []);

  // Initial status fetch
  useEffect(() => {
    if (!isNativeHostAvailable()) {
      setInitError('Harbor must be launched inside the native Harbor.Desktop shell.');
      return;
    }
    rpcCall<VaultStatusDto>('vault.status')
      .then((s) => {
        setStatus(s);
        if (s.settings?.theme === 'dark') setTheme('dark');
        if (s.isUnlocked) {
          void loadUnlockedData();
        }
      })
      .catch((err) => setInitError(err instanceof Error ? err.message : 'Unable to connect to vault core.'));
  }, [loadUnlockedData]);

  // Host event subscription (auto-lock, clipboard tick, focus privacy blur)
  useEffect(() => {
    return subscribeHostEvents((eventName, data) => {
      if (eventName === 'vaultLocked') {
        setRecords([]);
        setRadar(null);
        setSelectedId(null);
        setEditingRecord(undefined);
        setShowPalette(false);
        setClipboard(EMPTY_CLIPBOARD);
        setStatus((prev) => (prev ? { ...prev, isUnlocked: false } : prev));
        notify('info', 'Vault locked and master key cleared from memory.');
      } else if (eventName === 'clipboardTick') {
        setClipboard(data as ClipboardStatus);
      } else if (eventName === 'focusChanged') {
        const d = data as { focused?: boolean };
        setWindowFocused(Boolean(d.focused));
      }
    });
  }, [notify]);

  // Global keyboard shortcuts
  useEffect(() => {
    if (!status?.isUnlocked) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setShowPalette((v) => !v);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        void handleLock();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') {
        e.preventDefault();
        setEditingRecord(null);
      } else if (e.key === 'Escape') {
        if (showPalette) setShowPalette(false);
        else if (editingRecord !== undefined) setEditingRecord(undefined);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status?.isUnlocked, showPalette, editingRecord]);

  const handleUnlocked = async (nextStatus: VaultStatusDto) => {
    setStatus(nextStatus);
    setTheme(nextStatus.settings.theme === 'dark' ? 'dark' : 'light');
    setWorkspace('vault');
    await loadUnlockedData();
  };

  const handleLock = async () => {
    try {
      await rpcCall('vault.lock');
    } catch {
      // ignore
    }
    setRecords([]);
    setRadar(null);
    setSelectedId(null);
    setEditingRecord(undefined);
    setShowPalette(false);
    setClipboard(EMPTY_CLIPBOARD);
    setStatus((prev) => (prev ? { ...prev, isUnlocked: false } : prev));
  };

  const handleToggleTheme = () => {
    const nextTheme: 'light' | 'dark' = theme === 'light' ? 'dark' : 'light';
    setTheme(nextTheme);
    if (status?.isUnlocked) {
      const updated = { ...status.settings, theme: nextTheme };
      setStatus({ ...status, settings: updated });
      void rpcCall('vault.updateSettings', updated).catch(() => {});
    }
  };

  const handleSaveRecord = async (record: VaultRecord) => {
    const saved = await rpcCall<VaultRecordView>('records.save', record);
    await loadUnlockedData();
    setSelectedId(saved.record.id);
    setWorkspace('vault');
    setEditingRecord(undefined);
    notify('success', record.id ? 'Record updated.' : 'Encrypted record saved.');
  };

  const handleDeleteRecord = async (recordId: string) => {
    await rpcCall('records.delete', { recordId });
    await loadUnlockedData();
    notify('info', 'Record deleted.');
  };

  const handleToggleFavorite = async (record: VaultRecord) => {
    await rpcCall('records.save', { ...record, favorite: !record.favorite });
    await loadUnlockedData();
  };

  const handleMarkRenewed = async (recordId: string) => {
    await rpcCall('records.markRenewed', { recordId });
    await loadUnlockedData();
    notify('success', 'Renewal date advanced to next cycle.');
  };

  const handleClearClipboard = () => {
    void rpcCall('clipboard.clear').catch(() => {});
    setClipboard(EMPTY_CLIPBOARD);
  };

  const categoryCounts = useMemo(() => {
    const counts = {} as Record<VaultCategory, number>;
    for (const c of CATEGORY_ORDER) counts[c] = 0;
    for (const { record } of records) {
      counts[record.category] = (counts[record.category] ?? 0) + 1;
    }
    return counts;
  }, [records]);

  const favoriteCount = useMemo(() => records.filter((r) => r.record.favorite).length, [records]);

  if (initError) {
    return (
      <div className="lock-screen">
        <div className="lock-card">
          <h1 className="lock-title">Unable to start Harbor</h1>
          <p className="lock-subtitle">{initError}</p>
        </div>
      </div>
    );
  }

  if (!status) {
    return (
      <div className="lock-screen">
        <div style={{ fontSize: 13, color: 'var(--ink-muted)' }}>Connecting to local encrypted core...</div>
      </div>
    );
  }

  if (!status.isUnlocked) {
    return (
      <>
        <LockScreen
          status={status}
          theme={theme}
          onToggleTheme={handleToggleTheme}
          onUnlocked={handleUnlocked}
          onError={() => {}}
        />
        <ToastHost toasts={toasts} />
      </>
    );
  }

  const defaultEditorCategory: VaultCategory =
    categoryFilter !== 'ALL' && categoryFilter !== 'FAVORITES' ? categoryFilter : 'Identity';

  const showPrivacyCurtain = status.settings.blurOnFocusLoss && !windowFocused;

  return (
    <div className="app-shell">
      <div className="workspace-row">
        <Sidebar
          workspace={workspace}
          onSelectWorkspace={setWorkspace}
          categoryFilter={categoryFilter}
          onSelectCategory={setCategoryFilter}
          totalCount={records.length}
          favoriteCount={favoriteCount}
          categoryCounts={categoryCounts}
          urgentRadarCount={radar?.actionNeededCount ?? 0}
          theme={theme}
          onToggleTheme={handleToggleTheme}
          onOpenPalette={() => setShowPalette(true)}
          onLock={() => void handleLock()}
        />

        <main className="main-content">
          {workspace === 'vault' && (
            <VaultView
              records={records}
              categoryFilter={categoryFilter}
              selectedId={selectedId}
              onSelectId={setSelectedId}
              onCreateNew={() => setEditingRecord(null)}
              onEdit={(rec) => setEditingRecord(rec)}
              onDelete={handleDeleteRecord}
              onToggleFavorite={handleToggleFavorite}
              onMarkRenewed={handleMarkRenewed}
              onAttachmentChanged={loadUnlockedData}
              onRedactAttachment={(attId) => {
                setPendingRedactAttId(attId);
                setWorkspace('redactor');
              }}
              onClipboardUpdated={setClipboard}
              onNotify={notify}
            />
          )}

          {workspace === 'radar' && (
            <RadarView
              summary={radar}
              onOpenRecord={(id) => {
                setSelectedId(id);
                setCategoryFilter('ALL');
                setWorkspace('vault');
              }}
              onMarkRenewed={handleMarkRenewed}
            />
          )}

          {workspace === 'redactor' && (
            <RedactorView
              records={records}
              pendingAttachmentId={pendingRedactAttId}
              onConsumedPendingAttachment={() => setPendingRedactAttId(null)}
              onAttachmentSaved={loadUnlockedData}
              onNotify={notify}
            />
          )}

          {workspace === 'security' && (
            <SecurityView
              status={status}
              onStatusUpdated={setStatus}
              onRecordsChanged={loadUnlockedData}
              onNotify={notify}
            />
          )}
        </main>
      </div>

      <StatusBar
        recordCount={records.length}
        clipboard={clipboard}
        onClearClipboard={handleClearClipboard}
      />

      {editingRecord !== undefined && (
        <RecordEditor
          initialRecord={editingRecord}
          defaultCategory={defaultEditorCategory}
          onSave={handleSaveRecord}
          onClose={() => setEditingRecord(undefined)}
        />
      )}

      {showPalette && (
        <CommandPalette
          records={records}
          onClose={() => setShowPalette(false)}
          onSelectRecord={(id) => {
            setSelectedId(id);
            setCategoryFilter('ALL');
            setWorkspace('vault');
          }}
          onNavigate={setWorkspace}
          onNewRecord={() => setEditingRecord(null)}
          onLock={() => void handleLock()}
        />
      )}

      {showPrivacyCurtain && (
        <div className="privacy-curtain" onClick={() => setWindowFocused(true)}>
          <div className="privacy-curtain-card">
            <EyeOff size={24} style={{ color: 'var(--accent)', marginBottom: 8 }} />
            <div style={{ fontSize: 15, fontWeight: 600 }}>Privacy Shield Active</div>
            <div style={{ fontSize: 12.5, color: 'var(--ink-muted)', marginTop: 4 }}>
              Focus this window to resume viewing decrypted records.
            </div>
          </div>
        </div>
      )}

      <ToastHost toasts={toasts} />
    </div>
  );
}
