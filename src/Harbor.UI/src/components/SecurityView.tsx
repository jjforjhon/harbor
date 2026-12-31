import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Download,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Upload,
  WifiOff,
  X
} from 'lucide-react';
import { rpcCall } from '../rpc';
import type {
  AuditEntry,
  IntegrityReport,
  SecuritySummary,
  VaultSettings,
  VaultStatusDto
} from '../types';
import { formatTimestamp } from '../utils';

interface SecurityViewProps {
  status: VaultStatusDto;
  onStatusUpdated: (status: VaultStatusDto) => void;
  onRecordsChanged: () => Promise<void>;
  onNotify: (kind: 'info' | 'success' | 'error', text: string) => void;
}

export function SecurityView({ status, onStatusUpdated, onRecordsChanged, onNotify }: SecurityViewProps) {
  const [summary, setSummary] = useState<SecuritySummary | null>(null);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);
  const [verifying, setVerifying] = useState(false);

  const [showPassModal, setShowPassModal] = useState(false);
  const [currentPass, setCurrentPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [modalError, setModalError] = useState<string | null>(null);

  const [backupModal, setBackupModal] = useState<'export' | 'import' | null>(null);
  const [backupPass, setBackupPass] = useState('');
  const [backupBusy, setBackupBusy] = useState(false);

  const loadSecurityData = async () => {
    try {
      const [sum, log] = await Promise.all([
        rpcCall<SecuritySummary>('security.getSummary'),
        rpcCall<AuditEntry[]>('security.getAuditLog')
      ]);
      setSummary(sum);
      setAuditLog(log);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to load security status.');
    }
  };

  useEffect(() => {
    void loadSecurityData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleVerifyIntegrity = async () => {
    setVerifying(true);
    try {
      const report = await rpcCall<IntegrityReport>('security.verifyIntegrity');
      setSummary((prev) => (prev ? { ...prev, integrity: report } : prev));
      if (report.isValid) {
        onNotify('success', `Integrity verified: ${report.verifiedEntries} audit entries & ${report.verifiedBlobs} encrypted blob(s).`);
      } else {
        onNotify('error', report.firstFailureReason ?? 'Integrity verification failed.');
      }
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Verification error.');
    } finally {
      setVerifying(false);
    }
  };

  const updateSettings = async (patch: Partial<VaultSettings>) => {
    try {
      const next = await rpcCall<VaultSettings>('vault.updateSettings', {
        ...status.settings,
        ...patch
      });
      onStatusUpdated({ ...status, settings: next });
      onNotify('success', 'Security preferences updated.');
      void loadSecurityData();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to update settings.');
    }
  };

  const toggleDpapi = async () => {
    try {
      const nextStatus = await rpcCall<VaultStatusDto>('vault.setDpapi', { enabled: !status.dpapiEnabled });
      onStatusUpdated(nextStatus);
      onNotify('info', nextStatus.dpapiEnabled ? 'Windows DPAPI quick-unlock enabled.' : 'Windows DPAPI quick-unlock disabled.');
      void loadSecurityData();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to toggle DPAPI quick-unlock.');
    }
  };

  const handleChangePassphrase = async (e: FormEvent) => {
    e.preventDefault();
    setModalError(null);
    if (newPass.length < 10) {
      setModalError('New passphrase must be at least 10 characters.');
      return;
    }
    if (newPass !== confirmPass) {
      setModalError('New passphrases do not match.');
      return;
    }
    try {
      await rpcCall('vault.changePassphrase', { currentPassphrase: currentPass, newPassphrase: newPass });
      setShowPassModal(false);
      setCurrentPass('');
      setNewPass('');
      setConfirmPass('');
      onNotify('success', 'Master passphrase rotated and key envelope re-wrapped.');
      void loadSecurityData();
    } catch (err) {
      setModalError(err instanceof Error ? err.message : 'Passphrase update failed.');
    }
  };

  const handleBackupSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setModalError(null);
    if (backupPass.length < 10) {
      setModalError('Backup password must be at least 10 characters.');
      return;
    }
    setBackupBusy(true);
    try {
      if (backupModal === 'export') {
        const res = await rpcCall<{ exported: boolean; fileName?: string }>('backup.export', { backupPassword: backupPass });
        if (res.exported) {
          onNotify('success', `Encrypted backup saved to "${res.fileName}".`);
          setBackupModal(null);
          setBackupPass('');
        }
      } else if (backupModal === 'import') {
        const res = await rpcCall<{ restored: boolean; importedRecords?: number }>('backup.import', { backupPassword: backupPass });
        if (res.restored) {
          await onRecordsChanged();
          onNotify('success', `Restored ${res.importedRecords ?? 0} record(s) from verified AEAD backup.`);
          setBackupModal(null);
          setBackupPass('');
        }
      }
      void loadSecurityData();
    } catch (err) {
      setModalError(err instanceof Error ? err.message : 'Backup operation failed.');
    } finally {
      setBackupBusy(false);
    }
  };

  return (
    <div className="page-scroll">
      <div className="page-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">Security Center</h1>
            <p className="page-subtitle">
              Live cryptographic posture, auto-lock controls, encrypted backups, and HMAC-chained integrity log.
            </p>
          </div>
          <button type="button" className="btn btn-primary" onClick={handleVerifyIntegrity} disabled={verifying}>
            <RefreshCw size={14} /> {verifying ? 'Verifying...' : 'Verify Integrity Chain'}
          </button>
        </div>

        {/* Integrity alert banner */}
        {summary && (
          <div
            className={`alert ${summary.integrity.isValid ? 'alert-success' : 'alert-danger'}`}
            style={{ marginBottom: 18, alignItems: 'center' }}
          >
            {summary.integrity.isValid ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
            <span>
              {summary.integrity.isValid
                ? `All ${summary.integrity.verifiedEntries} audit log entries and ${summary.integrity.verifiedBlobs} attachment blob(s) passed SHA-256 + HMAC-SHA256 verification.`
                : `INTEGRITY ALERT: ${summary.integrity.firstFailureReason}`}
            </span>
          </div>
        )}

        {/* Security Posture Grid */}
        <div className="posture-grid">
          <div className="posture-item">
            <div className="posture-icon"><KeyRound size={16} /></div>
            <div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>Key Derivation</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)', marginTop: 2 }}>
                {summary?.kdf ?? 'Argon2id (64 MiB · 3 passes · 2 lanes)'}
              </div>
            </div>
          </div>

          <div className="posture-item">
            <div className="posture-icon"><Lock size={16} /></div>
            <div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>Authenticated Encryption</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)', marginTop: 2 }}>
                {summary?.cipher ?? 'AES-256-GCM AEAD + HKDF-SHA256'}
              </div>
            </div>
          </div>

          <div className="posture-item">
            <div className="posture-icon"><WifiOff size={16} /></div>
            <div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>Air-Gapped Runtime</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)', marginTop: 2 }}>
                {summary?.networkExposure ?? "Zero open ports · connect-src 'none'"}
              </div>
            </div>
          </div>

          <div className="posture-item">
            <div className="posture-icon"><ClipboardCheck size={16} /></div>
            <div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>Clipboard &amp; Screen Shield</div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)', marginTop: 2 }}>
                {summary?.screenShield ?? 'WDA_EXCLUDEFROMCAPTURE Active'}
              </div>
            </div>
          </div>
        </div>

        {/* Preferences */}
        <h3 className="section-heading">Protection Settings</h3>
        <div className="card" style={{ marginBottom: 22 }}>
          <div className="setting-row">
            <div>
              <div style={{ fontWeight: 600 }}>Auto-lock on system idle</div>
              <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Zeroes the master encryption key from memory after inactivity.</div>
            </div>
            <select
              className="select"
              style={{ width: 140 }}
              value={status.settings.autoLockMinutes}
              onChange={(e) => updateSettings({ autoLockMinutes: Number(e.target.value) })}
            >
              <option value={1}>1 minute</option>
              <option value={5}>5 minutes</option>
              <option value={15}>15 minutes</option>
              <option value={30}>30 minutes</option>
              <option value={0}>Never</option>
            </select>
          </div>

          <div className="setting-row">
            <div>
              <div style={{ fontWeight: 600 }}>Clipboard auto-clear timer</div>
              <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Wipes copied secrets only if the clipboard hash still matches.</div>
            </div>
            <select
              className="select"
              style={{ width: 140 }}
              value={status.settings.clipboardClearSeconds}
              onChange={(e) => updateSettings({ clipboardClearSeconds: Number(e.target.value) })}
            >
              <option value={10}>10 seconds</option>
              <option value={20}>20 seconds</option>
              <option value={30}>30 seconds</option>
              <option value={60}>60 seconds</option>
            </select>
          </div>

          <div className="setting-row">
            <div>
              <div style={{ fontWeight: 600 }}>Blur vault when window loses focus</div>
              <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Prevents shoulder surfing during Alt+Tab or screen sharing.</div>
            </div>
            <button
              type="button"
              className={`toggle ${status.settings.blurOnFocusLoss ? 'on' : ''}`}
              onClick={() => updateSettings({ blurOnFocusLoss: !status.settings.blurOnFocusLoss })}
              aria-label="Toggle focus blur"
            >
              <span className="toggle-thumb" />
            </button>
          </div>

          <div className="setting-row">
            <div>
              <div style={{ fontWeight: 600 }}>Block screen capture &amp; screenshot tools</div>
              <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Applies Windows WDA_EXCLUDEFROMCAPTURE so screen recorders capture black.</div>
            </div>
            <button
              type="button"
              className={`toggle ${status.settings.blockScreenCapture !== false ? 'on' : ''}`}
              onClick={() => updateSettings({ blockScreenCapture: !(status.settings.blockScreenCapture !== false) })}
              aria-label="Toggle screen capture block"
            >
              <span className="toggle-thumb" />
            </button>
          </div>

          <div className="setting-row">
            <div>
              <div style={{ fontWeight: 600 }}>Windows Account Quick-Unlock (DPAPI)</div>
              <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Stores a user-bound DPAPI copy of your vault key for faster local sign-in.</div>
            </div>
            <button
              type="button"
              className={`toggle ${status.dpapiEnabled ? 'on' : ''}`}
              onClick={toggleDpapi}
              aria-label="Toggle DPAPI quick-unlock"
            >
              <span className="toggle-thumb" />
            </button>
          </div>
        </div>

        {/* Keys & Backup */}
        <h3 className="section-heading">Keys &amp; Encrypted Backups</h3>
        <div className="card" style={{ padding: 16, display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 22 }}>
          <button type="button" className="btn" onClick={() => { setModalError(null); setShowPassModal(true); }}>
            <ShieldCheck size={14} /> Change Master Passphrase
          </button>
          <button type="button" className="btn" onClick={() => { setModalError(null); setBackupPass(''); setBackupModal('export'); }}>
            <Download size={14} /> Export Encrypted .harbor Backup
          </button>
          <button type="button" className="btn" onClick={() => { setModalError(null); setBackupPass(''); setBackupModal('import'); }}>
            <Upload size={14} /> Restore .harbor Backup
          </button>
        </div>

        {/* Audit Log */}
        <h3 className="section-heading">
          <span>Tamper-Evident Audit Log (HMAC-SHA256 Chained)</span>
          <span className="tabular">{auditLog.length} events</span>
        </h3>
        <div className="card" style={{ overflow: 'hidden' }}>
          <table className="audit-table">
            <thead>
              <tr>
                <th style={{ width: 52 }}>#</th>
                <th style={{ width: 160 }}>Timestamp</th>
                <th style={{ width: 185 }}>Event</th>
                <th>Details</th>
                <th style={{ width: 118 }}>HMAC</th>
              </tr>
            </thead>
            <tbody>
              {auditLog.map((e) => (
                <tr key={e.seq}>
                  <td className="mono" style={{ color: 'var(--ink-muted)' }}>{e.seq}</td>
                  <td className="mono" style={{ fontSize: 11, color: 'var(--ink-secondary)' }}>{formatTimestamp(e.utcTimestamp)}</td>
                  <td><span className="badge" style={{ fontFamily: 'var(--font-mono)', fontSize: 10 }}>{e.eventType}</span></td>
                  <td style={{ color: 'var(--ink-secondary)' }}>{e.summary}</td>
                  <td className="mono" style={{ fontSize: 10.5, color: 'var(--accent)' }}>{e.entryHmac.slice(0, 12)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Change Passphrase Modal */}
      {showPassModal && (
        <div className="overlay-backdrop" onClick={() => setShowPassModal(false)} role="dialog" aria-modal="true">
          <form className="modal-card" onClick={(e) => e.stopPropagation()} onSubmit={handleChangePassphrase}>
            <div className="drawer-header">
              <h3 style={{ margin: 0, fontSize: 15 }}>Change Master Passphrase</h3>
              <button type="button" className="btn-icon" onClick={() => setShowPassModal(false)}><X size={15} /></button>
            </div>
            <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 12 }}>
              {modalError && <div className="alert alert-danger">{modalError}</div>}
              <div>
                <label className="field-label">Current Passphrase</label>
                <input type="password" className="input mono" value={currentPass} onChange={(e) => setCurrentPass(e.target.value)} autoFocus />
              </div>
              <div>
                <label className="field-label">New Passphrase (10+ chars)</label>
                <input type="password" className="input mono" value={newPass} onChange={(e) => setNewPass(e.target.value)} />
              </div>
              <div>
                <label className="field-label">Confirm New Passphrase</label>
                <input type="password" className="input mono" value={confirmPass} onChange={(e) => setConfirmPass(e.target.value)} />
              </div>
            </div>
            <div className="drawer-footer">
              <button type="button" className="btn" onClick={() => setShowPassModal(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary">Rotate Key Envelope</button>
            </div>
          </form>
        </div>
      )}

      {/* Backup Export / Import Modal */}
      {backupModal && (
        <div className="overlay-backdrop" onClick={() => setBackupModal(null)} role="dialog" aria-modal="true">
          <form className="modal-card" onClick={(e) => e.stopPropagation()} onSubmit={handleBackupSubmit}>
            <div className="drawer-header">
              <h3 style={{ margin: 0, fontSize: 15 }}>
                {backupModal === 'export' ? 'Export Encrypted Backup' : 'Restore Encrypted Backup'}
              </h3>
              <button type="button" className="btn-icon" onClick={() => setBackupModal(null)}><X size={15} /></button>
            </div>
            <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 12 }}>
              <p style={{ margin: 0, fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                {backupModal === 'export'
                  ? 'Creates a single non-zip AEAD (.harbor) file sealed with Argon2id + AES-256-GCM. Use a strong password you will remember.'
                  : 'Decrypts and authenticates the entire backup before importing any records into your active vault.'}
              </p>
              {modalError && <div className="alert alert-danger">{modalError}</div>}
              <div>
                <label className="field-label">Backup Password (10+ chars)</label>
                <input type="password" className="input mono" value={backupPass} onChange={(e) => setBackupPass(e.target.value)} autoFocus />
              </div>
            </div>
            <div className="drawer-footer">
              <button type="button" className="btn" onClick={() => setBackupModal(null)} disabled={backupBusy}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={backupBusy}>
                {backupBusy ? 'Working...' : backupModal === 'export' ? 'Choose Save Location' : 'Select .harbor File'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
