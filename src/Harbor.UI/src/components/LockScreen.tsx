import { useEffect, useState, type FormEvent } from 'react';
import { Eye, EyeOff, KeyRound, Lock, ShieldCheck, AlertTriangle } from 'lucide-react';
import { BrandMark } from './BrandMark';
import { rpcCall } from '../rpc';
import type { PassphraseAssessment, VaultStatusDto } from '../types';

interface LockScreenProps {
  status: VaultStatusDto;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  onUnlocked: (nextStatus: VaultStatusDto) => void;
  onError: (msg: string) => void;
}

export function LockScreen({ status, theme, onToggleTheme, onUnlocked, onError }: LockScreenProps) {
  const isSetup = !status.exists;
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [seedSamples, setSeedSamples] = useState(true);
  const [busy, setBusy] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [lockoutSec, setLockoutSec] = useState(status.lockoutRemainingSeconds);
  const [assessment, setAssessment] = useState<PassphraseAssessment | null>(null);

  useEffect(() => {
    setLockoutSec(status.lockoutRemainingSeconds);
  }, [status.lockoutRemainingSeconds]);

  useEffect(() => {
    if (lockoutSec <= 0) return;
    const t = window.setInterval(() => {
      setLockoutSec((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => window.clearInterval(t);
  }, [lockoutSec]);

  useEffect(() => {
    if (!isSetup) {
      setAssessment(null);
      return;
    }
    if (!passphrase) {
      setAssessment(null);
      return;
    }
    let active = true;
    const t = window.setTimeout(() => {
      rpcCall<PassphraseAssessment>('passphrase.evaluate', { passphrase })
        .then((res) => {
          if (active) setAssessment(res);
        })
        .catch(() => {
          if (active) setAssessment(null);
        });
    }, 90);
    return () => {
      active = false;
      window.clearTimeout(t);
    };
  }, [isSetup, passphrase]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy || lockoutSec > 0) return;
    setLocalError(null);

    if (isSetup) {
      if (!assessment?.meetsMinimumPolicy) {
        setLocalError(assessment?.feedback[0] ?? 'Passphrase must be at least 10 characters and non-trivial.');
        return;
      }
      if (passphrase !== confirm) {
        setLocalError('Passphrases do not match.');
        return;
      }
    } else if (!passphrase) {
      setLocalError('Enter your master passphrase to unlock.');
      return;
    }

    setBusy(true);
    try {
      const next = isSetup
        ? await rpcCall<VaultStatusDto>('vault.create', { passphrase, seedSampleData: seedSamples })
        : await rpcCall<VaultStatusDto>('vault.unlock', { passphrase });
      setPassphrase('');
      setConfirm('');
      onUnlocked(next);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Authentication failed.';
      setLocalError(message);
      const match = /in (\d+) seconds/i.exec(message);
      if (match && match[1]) {
        setLockoutSec(Number(match[1]));
      }
      onError(message);
    } finally {
      setBusy(false);
    }
  };

  const handleDpapiUnlock = async () => {
    if (busy || lockoutSec > 0) return;
    setBusy(true);
    setLocalError(null);
    try {
      const next = await rpcCall<VaultStatusDto>('vault.unlockDpapi');
      onUnlocked(next);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Windows quick unlock failed.';
      setLocalError(msg);
      onError(msg);
    } finally {
      setBusy(false);
    }
  };

  const activeBars = assessment ? Math.max(1, assessment.score) : 0;

  return (
    <div className="lock-screen">
      <div className="lock-card">
        <div className="lock-brand" style={{ justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <BrandMark size={30} />
            <div>
              <div style={{ fontSize: 15, fontWeight: 600, letterSpacing: '-0.02em', lineHeight: 1.15 }}>
                Harbor
              </div>
              <div style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                Personal Life Vault &amp; Privacy Studio
              </div>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={onToggleTheme}
            title="Switch appearance"
          >
            {theme === 'light' ? 'Dark' : 'Light'}
          </button>
        </div>

        <h1 className="lock-title">
          {isSetup ? 'Create your encrypted vault' : 'Unlock your vault'}
        </h1>
        <p className="lock-subtitle">
          {isSetup
            ? 'Everything stays on this PC inside an Argon2id + AES-256-GCM encrypted SQLite database. There is no cloud account or passphrase recovery.'
            : 'Enter your master passphrase to decrypt your records, expiry radar, and private attachments in memory.'}
        </p>

        {lockoutSec > 0 && (
          <div className="alert alert-warning" style={{ marginBottom: 14 }}>
            <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span className="tabular">
              Vault temporarily locked after repeated failures. Retry in <strong>{lockoutSec}s</strong>.
            </span>
          </div>
        )}

        {localError && lockoutSec === 0 && (
          <div className="alert alert-danger" style={{ marginBottom: 14 }}>
            <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{localError}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
          <div>
            <label className="field-label" htmlFor="master-passphrase">
              Master Passphrase
            </label>
            <div className="input-with-action">
              <input
                id="master-passphrase"
                type={showPass ? 'text' : 'password'}
                className="input mono"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={isSetup ? 'At least 10 characters or 3+ words' : 'Enter master passphrase'}
                autoFocus
                autoComplete="off"
                spellCheck={false}
                disabled={busy || lockoutSec > 0}
              />
              <button
                type="button"
                className="input-action-btn"
                onClick={() => setShowPass((v) => !v)}
                aria-label={showPass ? 'Hide passphrase' : 'Show passphrase'}
              >
                {showPass ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>

            {isSetup && assessment && (
              <div className="strength-meter">
                <div className="strength-bars">
                  {[0, 1, 2, 3].map((idx) => (
                    <div
                      key={idx}
                      className={`strength-bar ${idx < activeBars ? `s-${assessment.score}` : ''}`}
                    />
                  ))}
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--ink-muted)' }}>
                  <span>
                    Strength: <strong style={{ color: 'var(--ink-secondary)' }}>{assessment.label}</strong>
                    {' · '}
                    <span className="tabular">{assessment.entropyBits} bits</span>
                  </span>
                  <span>{assessment.estimatedCrackTime}</span>
                </div>
                {assessment.feedback.length > 0 && !assessment.meetsMinimumPolicy && (
                  <div style={{ fontSize: 11, color: 'var(--warning)', marginTop: 4 }}>
                    {assessment.feedback[0]}
                  </div>
                )}
              </div>
            )}
          </div>

          {isSetup && (
            <div>
              <label className="field-label" htmlFor="confirm-passphrase">
                Confirm Passphrase
              </label>
              <input
                id="confirm-passphrase"
                type={showPass ? 'text' : 'password'}
                className="input mono"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Re-enter master passphrase"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={seedSamples}
                  onChange={(e) => setSeedSamples(e.target.checked)}
                />
                <span>
                  Include 6 clearly labeled sample records and a synthetic receipt PNG so I can try Expiry Radar and the Privacy Redactor right away.
                </span>
              </label>
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary"
            style={{ height: 38, marginTop: 6, width: '100%' }}
            disabled={busy || lockoutSec > 0}
          >
            {isSetup ? <ShieldCheck size={15} /> : <Lock size={15} />}
            {busy ? (isSetup ? 'Deriving Argon2id key...' : 'Decrypting vault...') : isSetup ? 'Initialize Encrypted Vault' : 'Unlock Vault'}
          </button>

          {!isSetup && status.dpapiEnabled && (
            <button
              type="button"
              className="btn"
              style={{ height: 36, width: '100%' }}
              onClick={handleDpapiUnlock}
              disabled={busy || lockoutSec > 0}
            >
              <KeyRound size={14} />
              Quick Unlock with Windows Account (DPAPI)
            </button>
          )}
        </form>

        <div className="lock-meta-footer">
          <span>Argon2id 64 MiB · AES-256-GCM</span>
          <span>Offline only · No telemetry</span>
        </div>
      </div>
    </div>
  );
}
