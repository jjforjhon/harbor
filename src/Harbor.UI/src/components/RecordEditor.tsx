import { useState, type FormEvent } from 'react';
import { Lock, Plus, Trash2, X } from 'lucide-react';
import type { FieldType, RecordField, RenewalCycle, VaultCategory, VaultRecord } from '../types';
import { CATEGORY_META, CATEGORY_ORDER, buildCategoryTemplateFields, makeId } from '../utils';

interface RecordEditorProps {
  initialRecord: VaultRecord | null;
  defaultCategory?: VaultCategory;
  onSave: (record: VaultRecord) => Promise<void>;
  onClose: () => void;
}

export function RecordEditor({ initialRecord, defaultCategory = 'Identity', onSave, onClose }: RecordEditorProps) {
  const isNew = initialRecord === null;

  const [category, setCategory] = useState<VaultCategory>(initialRecord?.category ?? defaultCategory);
  const [title, setTitle] = useState(initialRecord?.title ?? '');
  const [subtitle, setSubtitle] = useState(initialRecord?.subtitle ?? '');
  const [favorite, setFavorite] = useState(initialRecord?.favorite ?? false);
  const [tagsText, setTagsText] = useState((initialRecord?.tags ?? []).join(', '));
  const [expiryDate, setExpiryDate] = useState(initialRecord?.expiryDate ?? '');
  const [renewalCycle, setRenewalCycle] = useState<RenewalCycle>(initialRecord?.renewalCycle ?? 'None');
  const [renewalAmount, setRenewalAmount] = useState(
    initialRecord?.renewalAmount !== null && initialRecord?.renewalAmount !== undefined
      ? String(initialRecord.renewalAmount)
      : ''
  );
  const [currency, setCurrency] = useState(initialRecord?.currency ?? 'USD');
  const [notes, setNotes] = useState(initialRecord?.notes ?? '');
  const [fields, setFields] = useState<RecordField[]>(() =>
    initialRecord ? initialRecord.fields.map((f) => ({ ...f })) : buildCategoryTemplateFields(defaultCategory)
  );
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const handleCategoryChange = (nextCat: VaultCategory) => {
    setCategory(nextCat);
    if (isNew && fields.every((f) => !f.value.trim())) {
      setFields(buildCategoryTemplateFields(nextCat));
    }
  };

  const addField = (isSecret: boolean) => {
    setFields((prev) => [
      ...prev,
      {
        id: makeId(),
        label: isSecret ? 'Secret Value' : 'New Field',
        value: '',
        isSecret,
        fieldType: isSecret ? 'Secret' : 'Text'
      }
    ]);
  };

  const updateField = (id: string, patch: Partial<RecordField>) => {
    setFields((prev) => prev.map((f) => (f.id === id ? { ...f, ...patch } : f)));
  };

  const removeField = (id: string) => {
    setFields((prev) => prev.filter((f) => f.id !== id));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!title.trim()) {
      setError('Please give this record a title.');
      return;
    }

    let parsedAmount: number | null = null;
    if (renewalAmount.trim()) {
      const n = Number(renewalAmount);
      if (!Number.isFinite(n) || n < 0) {
        setError('Renewal amount must be a valid non-negative number.');
        return;
      }
      parsedAmount = n;
    }

    const now = new Date().toISOString();
    const record: VaultRecord = {
      id: initialRecord?.id ?? '',
      category,
      title: title.trim(),
      subtitle: subtitle.trim(),
      favorite,
      tags: tagsText
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean),
      fields: fields.filter((f) => f.label.trim() || f.value.trim()),
      expiryDate: expiryDate.trim() ? expiryDate.trim() : null,
      renewalCycle,
      renewalAmount: parsedAmount,
      currency: currency.trim().toUpperCase() || 'USD',
      notes,
      attachmentIds: initialRecord?.attachmentIds ?? [],
      createdUtc: initialRecord?.createdUtc ?? now,
      updatedUtc: now
    };

    setSaving(true);
    try {
      await onSave(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save record.');
      setSaving(false);
    }
  };

  return (
    <div className="drawer-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label={isNew ? 'New Record' : 'Edit Record'}>
      <form
        className="drawer-panel"
        onClick={(e) => e.stopPropagation()}
        onSubmit={handleSubmit}
      >
        <div className="drawer-header">
          <div>
            <h2 style={{ margin: 0, fontSize: 15.5, fontWeight: 600 }}>
              {isNew ? 'New Vault Record' : 'Edit Record'}
            </h2>
            <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
              All fields and notes are encrypted with AES-256-GCM before saving.
            </div>
          </div>
          <button type="button" className="btn-icon" onClick={onClose} aria-label="Close editor">
            <X size={16} />
          </button>
        </div>

        <div className="drawer-body">
          {error && <div className="alert alert-danger">{error}</div>}

          <div style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: 10, alignItems: 'end' }}>
            <div>
              <label className="field-label" htmlFor="ed-category">Category</label>
              <select
                id="ed-category"
                className="select"
                value={category}
                onChange={(e) => handleCategoryChange(e.target.value as VaultCategory)}
              >
                {CATEGORY_ORDER.map((c) => (
                  <option key={c} value={c}>{CATEGORY_META[c].label}</option>
                ))}
              </select>
            </div>
            <label className="checkbox-row" style={{ margin: '0 0 8px' }}>
              <input type="checkbox" checked={favorite} onChange={(e) => setFavorite(e.target.checked)} />
              <span>Favorite</span>
            </label>
          </div>

          <div>
            <label className="field-label" htmlFor="ed-title">Title</label>
            <input
              id="ed-title"
              className="input"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Passport, ThinkPad Warranty, Health Insurance"
              autoFocus
            />
          </div>

          <div>
            <label className="field-label" htmlFor="ed-subtitle">Issuer / Vendor / Summary</label>
            <input
              id="ed-subtitle"
              className="input"
              value={subtitle}
              onChange={(e) => setSubtitle(e.target.value)}
              placeholder="Optional short context"
            />
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr 80px', gap: 8 }}>
            <div>
              <label className="field-label" htmlFor="ed-expiry">Expiry / Renewal</label>
              <input
                id="ed-expiry"
                type="date"
                className="input mono"
                value={expiryDate}
                onChange={(e) => setExpiryDate(e.target.value)}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="ed-cycle">Cycle</label>
              <select
                id="ed-cycle"
                className="select"
                value={renewalCycle}
                onChange={(e) => setRenewalCycle(e.target.value as RenewalCycle)}
              >
                <option value="None">One-time / None</option>
                <option value="Monthly">Monthly</option>
                <option value="Quarterly">Quarterly</option>
                <option value="Yearly">Yearly</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="ed-amount">Cost</label>
              <input
                id="ed-amount"
                type="number"
                step="0.01"
                min="0"
                className="input mono"
                value={renewalAmount}
                onChange={(e) => setRenewalAmount(e.target.value)}
                placeholder="0.00"
              />
            </div>
            <div>
              <label className="field-label" htmlFor="ed-currency">Curr.</label>
              <input
                id="ed-currency"
                className="input mono"
                value={currency}
                onChange={(e) => setCurrency(e.target.value)}
                maxLength={6}
              />
            </div>
          </div>

          <div style={{ borderTop: '1px solid var(--line)', paddingTop: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
              <span className="field-label" style={{ margin: 0 }}>Structured Fields</span>
              <div style={{ display: 'flex', gap: 6 }}>
                <button type="button" className="btn btn-sm" onClick={() => addField(false)}>
                  <Plus size={12} /> Field
                </button>
                <button type="button" className="btn btn-sm" onClick={() => addField(true)}>
                  <Lock size={12} /> Secret
                </button>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {fields.map((f) => (
                <div
                  key={f.id}
                  style={{
                    border: '1px solid var(--line)',
                    borderRadius: 'var(--radius-sm)',
                    padding: 9,
                    background: 'var(--surface-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 6
                  }}
                >
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <input
                      className="input"
                      style={{ height: 28, fontSize: 12, flex: 1, background: 'var(--surface)' }}
                      value={f.label}
                      onChange={(e) => updateField(f.id, { label: e.target.value })}
                      placeholder="Label"
                    />
                    <select
                      className="select"
                      style={{ height: 28, fontSize: 11.5, width: 102, background: 'var(--surface)' }}
                      value={f.fieldType}
                      onChange={(e) => {
                        const ft = e.target.value as FieldType;
                        updateField(f.id, { fieldType: ft, isSecret: ft === 'Secret' || ft === 'Code' || f.isSecret });
                      }}
                    >
                      <option value="Text">Text</option>
                      <option value="Secret">Secret</option>
                      <option value="Code">Multi-line</option>
                      <option value="Date">Date</option>
                      <option value="Email">Email</option>
                      <option value="Phone">Phone</option>
                      <option value="Url">URL</option>
                    </select>
                    <button
                      type="button"
                      className={`btn btn-sm ${f.isSecret ? 'btn-primary' : ''}`}
                      style={{ height: 28, padding: '0 7px' }}
                      onClick={() => updateField(f.id, { isSecret: !f.isSecret })}
                      title={f.isSecret ? 'Masked secret field (click to make visible)' : 'Click to mask as secret'}
                    >
                      <Lock size={11} />
                    </button>
                    <button
                      type="button"
                      className="btn-icon"
                      style={{ width: 26, height: 26 }}
                      onClick={() => removeField(f.id)}
                      aria-label="Remove field"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                  {f.fieldType === 'Code' ? (
                    <textarea
                      className="textarea mono"
                      style={{ minHeight: 68, fontSize: 12, background: 'var(--surface)' }}
                      value={f.value}
                      onChange={(e) => updateField(f.id, { value: e.target.value })}
                      placeholder="Recovery codes or multi-line secret"
                    />
                  ) : (
                    <input
                      className={`input ${f.isSecret ? 'mono' : ''}`}
                      style={{ height: 30, fontSize: 12.5, background: 'var(--surface)' }}
                      type={f.fieldType === 'Date' ? 'date' : 'text'}
                      value={f.value}
                      onChange={(e) => updateField(f.id, { value: e.target.value })}
                      placeholder="Value"
                    />
                  )}
                </div>
              ))}
            </div>
          </div>

          <div>
            <label className="field-label" htmlFor="ed-tags">Tags (comma separated)</label>
            <input
              id="ed-tags"
              className="input"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="travel, critical, laptop"
            />
          </div>

          <div>
            <label className="field-label" htmlFor="ed-notes">Private Notes</label>
            <textarea
              id="ed-notes"
              className="textarea"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Renewal instructions, claims process, or recovery reminders..."
            />
          </div>
        </div>

        <div className="drawer-footer">
          <button type="button" className="btn" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            {saving ? 'Encrypting...' : isNew ? 'Save Encrypted Record' : 'Save Changes'}
          </button>
        </div>
      </form>
    </div>
  );
}
