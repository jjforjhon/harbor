import { useEffect, useMemo, useRef, useState } from 'react';
import {
  CalendarClock,
  Check,
  Copy,
  Download,
  Eraser,
  Eye,
  EyeOff,
  FileText,
  FolderLock,
  Image as ImageIcon,
  Paperclip,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Star,
  Trash2
} from 'lucide-react';
import { categoryIcon } from './Sidebar';
import { rpcCall } from '../rpc';
import type {
  AttachmentMetadata,
  CategoryFilter,
  ClipboardStatus,
  RecordField,
  VaultCategory,
  VaultRecord,
  VaultRecordView
} from '../types';
import {
  CATEGORY_META,
  base64ToBlobUrl,
  classifyDays,
  daysUntilIsoDate,
  formatBytes,
  formatCurrency,
  formatDaysLabel,
  formatShortDate,
  formatTimestamp
} from '../utils';

interface VaultViewProps {
  records: VaultRecordView[];
  categoryFilter: CategoryFilter;
  selectedId: string | null;
  onSelectId: (id: string | null) => void;
  onCreateNew: () => void;
  onEdit: (record: VaultRecord) => void;
  onDelete: (recordId: string) => Promise<void>;
  onToggleFavorite: (record: VaultRecord) => Promise<void>;
  onMarkRenewed: (recordId: string) => Promise<void>;
  onAttachmentChanged: () => Promise<void>;
  onRedactAttachment: (attachmentId: string) => void;
  onClipboardUpdated: (status: ClipboardStatus) => void;
  onNotify: (kind: 'info' | 'success' | 'error', text: string) => void;
}

export function VaultView({
  records,
  categoryFilter,
  selectedId,
  onSelectId,
  onCreateNew,
  onEdit,
  onDelete,
  onToggleFavorite,
  onMarkRenewed,
  onAttachmentChanged,
  onRedactAttachment,
  onClipboardUpdated,
  onNotify
}: VaultViewProps) {
  const [query, setQuery] = useState('');
  const [sortBy, setSortBy] = useState<'updated' | 'title' | 'expiry'>('updated');
  const [revealedFields, setRevealedFields] = useState<Set<string>>(new Set());
  const [copiedFieldId, setCopiedFieldId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [previews, setPreviews] = useState<Record<string, string>>({});
  const objectUrlsRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    const urls = objectUrlsRef.current;
    return () => {
      for (const u of urls) {
        URL.revokeObjectURL(u);
      }
      urls.clear();
    };
  }, []);

  useEffect(() => {
    setRevealedFields(new Set());
    setConfirmDelete(false);
  }, [selectedId]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = records.filter(({ record }) => {
      if (categoryFilter === 'FAVORITES' && !record.favorite) return false;
      if (categoryFilter !== 'ALL' && categoryFilter !== 'FAVORITES' && record.category !== categoryFilter) {
        return false;
      }
      if (!q) return true;
      return (
        record.title.toLowerCase().includes(q) ||
        record.subtitle.toLowerCase().includes(q) ||
        record.notes.toLowerCase().includes(q) ||
        record.tags.some((t) => t.toLowerCase().includes(q)) ||
        record.fields.some((f) => !f.isSecret && f.value.toLowerCase().includes(q))
      );
    });

    list.sort((a, b) => {
      if (sortBy === 'title') return a.record.title.localeCompare(b.record.title);
      if (sortBy === 'expiry') {
        const da = daysUntilIsoDate(a.record.expiryDate) ?? 999999;
        const db = daysUntilIsoDate(b.record.expiryDate) ?? 999999;
        return da - db;
      }
      return b.record.updatedUtc.localeCompare(a.record.updatedUtc);
    });

    return list;
  }, [records, categoryFilter, query, sortBy]);

  const activeEntry = useMemo(() => {
    if (selectedId) {
      const exact = filtered.find((r) => r.record.id === selectedId) ?? records.find((r) => r.record.id === selectedId);
      if (exact) return exact;
    }
    return filtered[0] ?? null;
  }, [filtered, records, selectedId]);

  // Lazily fetch decrypted thumbnails for image attachments of the selected record
  useEffect(() => {
    if (!activeEntry) return;
    let cancelled = false;
    for (const att of activeEntry.attachments) {
      if (!att.isImage || previews[att.id]) continue;
      rpcCall<{ mimeType: string; base64: string }>('attachments.getPreview', { attachmentId: att.id })
        .then((res) => {
          if (!cancelled && res.base64) {
            const url = base64ToBlobUrl(res.base64, res.mimeType);
            objectUrlsRef.current.add(url);
            setPreviews((prev) => {
              const old = prev[att.id];
              if (old) {
                URL.revokeObjectURL(old);
                objectUrlsRef.current.delete(old);
              }
              return { ...prev, [att.id]: url };
            });
          }
        })
        .catch(() => {
          // Non-fatal thumbnail miss
        });
    }
    return () => {
      cancelled = true;
    };
  }, [activeEntry, previews]);

  const headingLabel =
    categoryFilter === 'ALL'
      ? 'All Records'
      : categoryFilter === 'FAVORITES'
        ? 'Favorites'
        : CATEGORY_META[categoryFilter as VaultCategory].label;

  const toggleReveal = (fieldId: string) => {
    setRevealedFields((prev) => {
      const next = new Set(prev);
      if (next.has(fieldId)) next.delete(fieldId);
      else next.add(fieldId);
      return next;
    });
  };

  const handleCopyField = async (recordId: string, field: RecordField) => {
    try {
      const status = await rpcCall<ClipboardStatus>('records.copySecret', {
        recordId,
        fieldId: field.id,
        label: field.label
      });
      onClipboardUpdated(status);
      setCopiedFieldId(field.id);
      onNotify('success', `Copied "${field.label}" to privacy-excluded clipboard (${status.totalSeconds}s).`);
      window.setTimeout(() => setCopiedFieldId((cur) => (cur === field.id ? null : cur)), 2200);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Copy failed.');
    }
  };

  const handleAddAttachment = async (recordId: string) => {
    try {
      const meta = await rpcCall<AttachmentMetadata | null>('attachments.pickAndAdd', { recordId });
      if (meta) {
        await onAttachmentChanged();
        onNotify('success', `Encrypted and attached "${meta.originalFileName}".`);
      }
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to attach file.');
    }
  };

  const handleExportAttachment = async (att: AttachmentMetadata) => {
    try {
      const res = await rpcCall<{ exported: boolean; fileName?: string }>('attachments.export', {
        attachmentId: att.id
      });
      if (res.exported) {
        onNotify('success', `Exported "${res.fileName ?? att.originalFileName}".`);
      }
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Export failed.');
    }
  };

  const handleDeleteAttachment = async (att: AttachmentMetadata) => {
    try {
      await rpcCall('attachments.delete', { attachmentId: att.id });
      setPreviews((prev) => {
        const next = { ...prev };
        const old = next[att.id];
        if (old) {
          URL.revokeObjectURL(old);
          objectUrlsRef.current.delete(old);
        }
        delete next[att.id];
        return next;
      });
      await onAttachmentChanged();
      onNotify('info', `Removed "${att.originalFileName}".`);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Delete failed.');
    }
  };

  const activeDays = activeEntry ? daysUntilIsoDate(activeEntry.record.expiryDate) : null;
  const activeTier = classifyDays(activeDays);

  return (
    <div className="vault-layout">
      {/* Record List Pane */}
      <section className="record-list-pane" aria-label="Vault records list">
        <div className="pane-header">
          <div className="pane-header-row">
            <h2 className="pane-title">{headingLabel}</h2>
            <button type="button" className="btn btn-primary btn-sm" onClick={onCreateNew}>
              <Plus size={13} /> New
            </button>
          </div>
          <div className="search-box">
            <Search size={13} className="search-icon" />
            <input
              className="input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter records, tags, notes..."
              aria-label="Filter records"
            />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 11, color: 'var(--ink-muted)' }}>
            <span className="tabular">{filtered.length} shown</span>
            <select
              className="select"
              style={{ width: 'auto', height: 24, padding: '0 6px', fontSize: 11, background: 'transparent', borderColor: 'transparent' }}
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as 'updated' | 'title' | 'expiry')}
              aria-label="Sort records"
            >
              <option value="updated">Sort: Recently updated</option>
              <option value="title">Sort: Title A–Z</option>
              <option value="expiry">Sort: Expiry soonest</option>
            </select>
          </div>
        </div>

        <div className="record-list">
          {filtered.length === 0 ? (
            <div className="empty-state" style={{ padding: '32px 16px' }}>
              <div className="empty-state-icon"><FolderLock size={18} /></div>
              <h3>No matching records</h3>
              <p>{query ? 'Try clearing your filter query.' : 'Add your first encrypted ID, warranty, or recovery key.'}</p>
              {!query && (
                <button type="button" className="btn btn-primary btn-sm" onClick={onCreateNew}>
                  <Plus size={13} /> Create Record
                </button>
              )}
            </div>
          ) : (
            filtered.map(({ record, attachments }) => {
              const isSelected = activeEntry?.record.id === record.id;
              const days = daysUntilIsoDate(record.expiryDate);
              const tier = classifyDays(days);
              return (
                <button
                  key={record.id}
                  type="button"
                  className={`record-item ${isSelected ? 'selected' : ''}`}
                  onClick={() => onSelectId(record.id)}
                >
                  <div className="record-item-top">
                    <span className="record-item-title">{record.title}</span>
                    {record.favorite && <Star size={12} fill="var(--warning)" color="var(--warning)" style={{ flexShrink: 0 }} />}
                  </div>
                  {record.subtitle && <div className="record-item-sub">{record.subtitle}</div>}
                  <div className="record-item-meta">
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      {categoryIcon(record.category, 11)}
                      {CATEGORY_META[record.category].shortLabel}
                    </span>
                    {days !== null && (
                      <span
                        className={`tabular ${
                          tier === 'Overdue' || tier === 'Urgent14'
                            ? 'badge badge-danger'
                            : tier === 'Soon30'
                              ? 'badge badge-warning'
                              : ''
                        }`}
                        style={tier === 'Overdue' || tier === 'Urgent14' || tier === 'Soon30' ? { padding: '0 6px', fontSize: 10 } : undefined}
                      >
                        {formatDaysLabel(days)}
                      </span>
                    )}
                    {attachments.length > 0 && (
                      <span style={{ marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 3 }}>
                        <Paperclip size={11} />
                        {attachments.length}
                      </span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </section>

      {/* Detail Inspector Pane */}
      <section className="detail-pane" aria-label="Record details">
        {!activeEntry ? (
          <div className="empty-state">
            <div className="empty-state-icon"><FolderLock size={20} /></div>
            <h3>Select a record to inspect</h3>
            <p>Sensitive values stay masked until you reveal them and copy cleanly into the privacy-excluded Windows clipboard.</p>
          </div>
        ) : (
          <div className="detail-container">
            <div className="detail-header">
              <div style={{ minWidth: 0 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="badge badge-accent">
                    {categoryIcon(activeEntry.record.category, 12)}
                    {CATEGORY_META[activeEntry.record.category].label}
                  </span>
                  {activeEntry.record.tags.map((tag) => (
                    <span key={tag} className="badge">#{tag}</span>
                  ))}
                </div>
                <h1 className="detail-title">{activeEntry.record.title}</h1>
                {activeEntry.record.subtitle && (
                  <p className="detail-subtitle">{activeEntry.record.subtitle}</p>
                )}
              </div>

              <div className="detail-actions">
                <button
                  type="button"
                  className="btn-icon"
                  onClick={() => onToggleFavorite(activeEntry.record)}
                  title={activeEntry.record.favorite ? 'Remove from favorites' : 'Mark as favorite'}
                >
                  <Star
                    size={16}
                    fill={activeEntry.record.favorite ? 'var(--warning)' : 'none'}
                    color={activeEntry.record.favorite ? 'var(--warning)' : 'currentColor'}
                  />
                </button>
                <button type="button" className="btn btn-sm" onClick={() => onEdit(activeEntry.record)}>
                  <Pencil size={13} /> Edit
                </button>
                {confirmDelete ? (
                  <div style={{ display: 'flex', gap: 4 }}>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={async () => {
                        await onDelete(activeEntry.record.id);
                        setConfirmDelete(false);
                      }}
                    >
                      Confirm Delete
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => setConfirmDelete(false)}>Cancel</button>
                  </div>
                ) : (
                  <button
                    type="button"
                    className="btn-icon"
                    onClick={() => setConfirmDelete(true)}
                    title="Delete record"
                    style={{ color: 'var(--danger)' }}
                  >
                    <Trash2 size={15} />
                  </button>
                )}
              </div>
            </div>

            {activeEntry.record.expiryDate && activeDays !== null && (
              <div
                className="expiry-banner"
                style={{
                  borderColor:
                    activeTier === 'Overdue' || activeTier === 'Urgent14'
                      ? 'var(--danger-border)'
                      : activeTier === 'Soon30'
                        ? 'var(--warning-border)'
                        : 'var(--line)',
                  background:
                    activeTier === 'Overdue' || activeTier === 'Urgent14'
                      ? 'var(--danger-soft)'
                      : activeTier === 'Soon30'
                        ? 'var(--warning-soft)'
                        : 'var(--surface)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <CalendarClock size={16} />
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 12.5 }} className="tabular">
                      {formatDaysLabel(activeDays)} — {formatShortDate(activeEntry.record.expiryDate)}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>
                      {activeEntry.record.renewalCycle !== 'None'
                        ? `${activeEntry.record.renewalCycle} cycle${activeEntry.record.renewalAmount ? ` · ${formatCurrency(activeEntry.record.renewalAmount, activeEntry.record.currency)}` : ''}`
                        : 'One-time expiration date'}
                    </div>
                  </div>
                </div>
                {activeEntry.record.renewalCycle !== 'None' && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onMarkRenewed(activeEntry.record.id)}
                  >
                    <RefreshCw size={12} /> Mark Renewed
                  </button>
                )}
              </div>
            )}

            {/* Structured Fields */}
            <div className="detail-section">
              <h3 className="section-heading">Encrypted Fields</h3>
              <div className="card field-list">
                {activeEntry.record.fields.length === 0 ? (
                  <div style={{ padding: 16, fontSize: 12.5, color: 'var(--ink-muted)' }}>
                    No structured fields stored yet. Click Edit to add serials, policy IDs, or recovery codes.
                  </div>
                ) : (
                  activeEntry.record.fields.map((field) => {
                    const isMasked = field.isSecret && !revealedFields.has(field.id);
                    const isCopied = copiedFieldId === field.id;
                    return (
                      <div key={field.id} className="field-row">
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div className="field-row-label">{field.label}</div>
                          <div className={`field-row-value selectable ${field.isSecret || field.fieldType === 'Code' ? 'mono' : ''}`}>
                            {field.value ? (isMasked ? '••••••••••••' : field.value) : <span style={{ color: 'var(--ink-muted)' }}>Empty</span>}
                          </div>
                        </div>
                        <div className="field-row-actions">
                          {field.isSecret && field.value && (
                            <button
                              type="button"
                              className="btn-icon"
                              onClick={() => toggleReveal(field.id)}
                              title={isMasked ? 'Reveal value' : 'Mask value'}
                            >
                              {isMasked ? <Eye size={14} /> : <EyeOff size={14} />}
                            </button>
                          )}
                          {field.value && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => handleCopyField(activeEntry.record.id, field)}
                              title="Copy via Windows privacy-excluded clipboard"
                            >
                              {isCopied ? <Check size={12} style={{ color: 'var(--accent)' }} /> : <Copy size={12} />}
                              {isCopied ? 'Copied' : 'Copy'}
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Notes */}
            {activeEntry.record.notes && (
              <div className="detail-section">
                <h3 className="section-heading">Notes</h3>
                <div className="card" style={{ padding: '14px 16px', whiteSpace: 'pre-wrap', lineHeight: 1.55 }} >
                  <span className="selectable">{activeEntry.record.notes}</span>
                </div>
              </div>
            )}

            {/* Attachments */}
            <div className="detail-section">
              <div className="section-heading">
                <span>Encrypted Attachments ({activeEntry.attachments.length})</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => handleAddAttachment(activeEntry.record.id)}
                >
                  <Plus size={12} /> Attach File
                </button>
              </div>
              {activeEntry.attachments.length === 0 ? (
                <div className="card" style={{ padding: '18px 16px', color: 'var(--ink-muted)', fontSize: 12.5 }}>
                  Attach ID photos, warranty receipts, or PDFs. Files are verified by binary signature and encrypted separately as <span className="mono">.hblob</span> files.
                </div>
              ) : (
                <div className="attachment-grid">
                  {activeEntry.attachments.map((att) => (
                    <div key={att.id} className="attachment-card">
                      <div className="attachment-preview-box">
                        {att.isImage && previews[att.id] ? (
                          <img src={previews[att.id]} alt={att.originalFileName} />
                        ) : att.isImage ? (
                          <ImageIcon size={24} />
                        ) : (
                          <FileText size={24} />
                        )}
                      </div>
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600, fontSize: 12.5, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {att.originalFileName}
                        </div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                          {att.format} · {formatBytes(att.sizeBytes)}
                        </div>
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {att.isImage && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            style={{ flex: 1 }}
                            onClick={() => onRedactAttachment(att.id)}
                          >
                            <Eraser size={12} /> Redact &amp; Share
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => handleExportAttachment(att)}
                          title="Export decrypted copy"
                        >
                          <Download size={12} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => handleDeleteAttachment(att)}
                          title="Delete attachment"
                          style={{ color: 'var(--danger)' }}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div style={{ marginTop: 28, fontSize: 11, color: 'var(--ink-muted)', display: 'flex', justifyContent: 'space-between' }}>
              <span>Created {formatTimestamp(activeEntry.record.createdUtc)}</span>
              <span>Updated {formatTimestamp(activeEntry.record.updatedUtc)}</span>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
