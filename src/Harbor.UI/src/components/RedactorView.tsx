import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eraser,
  Eye,
  FolderOpen,
  Grid2x2,
  Redo2,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
  Undo2,
  Vault
} from 'lucide-react';
import { rpcCall } from '../rpc';
import type {
  RedactionBox,
  RedactionMode,
  RedactionSessionImage,
  VaultRecordView,
  WatermarkOptions
} from '../types';
import { base64ToBlobUrl, clampRedactionBox, formatBytes, makeId } from '../utils';

interface RedactorViewProps {
  records: VaultRecordView[];
  pendingAttachmentId: string | null;
  onConsumedPendingAttachment: () => void;
  onAttachmentSaved: () => Promise<void>;
  onNotify: (kind: 'info' | 'success' | 'error', text: string) => void;
}

type DragState =
  | { kind: 'draw'; startX: number; startY: number; curX: number; curY: number }
  | { kind: 'move'; boxId: string; offsetX: number; offsetY: number }
  | { kind: 'resize'; boxId: string; startBox: RedactionBox; startX: number; startY: number };

export function RedactorView({
  records,
  pendingAttachmentId,
  onConsumedPendingAttachment,
  onAttachmentSaved,
  onNotify
}: RedactorViewProps) {
  const [image, setImage] = useState<RedactionSessionImage | null>(null);
  const [imgElement, setImgElement] = useState<HTMLImageElement | null>(null);
  const [boxes, setBoxes] = useState<RedactionBox[]>([]);
  const [history, setHistory] = useState<RedactionBox[][]>([]);
  const [future, setFuture] = useState<RedactionBox[][]>([]);
  const [selectedBoxId, setSelectedBoxId] = useState<string | null>(null);
  const [mode, setMode] = useState<RedactionMode>('Blackout');
  const [peekOriginal, setPeekOriginal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [showVaultPicker, setShowVaultPicker] = useState(false);
  const [saveTargetRecordId, setSaveTargetRecordId] = useState<string>('');
  const [showSaveModal, setShowSaveModal] = useState(false);
  const [watermark, setWatermark] = useState<WatermarkOptions>({
    enabled: false,
    text: `FOR VERIFICATION ONLY - ${new Date().toISOString().slice(0, 10)}`,
    opacity: 0.24
  });

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const dragRef = useRef<DragState | null>(null);
  const activeBlobUrlRef = useRef<string | null>(null);
  const [dragPreview, setDragPreview] = useState<RedactionBox | null>(null);

  useEffect(() => {
    return () => {
      if (activeBlobUrlRef.current) {
        URL.revokeObjectURL(activeBlobUrlRef.current);
        activeBlobUrlRef.current = null;
      }
    };
  }, []);

  const vaultImageAttachments = useMemo(
    () =>
      records.flatMap(({ record, attachments }) =>
        attachments
          .filter((a) => a.isImage)
          .map((a) => ({ recordId: record.id, recordTitle: record.title, attachment: a }))
      ),
    [records]
  );

  // Load pending attachment passed from Vault "Redact & Share"
  useEffect(() => {
    if (!pendingAttachmentId) return;
    setBusy(true);
    rpcCall<RedactionSessionImage>('redactor.loadFromAttachment', { attachmentId: pendingAttachmentId })
      .then((res) => applyLoadedImage(res))
      .catch((err) => onNotify('error', err instanceof Error ? err.message : 'Unable to open image.'))
      .finally(() => {
        setBusy(false);
        onConsumedPendingAttachment();
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingAttachmentId]);

  const applyLoadedImage = (sessionImg: RedactionSessionImage) => {
    setImage(sessionImg);
    setBoxes([]);
    setHistory([]);
    setFuture([]);
    setSelectedBoxId(null);
    if (activeBlobUrlRef.current) {
      URL.revokeObjectURL(activeBlobUrlRef.current);
      activeBlobUrlRef.current = null;
    }
    const url = base64ToBlobUrl(sessionImg.base64, sessionImg.mimeType);
    activeBlobUrlRef.current = url;
    const el = new Image();
    el.onload = () => setImgElement(el);
    el.src = url;
  };

  // Keyboard delete for selected region
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.key === 'Delete' || e.key === 'Backspace') && selectedBoxId) {
        const tag = (document.activeElement?.tagName ?? '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
        e.preventDefault();
        commitBoxes(boxes.filter((b) => b.id !== selectedBoxId));
        setSelectedBoxId(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedBoxId, boxes]);

  const commitBoxes = (next: RedactionBox[]) => {
    setHistory((h) => [...h.slice(-24), boxes]);
    setFuture([]);
    setBoxes(next);
  };

  const handleUndo = () => {
    if (history.length === 0) return;
    const prev = history[history.length - 1]!;
    setFuture((f) => [boxes, ...f.slice(0, 24)]);
    setHistory((h) => h.slice(0, -1));
    setBoxes(prev);
  };

  const handleRedo = () => {
    if (future.length === 0) return;
    const next = future[0]!;
    setHistory((h) => [...h.slice(-24), boxes]);
    setFuture((f) => f.slice(1));
    setBoxes(next);
  };

  // Redraw canvas preview (matches C# pixel-destructive export accurately)
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !imgElement || !image) return;
    canvas.width = image.width;
    canvas.height = image.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) return;

    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(imgElement, 0, 0, image.width, image.height);

    if (peekOriginal) return;

    const allBoxes = dragPreview ? [...boxes, dragPreview] : boxes;

    for (const box of allBoxes) {
      const clamped = clampRedactionBox(box, image.width, image.height, 4);
      if (clamped.mode === 'Blackout') {
        ctx.fillStyle = '#0B0B0D';
        ctx.fillRect(clamped.x, clamped.y, clamped.width, clamped.height);
      } else {
        // Real client-side mosaic preview matching native block size
        const blockSize = Math.max(12, Math.min(32, Math.floor(Math.min(image.width, image.height) / 42)));
        const data = ctx.getImageData(clamped.x, clamped.y, clamped.width, clamped.height);
        const px = data.data;
        for (let by = 0; by < clamped.height; by += blockSize) {
          const maxY = Math.min(by + blockSize, clamped.height);
          for (let bx = 0; bx < clamped.width; bx += blockSize) {
            const maxX = Math.min(bx + blockSize, clamped.width);
            let sr = 0, sg = 0, sb = 0, count = 0;
            for (let y = by; y < maxY; y++) {
              for (let x = bx; x < maxX; x++) {
                const i = (y * clamped.width + x) * 4;
                sr += px[i] ?? 0;
                sg += px[i + 1] ?? 0;
                sb += px[i + 2] ?? 0;
                count++;
              }
            }
            if (count === 0) continue;
            ctx.fillStyle = `rgb(${Math.round(sr / count)}, ${Math.round(sg / count)}, ${Math.round(sb / count)})`;
            ctx.fillRect(clamped.x + bx, clamped.y + by, maxX - bx, maxY - by);
          }
        }
      }
    }

    // Diagonal watermark preview
    if (watermark.enabled && watermark.text.trim()) {
      ctx.save();
      ctx.translate(canvas.width / 2, canvas.height / 2);
      ctx.rotate((-28 * Math.PI) / 180);
      const fontSize = Math.max(16, Math.round(Math.min(canvas.width, canvas.height) / 28));
      ctx.font = `600 ${fontSize}px "Cascadia Mono", Consolas, monospace`;
      ctx.fillStyle = `rgba(15, 92, 84, ${Math.min(0.6, Math.max(0.06, watermark.opacity))})`;
      const label = watermark.text.trim().toUpperCase().slice(0, 48);
      const stepX = Math.max(240, ctx.measureText(label).width + 90);
      const stepY = fontSize * 4.2;
      const span = Math.max(canvas.width, canvas.height) * 1.6;
      for (let y = -span; y <= span; y += stepY) {
        const shift = Math.abs(Math.round(y / stepY)) % 2 === 1 ? stepX / 2 : 0;
        for (let x = -span; x <= span; x += stepX) {
          ctx.fillText(label, x + shift, y);
        }
      }
      ctx.restore();
    }

    // Selection outline & resize handle
    if (selectedBoxId) {
      const sel = boxes.find((b) => b.id === selectedBoxId);
      if (sel) {
        ctx.save();
        ctx.strokeStyle = '#2EA396';
        ctx.lineWidth = Math.max(2, image.width / 380);
        ctx.setLineDash([6, 4]);
        ctx.strokeRect(sel.x, sel.y, sel.width, sel.height);
        ctx.setLineDash([]);
        const hs = Math.max(10, image.width / 75);
        ctx.fillStyle = '#2EA396';
        ctx.fillRect(sel.x + sel.width - hs / 2, sel.y + sel.height - hs / 2, hs, hs);
        ctx.restore();
      }
    }
  }, [imgElement, image, boxes, dragPreview, peekOriginal, watermark, selectedBoxId]);

  const toCanvasPoint = (e: React.PointerEvent<HTMLCanvasElement>): { x: number; y: number } => {
    const canvas = canvasRef.current!;
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / Math.max(1, rect.width);
    const scaleY = canvas.height / Math.max(1, rect.height);
    return {
      x: (e.clientX - rect.left) * scaleX,
      y: (e.clientY - rect.top) * scaleY
    };
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!image || e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    const pt = toCanvasPoint(e);
    const handleTol = Math.max(14, image.width / 48);

    // Check resize handle of selected box
    if (selectedBoxId) {
      const sel = boxes.find((b) => b.id === selectedBoxId);
      if (sel && Math.abs(pt.x - (sel.x + sel.width)) <= handleTol && Math.abs(pt.y - (sel.y + sel.height)) <= handleTol) {
        dragRef.current = { kind: 'resize', boxId: sel.id, startBox: sel, startX: pt.x, startY: pt.y };
        return;
      }
    }

    // Hit-test existing boxes (topmost first)
    for (let i = boxes.length - 1; i >= 0; i--) {
      const b = boxes[i]!;
      if (pt.x >= b.x && pt.x <= b.x + b.width && pt.y >= b.y && pt.y <= b.y + b.height) {
        setSelectedBoxId(b.id);
        dragRef.current = { kind: 'move', boxId: b.id, offsetX: pt.x - b.x, offsetY: pt.y - b.y };
        return;
      }
    }

    setSelectedBoxId(null);
    dragRef.current = { kind: 'draw', startX: pt.x, startY: pt.y, curX: pt.x, curY: pt.y };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const drag = dragRef.current;
    if (!drag || !image) return;
    const pt = toCanvasPoint(e);

    if (drag.kind === 'draw') {
      drag.curX = pt.x;
      drag.curY = pt.y;
      setDragPreview({
        id: '__preview__',
        x: Math.min(drag.startX, pt.x),
        y: Math.min(drag.startY, pt.y),
        width: Math.abs(pt.x - drag.startX),
        height: Math.abs(pt.y - drag.startY),
        mode
      });
    } else if (drag.kind === 'move') {
      setBoxes((prev) =>
        prev.map((b) =>
          b.id === drag.boxId
            ? clampRedactionBox({ ...b, x: pt.x - drag.offsetX, y: pt.y - drag.offsetY }, image.width, image.height)
            : b
        )
      );
    } else if (drag.kind === 'resize') {
      const w = Math.max(16, drag.startBox.width + (pt.x - drag.startX));
      const h = Math.max(16, drag.startBox.height + (pt.y - drag.startY));
      setBoxes((prev) =>
        prev.map((b) =>
          b.id === drag.boxId
            ? clampRedactionBox({ ...b, width: w, height: h }, image.width, image.height)
            : b
        )
      );
    }
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const drag = dragRef.current;
    if (!drag || !image) return;
    e.currentTarget.releasePointerCapture(e.pointerId);
    dragRef.current = null;

    if (drag.kind === 'draw') {
      const raw: RedactionBox = {
        id: makeId(),
        x: Math.min(drag.startX, drag.curX),
        y: Math.min(drag.startY, drag.curY),
        width: Math.abs(drag.curX - drag.startX),
        height: Math.abs(drag.curY - drag.startY),
        mode
      };
      setDragPreview(null);
      if (raw.width >= 10 && raw.height >= 10) {
        const clamped = clampRedactionBox(raw, image.width, image.height);
        commitBoxes([...boxes, clamped]);
        setSelectedBoxId(clamped.id);
      }
    }
  };

  const handleOpenFile = async () => {
    setBusy(true);
    try {
      const res = await rpcCall<RedactionSessionImage | null>('redactor.pickImage');
      if (res) applyLoadedImage(res);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to open image.');
    } finally {
      setBusy(false);
    }
  };

  const handleLoadSample = async () => {
    setBusy(true);
    try {
      const res = await rpcCall<RedactionSessionImage>('redactor.loadSample');
      applyLoadedImage(res);
      onNotify('info', 'Loaded synthetic receipt PNG with embedded test metadata.');
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to load sample.');
    } finally {
      setBusy(false);
    }
  };

  const handleLoadVaultAttachment = async (attachmentId: string) => {
    setShowVaultPicker(false);
    setBusy(true);
    try {
      const res = await rpcCall<RedactionSessionImage>('redactor.loadFromAttachment', { attachmentId });
      applyLoadedImage(res);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to load attachment.');
    } finally {
      setBusy(false);
    }
  };

  const handleExportPng = async () => {
    if (!image) return;
    setBusy(true);
    try {
      const res = await rpcCall<{
        exported: boolean;
        fileName?: string;
        boxesApplied?: number;
        metadataChunksBefore?: number;
        metadataChunksAfter?: number;
      }>('redactor.exportPng', {
        sessionImageId: image.sessionImageId,
        boxes: boxes.map(({ x, y, width, height, mode: m }) => ({ x, y, width, height, mode: m })),
        watermark
      });
      if (res.exported) {
        onNotify(
          'success',
          `Exported clean PNG (${res.boxesApplied ?? 0} region(s) flattened, ${res.metadataChunksBefore ?? 0} metadata block(s) stripped, ${res.metadataChunksAfter ?? 0} remaining).`
        );
      }
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveToVault = async () => {
    if (!image || !saveTargetRecordId) return;
    setShowSaveModal(false);
    setBusy(true);
    try {
      const res = await rpcCall<{ metadataChunksBefore: number; metadataChunksAfter: number }>('redactor.saveToVault', {
        recordId: saveTargetRecordId,
        sessionImageId: image.sessionImageId,
        boxes: boxes.map(({ x, y, width, height, mode: m }) => ({ x, y, width, height, mode: m })),
        watermark
      });
      await onAttachmentSaved();
      onNotify('success', `Saved clean redacted PNG to vault (${res.metadataChunksBefore} metadata block(s) stripped).`);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Save to vault failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="redactor-layout">
      {/* Toolbar */}
      <div className="redactor-toolbar">
        <div className="toolbar-group">
          <button type="button" className="btn btn-sm" onClick={handleOpenFile} disabled={busy}>
            <FolderOpen size={13} /> Open Image
          </button>
          <div style={{ position: 'relative' }}>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setShowVaultPicker((v) => !v)}
              disabled={busy || vaultImageAttachments.length === 0}
              title={vaultImageAttachments.length === 0 ? 'No image attachments in vault yet' : 'Load an encrypted attachment'}
            >
              <Vault size={13} /> From Vault
            </button>
            {showVaultPicker && (
              <div
                className="card"
                style={{
                  position: 'absolute',
                  top: '110%',
                  left: 0,
                  minWidth: 260,
                  zIndex: 40,
                  padding: 6,
                  boxShadow: 'var(--shadow-md)'
                }}
              >
                {vaultImageAttachments.map(({ recordTitle, attachment }) => (
                  <button
                    key={attachment.id}
                    type="button"
                    className="palette-item"
                    onClick={() => handleLoadVaultAttachment(attachment.id)}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: 12 }}>{attachment.originalFileName}</div>
                      <div style={{ fontSize: 11, color: 'var(--ink-muted)' }}>{recordTitle}</div>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
          <button type="button" className="btn btn-sm" onClick={handleLoadSample} disabled={busy}>
            <Sparkles size={13} /> Load Sample Receipt
          </button>
        </div>

        <div className="toolbar-group">
          <div className="segmented" role="group" aria-label="Redaction style">
            <button type="button" className={mode === 'Blackout' ? 'active' : ''} onClick={() => setMode('Blackout')}>
              <Square size={12} /> Blackout
            </button>
            <button type="button" className={mode === 'Pixelate' ? 'active' : ''} onClick={() => setMode('Pixelate')}>
              <Grid2x2 size={12} /> Mosaic
            </button>
          </div>
          <button type="button" className="btn-icon" onClick={handleUndo} disabled={history.length === 0} title="Undo">
            <Undo2 size={14} />
          </button>
          <button type="button" className="btn-icon" onClick={handleRedo} disabled={future.length === 0} title="Redo">
            <Redo2 size={14} />
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={!image}
            onPointerDown={() => setPeekOriginal(true)}
            onPointerUp={() => setPeekOriginal(false)}
            onPointerLeave={() => setPeekOriginal(false)}
            title="Hold to compare with original"
          >
            <Eye size={13} /> Peek
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={!image || boxes.length === 0}
            onClick={() => { commitBoxes([]); setSelectedBoxId(null); }}
          >
            Clear
          </button>
        </div>

        <div className="toolbar-group">
          <button
            type="button"
            className="btn btn-sm"
            disabled={!image || busy || records.length === 0}
            onClick={() => {
              setSaveTargetRecordId(records[0]?.record.id ?? '');
              setShowSaveModal(true);
            }}
          >
            Save to Vault
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!image || busy}
            onClick={handleExportPng}
          >
            <Download size={13} /> Export Clean PNG
          </button>
        </div>
      </div>

      {/* Canvas Stage + Right Inspector */}
      <div className="redactor-body">
        <div className="redactor-stage">
          {!image ? (
            <div className="empty-state" style={{ background: 'var(--surface)', border: '1px solid var(--line)', borderRadius: 'var(--radius-lg)', maxWidth: 460, height: 'auto', padding: '40px 32px', boxShadow: 'var(--shadow-sm)' }}>
              <div className="empty-state-icon"><Eraser size={20} /></div>
              <h3>Share-Safe Privacy Redactor</h3>
              <p>
                Drag boxes over ID numbers, barcodes, or addresses to permanently overwrite pixels—and strip hidden EXIF, GPS, and text metadata before exporting a flat PNG.
              </p>
              <div style={{ display: 'flex', gap: 8 }}>
                <button type="button" className="btn btn-primary" onClick={handleOpenFile}>
                  <FolderOpen size={14} /> Open Image
                </button>
                <button type="button" className="btn" onClick={handleLoadSample}>
                  <Sparkles size={14} /> Try Sample Receipt
                </button>
              </div>
            </div>
          ) : (
            <canvas
              ref={canvasRef}
              className="redactor-canvas"
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
            />
          )}
        </div>

        <aside className="redactor-inspector" aria-label="Redaction and metadata inspector">
          {/* File & Metadata Audit */}
          <div>
            <h3 className="section-heading">Hidden Metadata Audit</h3>
            {!image ? (
              <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                Load any PNG, JPEG, BMP, or WebP image to inspect embedded EXIF, GPS, XMP, and text chunks.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="card" style={{ padding: '10px 12px', background: 'var(--surface-subtle)' }}>
                  <div style={{ fontWeight: 600, fontSize: 12, wordBreak: 'break-all' }}>{image.fileName}</div>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)', marginTop: 2 }}>
                    {image.format} · {image.width}×{image.height} · {formatBytes(image.sizeBytes)}
                  </div>
                </div>

                {image.metadata.findings.length === 0 ? (
                  <div className="alert alert-success">
                    <CheckCircle2 size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>No EXIF, GPS, or text metadata chunks found.</span>
                  </div>
                ) : (
                  <>
                    <div className="alert alert-warning">
                      <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                      <span>
                        <strong>{image.metadata.findings.length}</strong> hidden metadata block(s) detected. Export will permanently strip all of them.
                      </span>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      {image.metadata.findings.map((f, idx) => (
                        <div
                          key={`${f.category}-${idx}`}
                          style={{
                            border: '1px solid var(--line)',
                            borderRadius: 'var(--radius-sm)',
                            padding: '7px 9px',
                            fontSize: 11.5
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <span style={{ fontWeight: 600 }}>{f.label}</span>
                            <span className={`badge ${f.severity === 'high' ? 'badge-danger' : 'badge-warning'}`} style={{ fontSize: 9.5, padding: '0 5px' }}>
                              {f.category}
                            </span>
                          </div>
                          <div className="mono" style={{ fontSize: 10.5, color: 'var(--ink-muted)', marginTop: 2, wordBreak: 'break-word' }}>
                            {f.preview}
                          </div>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Watermark */}
          <div style={{ borderTop: '1px solid var(--line)', paddingTop: 16 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
              <span className="section-heading" style={{ margin: 0 }}>Anti-Leak Watermark</span>
              <button
                type="button"
                className={`toggle ${watermark.enabled ? 'on' : ''}`}
                onClick={() => setWatermark((w) => ({ ...w, enabled: !w.enabled }))}
                aria-label="Toggle watermark"
              >
                <span className="toggle-thumb" />
              </button>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, opacity: watermark.enabled ? 1 : 0.55 }}>
              <input
                className="input mono"
                style={{ fontSize: 11.5, height: 30 }}
                value={watermark.text}
                disabled={!watermark.enabled}
                onChange={(e) => setWatermark((w) => ({ ...w, text: e.target.value }))}
                placeholder="FOR VERIFICATION ONLY"
                maxLength={48}
              />
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--ink-muted)', marginBottom: 4 }}>
                  <span>Opacity</span>
                  <span className="mono">{Math.round(watermark.opacity * 100)}%</span>
                </div>
                <input
                  type="range"
                  min={0.1}
                  max={0.45}
                  step={0.02}
                  value={watermark.opacity}
                  disabled={!watermark.enabled}
                  onChange={(e) => setWatermark((w) => ({ ...w, opacity: Number(e.target.value) }))}
                  style={{ width: '100%', accentColor: 'var(--accent)' }}
                />
              </div>
            </div>
          </div>

          {/* Redaction Regions List */}
          <div style={{ borderTop: '1px solid var(--line)', paddingTop: 16 }}>
            <h3 className="section-heading">
              <span>Regions</span>
              <span className="tabular">{boxes.length}</span>
            </h3>
            {boxes.length === 0 ? (
              <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                Click and drag directly on the image to draw a redaction box.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {boxes.map((b, idx) => (
                  <div
                    key={b.id}
                    onClick={() => setSelectedBoxId(b.id)}
                    style={{
                      border: `1px solid ${selectedBoxId === b.id ? 'var(--accent)' : 'var(--line)'}`,
                      background: selectedBoxId === b.id ? 'var(--accent-soft)' : 'var(--surface)',
                      borderRadius: 'var(--radius-sm)',
                      padding: '7px 9px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 6,
                      cursor: 'pointer'
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 12 }}>Region {idx + 1}</div>
                      <div className="mono" style={{ fontSize: 10.5, color: 'var(--ink-muted)' }}>
                        {b.width}×{b.height}px
                      </div>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        style={{ height: 24, fontSize: 10.5, padding: '0 7px' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          commitBoxes(boxes.map((x) => (x.id === b.id ? { ...x, mode: x.mode === 'Blackout' ? 'Pixelate' : 'Blackout' } : x)));
                        }}
                      >
                        {b.mode === 'Blackout' ? 'Black' : 'Mosaic'}
                      </button>
                      <button
                        type="button"
                        className="btn-icon"
                        style={{ width: 24, height: 24, color: 'var(--danger)' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          commitBoxes(boxes.filter((x) => x.id !== b.id));
                          if (selectedBoxId === b.id) setSelectedBoxId(null);
                        }}
                        aria-label="Delete region"
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div style={{ marginTop: 'auto', fontSize: 11, color: 'var(--ink-muted)', display: 'flex', gap: 6, alignItems: 'flex-start' }}>
            <ShieldCheck size={14} style={{ flexShrink: 0, color: 'var(--accent)', marginTop: 1 }} />
            <span>Exported PNGs are re-encoded from raw flattened pixels in native C# with zero hidden chunks—redacted data cannot be recovered.</span>
          </div>
        </aside>
      </div>

      {/* Save-to-Vault Target Modal */}
      {showSaveModal && (
        <div className="overlay-backdrop" onClick={() => setShowSaveModal(false)} role="dialog" aria-modal="true">
          <div className="modal-card" onClick={(e) => e.stopPropagation()} style={{ padding: 20 }}>
            <h3 style={{ margin: '0 0 6px', fontSize: 15 }}>Save Redacted PNG to Vault</h3>
            <p style={{ margin: '0 0 14px', fontSize: 12.5, color: 'var(--ink-secondary)' }}>
              Choose which vault record should receive the flattened, metadata-free attachment.
            </p>
            <select
              className="select"
              value={saveTargetRecordId}
              onChange={(e) => setSaveTargetRecordId(e.target.value)}
            >
              {records.map(({ record }) => (
                <option key={record.id} value={record.id}>{record.title}</option>
              ))}
            </select>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 16 }}>
              <button type="button" className="btn" onClick={() => setShowSaveModal(false)}>Cancel</button>
              <button type="button" className="btn btn-primary" onClick={handleSaveToVault}>Save Encrypted Copy</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
