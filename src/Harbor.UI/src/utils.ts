import type { RecordField, RedactionBox, UrgencyTier, VaultCategory } from './types';

export const CATEGORY_META: Record<
  VaultCategory,
  { label: string; shortLabel: string; description: string }
> = {
  Identity: {
    label: 'Identity & Travel',
    shortLabel: 'Identity',
    description: 'Passports, national IDs, visas, driver licenses'
  },
  Warranties: {
    label: 'Warranties & Assets',
    shortLabel: 'Warranties',
    description: 'Electronics, serial numbers, receipts, protection plans'
  },
  Finance: {
    label: 'Finance & Subscriptions',
    shortLabel: 'Finance',
    description: 'Recurring plans, domains, cards, tax documents'
  },
  Medical: {
    label: 'Medical & Emergency',
    shortLabel: 'Medical',
    description: 'Insurance cards, allergies, prescriptions, ICE contacts'
  },
  Licenses: {
    label: 'Licenses & Recovery',
    shortLabel: 'Licenses',
    description: 'Software keys, 2FA backup codes, Wi-Fi & server notes'
  },
  Documents: {
    label: 'Documents & Notes',
    shortLabel: 'Documents',
    description: 'Leases, contracts, certificates, private records'
  }
};

export const CATEGORY_ORDER: VaultCategory[] = [
  'Identity',
  'Warranties',
  'Finance',
  'Medical',
  'Licenses',
  'Documents'
];

export function makeId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

export function buildCategoryTemplateFields(category: VaultCategory): RecordField[] {
  const mk = (label: string, fieldType: RecordField['fieldType'], isSecret = false): RecordField => ({
    id: makeId(),
    label,
    value: '',
    isSecret,
    fieldType
  });

  switch (category) {
    case 'Identity':
      return [mk('Document Number', 'Secret', true), mk('Holder Name', 'Text'), mk('Issuing Authority', 'Text'), mk('Issued On', 'Date')];
    case 'Warranties':
      return [mk('Serial Number', 'Secret', true), mk('Order Number', 'Text'), mk('Purchase Date', 'Date'), mk('Support Phone', 'Phone')];
    case 'Finance':
      return [mk('Account Email', 'Email'), mk('Reference / Policy #', 'Text'), mk('Last 4 / Code', 'Secret', true)];
    case 'Medical':
      return [mk('Policy ID', 'Secret', true), mk('Blood Group', 'Text'), mk('Known Allergies', 'Text'), mk('Emergency Contact', 'Phone')];
    case 'Licenses':
      return [mk('License / Recovery Key', 'Code', true), mk('Account / Email', 'Email'), mk('Portal URL', 'Url')];
    case 'Documents':
      return [mk('Reference Number', 'Text'), mk('Issued By', 'Text'), mk('Sensitive Note', 'Secret', true)];
  }
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatCurrency(amount: number, currency = 'USD'): string {
  try {
    return new Intl.NumberFormat(undefined, {
      style: 'currency',
      currency,
      maximumFractionDigits: 2
    }).format(amount);
  } catch {
    return `${currency} ${amount.toFixed(2)}`;
  }
}

export function daysUntilIsoDate(isoDate: string | null | undefined, nowDate?: Date): number | null {
  if (!isoDate) return null;
  const parts = isoDate.split('-').map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isFinite(n))) return null;
  const year = parts[0]!;
  const month = parts[1]!;
  const day = parts[2]!;
  const targetUtc = Date.UTC(year, month - 1, day);
  const now = nowDate ?? new Date();
  const todayUtc = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate());
  return Math.round((targetUtc - todayUtc) / 86_400_000);
}

export function classifyDays(days: number | null): UrgencyTier {
  if (days === null) return 'NoDate';
  if (days < 0) return 'Overdue';
  if (days <= 14) return 'Urgent14';
  if (days <= 30) return 'Soon30';
  if (days <= 90) return 'Upcoming90';
  return 'Healthy';
}

export function formatDaysLabel(days: number): string {
  if (days < 0) {
    const abs = Math.abs(days);
    return `${abs}d overdue`;
  }
  if (days === 0) return 'Due today';
  if (days === 1) return 'Due tomorrow';
  if (days < 60) return `${days}d left`;
  const months = Math.round(days / 30);
  if (months < 18) return `${months} mo left`;
  const years = (days / 365).toFixed(1).replace(/\.0$/, '');
  return `${years} yr left`;
}

export function formatTimestamp(isoUtc: string): string {
  const date = new Date(isoUtc);
  if (Number.isNaN(date.getTime())) return isoUtc;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
}

export function formatShortDate(isoDate: string): string {
  const parts = isoDate.split('-').map(Number);
  if (parts.length !== 3) return isoDate;
  const date = new Date(parts[0]!, parts[1]! - 1, parts[2]!);
  if (Number.isNaN(date.getTime())) return isoDate;
  return date.toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric'
  });
}

export function clampRedactionBox(
  box: RedactionBox,
  imageWidth: number,
  imageHeight: number,
  minSize = 10
): RedactionBox {
  const maxW = Math.max(minSize, imageWidth);
  const maxH = Math.max(minSize, imageHeight);
  const w = Math.min(Math.max(box.width, minSize), maxW);
  const h = Math.min(Math.max(box.height, minSize), maxH);
  const x = Math.min(Math.max(box.x, 0), Math.max(0, imageWidth - w));
  const y = Math.min(Math.max(box.y, 0), Math.max(0, imageHeight - h));
  return {
    ...box,
    x: Math.round(x),
    y: Math.round(y),
    width: Math.round(w),
    height: Math.round(h)
  };
}

export function base64ToBlobUrl(base64: string, mimeType: string): string {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: mimeType });
  return URL.createObjectURL(blob);
}
