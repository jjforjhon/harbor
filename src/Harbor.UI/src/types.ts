export type VaultCategory =
  | 'Identity'
  | 'Warranties'
  | 'Finance'
  | 'Medical'
  | 'Licenses'
  | 'Documents';

export type RenewalCycle = 'None' | 'Monthly' | 'Quarterly' | 'Yearly';

export type FieldType = 'Text' | 'Secret' | 'Date' | 'Url' | 'Email' | 'Phone' | 'Code';

export interface RecordField {
  id: string;
  label: string;
  value: string;
  isSecret: boolean;
  fieldType: FieldType;
}

export interface VaultRecord {
  id: string;
  category: VaultCategory;
  title: string;
  subtitle: string;
  favorite: boolean;
  tags: string[];
  fields: RecordField[];
  expiryDate: string | null;
  renewalCycle: RenewalCycle;
  renewalAmount: number | null;
  currency: string;
  notes: string;
  attachmentIds: string[];
  createdUtc: string;
  updatedUtc: string;
}

export interface AttachmentMetadata {
  id: string;
  recordId: string;
  originalFileName: string;
  mimeType: string;
  format: string;
  isImage: boolean;
  sizeBytes: number;
  sha256Hex: string;
  createdUtc: string;
}

export interface VaultRecordView {
  record: VaultRecord;
  attachments: AttachmentMetadata[];
}

export interface VaultSettings {
  theme: 'light' | 'dark';
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  blurOnFocusLoss: boolean;
  blockScreenCapture: boolean;
}

export interface VaultStatusDto {
  exists: boolean;
  isUnlocked: boolean;
  dpapiEnabled: boolean;
  lockoutRemainingSeconds: number;
  failedAttempts: number;
  recordCount: number;
  settings: VaultSettings;
}

export interface PassphraseAssessment {
  score: number;
  label: string;
  entropyBits: number;
  estimatedCrackTime: string;
  meetsMinimumPolicy: boolean;
  feedback: string[];
}

export type UrgencyTier = 'Overdue' | 'Urgent14' | 'Soon30' | 'Upcoming90' | 'Healthy' | 'NoDate';

export interface RadarItem {
  recordId: string;
  title: string;
  subtitle: string;
  category: VaultCategory;
  expiryDate: string;
  daysRemaining: number;
  tier: UrgencyTier;
  renewalCycle: RenewalCycle;
  renewalAmount: number | null;
  currency: string;
  monthlyEquivalent: number;
}

export interface CategorySpend {
  category: VaultCategory;
  monthlyAmount: number;
  annualAmount: number;
  activeSubscriptions: number;
}

export interface RadarSummary {
  actionNeededCount: number;
  overdueCount: number;
  urgent14Count: number;
  soon30Count: number;
  monthlyBurn: number;
  annualBurn: number;
  spendByCategory: CategorySpend[];
  timeline: RadarItem[];
}

export interface MetadataFinding {
  category: string;
  label: string;
  preview: string;
  severity: 'high' | 'medium' | 'low';
}

export interface ImageMetadataReport {
  format: string;
  hasSensitiveMetadata: boolean;
  findings: MetadataFinding[];
}

export interface RedactionSessionImage {
  sessionImageId: string;
  fileName: string;
  format: string;
  width: number;
  height: number;
  sizeBytes: number;
  mimeType: string;
  base64: string;
  metadata: ImageMetadataReport;
}

export type RedactionMode = 'Blackout' | 'Pixelate';

export interface RedactionBox {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  mode: RedactionMode;
}

export interface WatermarkOptions {
  enabled: boolean;
  text: string;
  opacity: number;
}

export interface ClipboardStatus {
  active: boolean;
  remainingSeconds: number;
  totalSeconds: number;
  label: string;
}

export interface AuditEntry {
  seq: number;
  utcTimestamp: string;
  eventType: string;
  summary: string;
  prevHash: string;
  entryHash: string;
  entryHmac: string;
}

export interface IntegrityReport {
  isValid: boolean;
  verifiedEntries: number;
  verifiedBlobs: number;
  firstFailureReason: string | null;
  checkedUtc: string;
}

export interface SecuritySummary {
  kdf: string;
  cipher: string;
  networkExposure: string;
  clipboardDefense: string;
  screenShield?: string;
  dpapiEnabled: boolean;
  settings: VaultSettings;
  integrity: IntegrityReport;
}

export type WorkspaceTab = 'vault' | 'radar' | 'redactor' | 'security';
export type CategoryFilter = 'ALL' | 'FAVORITES' | VaultCategory;

export interface ToastMessage {
  id: string;
  kind: 'info' | 'success' | 'error';
  text: string;
}
