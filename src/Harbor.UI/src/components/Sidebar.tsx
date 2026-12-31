import {
  CalendarClock,
  CreditCard,
  Eraser,
  FileText,
  FolderLock,
  HeartPulse,
  IdCard,
  KeyRound,
  Lock,
  Moon,
  Search,
  ShieldCheck,
  Star,
  Sun,
  Wrench
} from 'lucide-react';
import { BrandMark } from './BrandMark';
import type { CategoryFilter, VaultCategory, WorkspaceTab } from '../types';
import { CATEGORY_META, CATEGORY_ORDER } from '../utils';

interface SidebarProps {
  workspace: WorkspaceTab;
  onSelectWorkspace: (ws: WorkspaceTab) => void;
  categoryFilter: CategoryFilter;
  onSelectCategory: (cat: CategoryFilter) => void;
  totalCount: number;
  favoriteCount: number;
  categoryCounts: Record<VaultCategory, number>;
  urgentRadarCount: number;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  onOpenPalette: () => void;
  onLock: () => void;
}

export function categoryIcon(category: VaultCategory, size = 15) {
  switch (category) {
    case 'Identity':
      return <IdCard size={size} className="nav-icon" />;
    case 'Warranties':
      return <Wrench size={size} className="nav-icon" />;
    case 'Finance':
      return <CreditCard size={size} className="nav-icon" />;
    case 'Medical':
      return <HeartPulse size={size} className="nav-icon" />;
    case 'Licenses':
      return <KeyRound size={size} className="nav-icon" />;
    case 'Documents':
      return <FileText size={size} className="nav-icon" />;
  }
}

export function Sidebar({
  workspace,
  onSelectWorkspace,
  categoryFilter,
  onSelectCategory,
  totalCount,
  favoriteCount,
  categoryCounts,
  urgentRadarCount,
  theme,
  onToggleTheme,
  onOpenPalette,
  onLock
}: SidebarProps) {
  const selectCategory = (cat: CategoryFilter) => {
    onSelectWorkspace('vault');
    onSelectCategory(cat);
  };

  return (
    <aside className="sidebar" aria-label="Main navigation">
      <div style={{ display: 'flex', alignItems: 'center', gap: 9, padding: '2px 8px 12px' }}>
        <BrandMark size={26} />
        <div style={{ minWidth: 0 }}>
          <div style={{ fontSize: 13.5, fontWeight: 600, letterSpacing: '-0.02em', lineHeight: 1.15 }}>
            Harbor
          </div>
          <div style={{ fontSize: 10.5, color: 'var(--ink-muted)' }}>Local encrypted workspace</div>
        </div>
      </div>

      <button
        type="button"
        className="btn"
        style={{ width: '100%', justifyContent: 'space-between', height: 31, marginBottom: 4, background: 'var(--surface)' }}
        onClick={onOpenPalette}
      >
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, color: 'var(--ink-muted)', fontSize: 12 }}>
          <Search size={13} />
          Quick jump...
        </span>
        <span className="kbd-hint">Ctrl+K</span>
      </button>

      <div className="sidebar-scroll">
        <div className="sidebar-section-label">Workspace</div>
        <div className="sidebar-nav-group">
          <button
            type="button"
            className={`nav-item ${workspace === 'vault' && categoryFilter === 'ALL' ? 'active' : ''}`}
            onClick={() => selectCategory('ALL')}
          >
            <FolderLock size={15} className="nav-icon" />
            <span className="nav-item-label">Vault</span>
            <span className="nav-count">{totalCount}</span>
          </button>

          <button
            type="button"
            className={`nav-item ${workspace === 'radar' ? 'active' : ''}`}
            onClick={() => onSelectWorkspace('radar')}
          >
            <CalendarClock size={15} className="nav-icon" />
            <span className="nav-item-label">Expiry Radar</span>
            {urgentRadarCount > 0 && <span className="nav-pill-urgent">{urgentRadarCount}</span>}
          </button>

          <button
            type="button"
            className={`nav-item ${workspace === 'redactor' ? 'active' : ''}`}
            onClick={() => onSelectWorkspace('redactor')}
          >
            <Eraser size={15} className="nav-icon" />
            <span className="nav-item-label">Privacy Redactor</span>
          </button>

          <button
            type="button"
            className={`nav-item ${workspace === 'security' ? 'active' : ''}`}
            onClick={() => onSelectWorkspace('security')}
          >
            <ShieldCheck size={15} className="nav-icon" />
            <span className="nav-item-label">Security Center</span>
          </button>
        </div>

        <div className="sidebar-section-label">Categories</div>
        <div className="sidebar-nav-group">
          <button
            type="button"
            className={`nav-item ${workspace === 'vault' && categoryFilter === 'FAVORITES' ? 'active' : ''}`}
            onClick={() => selectCategory('FAVORITES')}
          >
            <Star size={15} className="nav-icon" />
            <span className="nav-item-label">Favorites</span>
            <span className="nav-count">{favoriteCount}</span>
          </button>

          {CATEGORY_ORDER.map((cat) => (
            <button
              key={cat}
              type="button"
              className={`nav-item ${workspace === 'vault' && categoryFilter === cat ? 'active' : ''}`}
              onClick={() => selectCategory(cat)}
            >
              {categoryIcon(cat)}
              <span className="nav-item-label">{CATEGORY_META[cat].shortLabel}</span>
              <span className="nav-count">{categoryCounts[cat] ?? 0}</span>
            </button>
          ))}
        </div>
      </div>

      <div className="sidebar-footer">
        <button type="button" className="nav-item" onClick={onToggleTheme}>
          {theme === 'light' ? <Moon size={15} className="nav-icon" /> : <Sun size={15} className="nav-icon" />}
          <span className="nav-item-label">{theme === 'light' ? 'Dark Mode' : 'Light Mode'}</span>
        </button>
        <button type="button" className="nav-item" onClick={onLock}>
          <Lock size={15} className="nav-icon" />
          <span className="nav-item-label">Lock Vault</span>
          <span className="kbd-hint">Ctrl+L</span>
        </button>
      </div>
    </aside>
  );
}
