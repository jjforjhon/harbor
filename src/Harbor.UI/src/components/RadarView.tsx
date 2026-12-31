import { CalendarClock, ArrowUpRight, RefreshCw } from 'lucide-react';
import { categoryIcon } from './Sidebar';
import type { RadarSummary, UrgencyTier } from '../types';
import { CATEGORY_META, formatCurrency, formatDaysLabel, formatShortDate } from '../utils';

interface RadarViewProps {
  summary: RadarSummary | null;
  onOpenRecord: (recordId: string) => void;
  onMarkRenewed: (recordId: string) => Promise<void>;
}

const GROUP_LABELS: { tier: UrgencyTier; title: string }[] = [
  { tier: 'Overdue', title: 'Overdue' },
  { tier: 'Urgent14', title: 'Due within 14 days' },
  { tier: 'Soon30', title: 'Due within 30 days' },
  { tier: 'Upcoming90', title: 'Upcoming (31–90 days)' },
  { tier: 'Healthy', title: 'Later (90+ days)' }
];

export function RadarView({ summary, onOpenRecord, onMarkRenewed }: RadarViewProps) {
  if (!summary) {
    return (
      <div className="empty-state">
        <div className="empty-state-icon"><CalendarClock size={20} /></div>
        <h3>Calculating expiry radar...</h3>
      </div>
    );
  }

  const maxCategoryAnnual = Math.max(
    1,
    ...summary.spendByCategory.map((s) => s.annualAmount)
  );

  return (
    <div className="page-scroll">
      <div className="page-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">Expiry &amp; Renewal Radar</h1>
            <p className="page-subtitle">
              Track expiring IDs, warranties, and recurring subscriptions locally—before they catch you off guard.
            </p>
          </div>
        </div>

        {/* Calm Swiss Editorial KPI Strip */}
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">Action Needed (30 days)</div>
            <div className="kpi-value" style={{ color: summary.actionNeededCount > 0 ? 'var(--warning)' : 'var(--ink)' }}>
              {summary.actionNeededCount}
            </div>
            <div className="kpi-caption tabular">
              {summary.overdueCount} overdue · {summary.urgent14Count} within 14d · {summary.soon30Count} within 30d
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">Est. Monthly Renewals</div>
            <div className="kpi-value">{formatCurrency(summary.monthlyBurn)}</div>
            <div className="kpi-caption">Normalized across monthly, quarterly &amp; annual items</div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">Est. Annual Spend</div>
            <div className="kpi-value">{formatCurrency(summary.annualBurn)}</div>
            <div className="kpi-caption tabular">
              {summary.spendByCategory.reduce((acc, s) => acc + s.activeSubscriptions, 0)} active tracked costs
            </div>
          </div>
        </div>

        {/* Spend breakdown */}
        {summary.spendByCategory.length > 0 && (
          <div style={{ marginBottom: 24 }}>
            <h3 className="section-heading">Annual Spend by Category</h3>
            <div className="card">
              {summary.spendByCategory.map((entry) => {
                const pct = Math.max(4, Math.round((entry.annualAmount / maxCategoryAnnual) * 100));
                return (
                  <div key={entry.category} className="spend-row">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 500 }}>
                      {categoryIcon(entry.category, 14)}
                      <span>{CATEGORY_META[entry.category].shortLabel}</span>
                    </div>
                    <div className="bar-track">
                      <div className="bar-fill" style={{ width: `${pct}%` }} />
                    </div>
                    <div className="mono" style={{ textAlign: 'right', fontSize: 12 }}>
                      {formatCurrency(entry.annualAmount)}/yr
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Grouped Timeline */}
        {summary.timeline.length === 0 ? (
          <div className="card empty-state" style={{ height: 'auto', padding: '48px 24px' }}>
            <div className="empty-state-icon"><CalendarClock size={20} /></div>
            <h3>No dated records yet</h3>
            <p>Add an expiry or renewal date to any vault record to see it appear on your timeline.</p>
          </div>
        ) : (
          GROUP_LABELS.map(({ tier, title }) => {
            const rows = summary.timeline.filter((item) => item.tier === tier);
            if (rows.length === 0) return null;
            return (
              <div key={tier} style={{ marginBottom: 22 }}>
                <h3 className="section-heading">
                  <span>{title}</span>
                  <span className="tabular">{rows.length}</span>
                </h3>
                <div className="card">
                  {rows.map((item) => {
                    const badgeClass =
                      item.tier === 'Overdue' || item.tier === 'Urgent14'
                        ? 'badge badge-danger'
                        : item.tier === 'Soon30'
                          ? 'badge badge-warning'
                          : item.tier === 'Upcoming90'
                            ? 'badge badge-accent'
                            : 'badge';

                    return (
                      <div key={item.recordId} className="timeline-row">
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 600, fontSize: 13, display: 'flex', alignItems: 'center', gap: 7 }}>
                            {categoryIcon(item.category, 14)}
                            <span style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                              {item.title}
                            </span>
                          </div>
                          <div style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 2 }}>
                            {item.subtitle || CATEGORY_META[item.category].label}
                            {item.renewalAmount ? ` · ${formatCurrency(item.renewalAmount, item.currency)}/${item.renewalCycle.toLowerCase()}` : ''}
                          </div>
                        </div>

                        <div className="mono" style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
                          {formatShortDate(item.expiryDate)}
                        </div>

                        <div>
                          <span className={`${badgeClass} tabular`}>
                            {formatDaysLabel(item.daysRemaining)}
                          </span>
                        </div>

                        <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
                          {item.renewalCycle !== 'None' && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => onMarkRenewed(item.recordId)}
                            >
                              <RefreshCw size={12} /> Renewed
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => onOpenRecord(item.recordId)}
                          >
                            Open <ArrowUpRight size={12} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
