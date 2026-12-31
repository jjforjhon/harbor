import { describe, expect, it, vi } from 'vitest';
import {
  base64ToBlobUrl,
  clampRedactionBox,
  classifyDays,
  daysUntilIsoDate,
  formatBytes,
  formatDaysLabel
} from '../utils';

describe('Harbor UI utilities', () => {
  it('formats byte sizes cleanly', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(2 * 1024 * 1024)).toBe('2.00 MB');
  });

  it('classifies expiry urgency tiers accurately', () => {
    expect(classifyDays(-2)).toBe('Overdue');
    expect(classifyDays(0)).toBe('Urgent14');
    expect(classifyDays(14)).toBe('Urgent14');
    expect(classifyDays(15)).toBe('Soon30');
    expect(classifyDays(30)).toBe('Soon30');
    expect(classifyDays(60)).toBe('Upcoming90');
    expect(classifyDays(180)).toBe('Healthy');
    expect(classifyDays(null)).toBe('NoDate');
  });

  it('calculates day deltas and labels deterministically', () => {
    const base = new Date(2026, 11, 31); // Dec 31, 2026
    expect(daysUntilIsoDate('2027-01-05', base)).toBe(5);
    expect(daysUntilIsoDate('2026-12-28', base)).toBe(-3);
    expect(formatDaysLabel(-3)).toBe('3d overdue');
    expect(formatDaysLabel(0)).toBe('Due today');
    expect(formatDaysLabel(1)).toBe('Due tomorrow');
    expect(formatDaysLabel(12)).toBe('12d left');
  });

  it('clamps redaction boxes within image bounds', () => {
    const clamped = clampRedactionBox(
      { id: '1', x: -20, y: 500, width: 1200, height: 150, mode: 'Blackout' },
      960,
      600
    );
    expect(clamped.x).toBe(0);
    expect(clamped.width).toBe(960);
    expect(clamped.y).toBe(450);
    expect(clamped.height).toBe(150);
  });

  it('converts base64 payloads into blob object URLs without data URIs', () => {
    const createSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:https://harbor.app.local/test-id');
    const url = base64ToBlobUrl(btoa('hello'), 'image/png');
    expect(url).toBe('blob:https://harbor.app.local/test-id');
    expect(createSpy).toHaveBeenCalledTimes(1);
    const blobArg = createSpy.mock.calls[0]?.[0];
    expect(blobArg).toBeInstanceOf(Blob);
    expect((blobArg as Blob).type).toBe('image/png');
    createSpy.mockRestore();
  });
});
