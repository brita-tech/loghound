import { describe, expect, it } from 'vitest'
import { fmtDuration, humanize, mitreUrl, timeAgo } from './format'
import { qs } from './api'

describe('format helpers', () => {
  it('builds MITRE ATT&CK URLs for techniques and sub-techniques', () => {
    expect(mitreUrl('T1110.001')).toBe('https://attack.mitre.org/techniques/T1110/001/')
    expect(mitreUrl('T1190')).toBe('https://attack.mitre.org/techniques/T1190/')
  })

  it('formats durations', () => {
    expect(fmtDuration('2026-01-01T00:00:00Z', '2026-01-01T00:00:42Z')).toBe('42s')
    expect(fmtDuration('2026-01-01T00:00:00Z', '2026-01-01T00:03:10Z')).toBe('3m 10s')
    expect(fmtDuration('2026-01-01T00:00:00Z', '2026-01-01T05:30:00Z')).toBe('5h 30m')
  })

  it('formats relative time', () => {
    const now = new Date('2026-01-01T12:00:00Z')
    expect(timeAgo('2026-01-01T11:58:00Z', now)).toBe('2m ago')
    expect(timeAgo('2025-12-30T12:00:00Z', now)).toBe('2d ago')
    expect(timeAgo('2018-01-07T12:00:00Z', now)).toBe('Jan 7, 2018')   // old data: a date, not "2915d ago"
  })

  it('humanizes keys', () => {
    expect(humanize('attempts_per_minute')).toBe('Attempts per minute')
  })
})

describe('qs', () => {
  it('skips empty values and encodes the rest', () => {
    expect(qs({ ip: '10.0.0.0/8', username: '', page: 2, x: undefined })).toBe('?ip=10.0.0.0%2F8&page=2')
    expect(qs({})).toBe('')
  })
})

describe('fmtLocation', () => {
  it('prefers city + country, falls back to the country name, then null', async () => {
    const { fmtLocation } = await import('./format')
    expect(fmtLocation('New York', 'US')).toBe('New York, US')
    expect(fmtLocation(null, 'CN')).toBe('China')
    expect(fmtLocation(null, '??')).toBeNull()
    expect(fmtLocation(null, null)).toBeNull()
  })
})
