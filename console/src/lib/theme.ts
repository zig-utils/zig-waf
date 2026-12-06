export type WafTheme = 'light' | 'dark'
export type WafThemePreference = WafTheme | 'system'

export const THEME_STORAGE_KEY = 'zig_waf_console_theme'

export interface ThemePalette {
  bg: string
  surface: string
  surfaceMuted: string
  border: string
  text: string
  textMuted: string
  accent: string
  okText: string
  warnText: string
  dangerText: string
}

export const THEME_PALETTES: Record<WafTheme, ThemePalette> = {
  light: {
    bg: '#f8fafc',
    surface: '#ffffff',
    surfaceMuted: '#f1f5f9',
    border: '#cbd5e1',
    text: '#0f172a',
    textMuted: '#475569',
    accent: '#1d4ed8',
    okText: '#166534',
    warnText: '#92400e',
    dangerText: '#991b1b',
  },
  dark: {
    bg: '#0b1120',
    surface: '#111827',
    surfaceMuted: '#1e293b',
    border: '#334155',
    text: '#f8fafc',
    textMuted: '#94a3b8',
    accent: '#3b82f6',
    okText: '#86efac',
    warnText: '#fcd34d',
    dangerText: '#fca5a5',
  },
}

export function resolveTheme(pref: WafThemePreference, prefersDark: boolean): WafTheme {
  if (pref === 'light' || pref === 'dark') return pref
  return prefersDark ? 'dark' : 'light'
}

export function toggleTheme(current: WafTheme): WafTheme {
  return current === 'dark' ? 'light' : 'dark'
}

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace(/^#/, '')
  const value = Number.parseInt(clean, 16)
  return [(value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff]
}

function relativeLuminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex).map((channel) => {
    const srgb = channel / 255
    return srgb <= 0.03928 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

/** WCAG 2.1 contrast ratio between two hex colors (1..21). */
export function contrastRatio(foregroundHex: string, backgroundHex: string): number {
  const l1 = relativeLuminance(foregroundHex)
  const l2 = relativeLuminance(backgroundHex)
  const lighter = Math.max(l1, l2)
  const darker = Math.min(l1, l2)
  return (lighter + 0.05) / (darker + 0.05)
}
