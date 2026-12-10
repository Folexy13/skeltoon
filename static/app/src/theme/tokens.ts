export const color = {
  ink: '#0B1220',
  ink2: '#131C30',
  ink3: '#1C2740',
  bg: '#F4F5F7',
  surface: '#FFFFFF',
  subtle: '#F9FAFB',
  border: '#E4E7EC',
  borderStrong: '#D0D5DD',
  divider: '#F2F4F7',
  text: '#101828',
  text2: '#344054',
  muted: '#475467',
  mutedOnDark: '#98A2B3',
  onDark: '#C7CEDB',
  accent: '#3B4BDB',
  accentHover: '#2A37A8',
  accentSoft: '#EEF0FF',
  accentSoft2: '#F5F6FF',
  brandIcon: '#7C8CFF',
  live: '#12B76A',
} as const;

export const severity = {
  critical: { bg: '#FEE4E2', fg: '#912018', solid: '#D92D20', strong: '#B42318' },
  high: { bg: '#FFEAD5', fg: '#93370D', solid: '#F79009', strong: '#B54708' },
  medium: { bg: '#FEF0C7', fg: '#7A2E0E', solid: '#FDB022', strong: '#B54708' },
  low: { bg: '#E0EAFF', fg: '#2D31A6', solid: '#6172F3', strong: '#3538CD' },
  clean: { bg: '#D1FADF', fg: '#05603A', solid: '#12B76A', strong: '#027A48' },
} as const;

export const font = {
  heading: '"Space Grotesk", sans-serif',
  body: 'Inter, system-ui, sans-serif',
  mono: '"JetBrains Mono", monospace',
} as const;

export const radius = {
  sm: 8,
  md: 12,
  lg: 14,
  xl: 16,
  pill: 999,
} as const;
