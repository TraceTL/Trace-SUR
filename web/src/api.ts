export type TimePreset = 'realtime' | 'today' | 'yesterday' | '7d' | '30d' | 'custom';

export interface TimeRangeState {
  preset: TimePreset;
  start?: number;
  end?: number;
}

export function buildTimeQuery(tr: TimeRangeState): string {
  if (tr.preset === 'custom' && tr.start && tr.end) {
    return `start=${tr.start}&end=${tr.end}`;
  }
  return `range=${tr.preset}`;
}

export async function apiFetch<T = any>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'include',
    ...options,
    headers: {
      'Content-Type': 'application/json',
      'X-Trace-Requested-With': 'TracePanel',
      ...(options?.headers || {}),
    },
  });
  if (res.status === 401 && !url.includes('/api/v1/auth/login') && !url.includes('/api/v1/public/bootstrap')) {
    window.dispatchEvent(new CustomEvent('tl-unauthorized'));
  }
  const text = await res.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { error: text };
  }
  if (!res.ok) {
    throw new Error(data?.error || `请求失败 (${res.status})`);
  }
  return data as T;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  const val = bytes / Math.pow(k, i);
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[i]}`;
}

export function formatNumber(n: number): string {
  if (!n) return '0';
  return n.toLocaleString('zh-CN');
}

export function calcDeltaPct(cur: number, prev: number): { text: string; up: boolean; neutral: boolean } {
  if (!prev || prev <= 0) {
    if (cur > 0) return { text: '+100%', up: true, neutral: false };
    return { text: '0.0%', up: false, neutral: true };
  }
  const pct = ((cur - prev) * 100) / prev;
  if (Math.abs(pct) < 0.05) return { text: '0.0%', up: false, neutral: true };
  return {
    text: `${pct > 0 ? '+' : ''}${pct.toFixed(1)}%`,
    up: pct > 0,
    neutral: false,
  };
}

export function formatUnixTime(ts: number): string {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const pad = (v: number) => String(v).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function statusColorClass(status: number): string {
  if (status >= 200 && status < 300) return 'bg-ggreen-tint text-ggreen';
  if (status >= 300 && status < 400) return 'bg-gblue-tint text-gblue';
  if (status >= 400 && status < 500) return 'bg-gyellow-tint text-[#B06000]';
  if (status >= 500) return 'bg-gred-tint text-gred';
  return 'bg-gray-100 text-gmuted';
}

export const GOOGLE_PALETTE = [
  '#1A73E8',
  '#34A853',
  '#FBBC04',
  '#EA4335',
  '#9334E6',
  '#00ACC1',
  '#FA7B17',
  '#5F6368',
];
