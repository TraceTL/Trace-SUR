import React, { useEffect, useState } from 'react';
import { Download, ShieldBan, ShieldCheck } from 'lucide-react';
import { apiFetch, formatUnixTime } from '../api';

const statuses: Record<string, string> = {
  active: '开放中的记录', expired: '到期解封', manual_unblock: '手动解封', whitelist_unblock: '加白解封', replaced: '已更新封禁', invalidated: '已撤销',
};
const sources: Record<string, string> = {
  manual: '手动', score_auto: '评分自动', cc_flood: 'CC 洪泛', ssh_brute: 'SSH 爆破',
  geo_block: '地域规则', brute_scan: '网站爆破 / 目录扫描', custom_rule: '自定义规则',
};

interface BanRecord {
  id: number;
  ip: string;
  country: string;
  province: string;
  city: string;
  isp: string;
  source_type: string;
  reason: string;
  backend: string;
  strike_count: number;
  total_ban_count: number;
  created_at: number;
  expires_at: number;
  unblocked_at: number;
  status: string;
  unblock_note: string;
  enforcement?: { state: string; note?: string };
}

export function BanHistoryPanel({ refreshTick, notify, onReban, onChange }: {
  refreshTick: number;
  notify: (message: string, error?: boolean) => void;
  onReban: (ip: string) => void;
  onChange: () => void;
}) {
  const [draft, setDraft] = useState({ search: '', location: '' });
  const [filters, setFilters] = useState(draft);
  const [status, setStatus] = useState('all');
  const [source, setSource] = useState('all');
  const [page, setPage] = useState(1);
  const [reload, setReload] = useState(0);
  const [saving, setSaving] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [data, setData] = useState<{ items: BanRecord[]; total: number }>({ items: [], total: 0 });
  const pageSize = 25;
  const pageCount = Math.max(1, Math.ceil(data.total / pageSize));
  const query = new URLSearchParams({ ...filters, status, source_type: source }).toString();

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError('');
    apiFetch<typeof data>(`/api/v1/firewall/history?${query}&page=${page}&page_size=${pageSize}`, { signal: controller.signal })
      .then((result) => {
        setData(result);
        const lastPage = Math.max(1, Math.ceil(result.total / pageSize));
        if (page > lastPage) setPage(lastPage);
      })
      .catch((e) => { if (!controller.signal.aborted) setError(e.message); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [query, page, refreshTick, reload]);

  const whitelist = async (ip: string) => {
    if (!window.confirm(`将 ${ip} 加入全局白名单，同时解除封禁并清零阶梯计数？`)) return;
    setSaving(ip);
    try {
      await apiFetch('/api/v1/firewall/history/to-whitelist', { method: 'POST', body: JSON.stringify({ ip }) });
      notify(`${ip} 已加入白名单`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSaving('');
      setReload((tick) => tick + 1);
      onChange();
    }
  };

  return (
    <section className="g-card overflow-hidden" aria-label="封禁历史记录">
      <form className="flex flex-wrap items-end gap-3 border-b border-gdivider p-4 text-xs"
        onSubmit={(e) => { e.preventDefault(); setPage(1); setFilters({ ...draft }); }}>
        <label>解封状态<select className="g-input" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="all">全部状态</option>
          {Object.entries(statuses).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select></label>
        <label>封禁类型<select className="g-input" value={source} onChange={(e) => { setSource(e.target.value); setPage(1); }}>
          <option value="all">全部类型</option>
          {Object.entries(sources).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select></label>
        <label>归属地 / 运营商<input className="g-input" value={draft.location} onChange={(e) => setDraft({ ...draft, location: e.target.value })} /></label>
        <label>IP / 封禁原因<input className="g-input" value={draft.search} onChange={(e) => setDraft({ ...draft, search: e.target.value })} /></label>
        <button type="submit" className="g-btn-primary min-h-11 !text-xs">查询</button>
        <a href={`/api/v1/firewall/history/export.csv?${query}`} className="g-btn-secondary min-h-11 !text-xs">
          <Download className="h-4 w-4" />导出 CSV
        </a>
      </form>
      <div className="overflow-x-auto" tabIndex={0} aria-label="封禁历史表格">
        <table className="w-full text-left text-xs tabular-nums">
          <thead className="bg-gsurface text-gmuted"><tr>
            {['IP 与归属地', '类型与原因', '阶梯 / 累计', '封禁时间', '到期时间', '解封状态与时间', '操作'].map((label) => <th key={label} scope="col" className="px-4 py-3">{label}</th>)}
          </tr></thead>
          <tbody className="divide-y divide-gdivider">
            {data.items.map((row) => (
              <tr key={row.id}>
                <td className="px-4 py-3"><div className="font-mono font-semibold">{row.ip}</div><div className="text-gmuted">{[row.country, row.province, row.city, row.isp].filter(Boolean).join(' · ') || '—'}</div></td>
                <td className="min-w-40 px-4 py-3"><div className="font-medium">{sources[row.source_type] || row.source_type}</div><div>{row.reason}</div><div className="text-gmuted">{row.backend}</div></td>
                <td className="whitespace-nowrap px-4 py-3">{row.strike_count || '—'} / {row.total_ban_count}</td>
                <td className="px-4 py-3">{formatUnixTime(row.created_at)}</td>
                <td className="px-4 py-3">{row.expires_at ? formatUnixTime(row.expires_at) : '永久'}</td>
                <td className="min-w-32 px-4 py-3"><div title={row.enforcement?.note} className="font-medium">
                  {row.status === 'active' ? (row.enforcement?.state === 'verified' ? '内核规则已验证' : row.enforcement?.state === 'expired' ? '已到期' : '规则未验证') : (statuses[row.status] || row.status)}
                </div>
                  {row.unblocked_at > 0 && <div>{formatUnixTime(row.unblocked_at)}</div>}{row.unblock_note && <div className="text-gmuted">{row.unblock_note}</div>}
                </td>
                <td className="px-4 py-3"><div className="flex min-w-32 flex-wrap gap-2">
                  {row.status !== 'active' && row.status !== 'whitelist_unblock' && row.source_type !== 'ssh_brute' && (
                    <button type="button" className="g-btn-secondary !text-xs" onClick={() => onReban(row.ip)}><ShieldBan className="h-3.5 w-3.5" />再次封禁</button>
                  )}
                  {row.status !== 'whitelist_unblock' && <button type="button" className="g-btn-secondary !text-xs" disabled={!!saving} onClick={() => whitelist(row.ip)}>
                    <ShieldCheck className="h-3.5 w-3.5" />{saving === row.ip ? '正在加白' : '转入白名单'}
                  </button>}
                </div></td>
              </tr>
            ))}
            {!data.items.length && <tr><td colSpan={7} className="p-8 text-center text-gmuted">{loading ? '正在读取封禁历史…' : error || '没有符合条件的封禁记录'}</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-gdivider p-4 text-xs">
        <span role="status" className={error ? 'text-gred' : 'text-gmuted'}>{error || `第 ${page} / ${pageCount} 页，共 ${data.total} 条`}</span>
        <div className="flex gap-2">
          <button type="button" className="g-btn-secondary !text-xs" disabled={loading || page <= 1} onClick={() => setPage(page - 1)}>上一页</button>
          <button type="button" className="g-btn-secondary !text-xs" disabled={loading || page >= pageCount} onClick={() => setPage(page + 1)}>下一页</button>
        </div>
      </div>
    </section>
  );
}
