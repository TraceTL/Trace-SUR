import React, { useEffect, useState } from 'react';
import {
  Globe,
  Plus,
  Radar,
  RefreshCw,
  Code2,
  Sliders,
  Trash2,
  BarChart3,
  CheckCircle2,
  PauseCircle,
  X,
} from 'lucide-react';
import { apiFetch, buildTimeQuery, formatBytes, formatNumber, TimeRangeState } from '../api';

export const SitesPage: React.FC<{
  timeRange: TimeRangeState;
  refreshTick: number;
  onSelectSiteAndView: (siteId: string) => void;
  onOpenSnippet: (siteId: string, logPath: string) => void;
  onSitesChanged: () => void;
  notify: (msg: string, isErr?: boolean) => void;
}> = ({ timeRange, refreshTick, onSelectSiteAndView, onOpenSnippet, onSitesChanged, notify }) => {
  const [sites, setSites] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [editingSite, setEditingSite] = useState<any | null>(null);
  const [isNewSite, setIsNewSite] = useState(false);

  const loadSites = () => {
    setLoading(true);
    apiFetch<{ items: any[] }>(`/api/v1/sites?${buildTimeQuery(timeRange)}`)
      .then((res) => setSites(res.items || []))
      .catch((e) => notify(e.message, true))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadSites();
  }, [timeRange, refreshTick]);

  const handleScan = async () => {
    setScanning(true);
    try {
      const res = await apiFetch<{ scanned: number; added: number }>('/api/v1/sites/scan', {
        method: 'POST',
        body: '{}',
      });
      notify(`扫描完成：发现 ${res.scanned} 个 Nginx/Apache 站点，新导入 ${res.added} 个站点`);
      loadSites();
      onSitesChanged();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setScanning(false);
    }
  };

  const handleSyncGlobal = async () => {
    if (!confirm('确认将「全局默认监控过滤规则」一键同步应用到所有网站吗？')) return;
    setSyncing(true);
    try {
      await apiFetch('/api/v1/sites/sync-filter', { method: 'POST' });
      notify('已将全局监控配置同步至全部站点');
      loadSites();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSyncing(false);
    }
  };

  const handleToggleEnable = async (site: any) => {
    try {
      await apiFetch(`/api/v1/sites/${site.id}`, {
        method: 'PUT',
        body: JSON.stringify({ ...site, enabled: !site.enabled }),
      });
      loadSites();
      onSitesChanged();
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  const handleDelete = async (site: any) => {
    if (!confirm(`确定移除监控站点「${site.name}」并清理其聚合记录吗？（不会删除你服务器上的原日志文件）`)) return;
    try {
      await apiFetch(`/api/v1/sites/${site.id}?purge=true`, { method: 'DELETE' });
      notify(`已移除站点 ${site.name}`);
      loadSites();
      onSitesChanged();
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  const openAddModal = () => {
    setIsNewSite(true);
    setEditingSite({
      name: '',
      domains: [],
      access_log_path: '/www/wwwlogs/example.com.log',
      error_log_path: '/www/wwwlogs/example.com.error.log',
      enabled: true,
      use_custom_filter: false,
      custom_filter: {
        monitor_enabled: true,
        count_bot_traffic: true,
        exclude_extensions: ['js', 'css', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'woff', 'woff2'],
        skip_static_log: false,
        exclude_status_codes: [],
        exclude_url_prefixes: [],
        exclude_ips: [],
        post_body_mode: '500_only',
        post_body_max_bytes: 16384,
      },
    });
  };

  return (
    <div className="space-y-4">
      <div className="g-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-gtext">托管网站监控列表（共 {sites.length} 个站点）</h2>
          <p className="text-xs text-gmuted mt-0.5">
            支持自动识别宝塔及原生 Linux 下的 Nginx / Apache 站点，可按站点单独配置过滤规则
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button onClick={handleScan} disabled={scanning} className="g-btn-secondary">
            <Radar className="w-4 h-4 text-gblue" />
            {scanning ? '扫描中...' : '扫描 Nginx / Apache 站点'}
          </button>
          <button onClick={handleSyncGlobal} disabled={syncing} className="g-btn-secondary">
            <RefreshCw className={`w-4 h-4 ${syncing ? 'animate-spin' : ''}`} />
            一键同步全局配置
          </button>
          <button onClick={() => onOpenSnippet('all', '')} className="g-btn-secondary">
            <Code2 className="w-4 h-4 text-gblue" />
            增强日志配置片段
          </button>
          <button onClick={openAddModal} className="g-btn-primary">
            <Plus className="w-4 h-4" />
            手动添加站点
          </button>
        </div>
      </div>

      <div className="g-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted font-medium">
              <tr>
                <th className="py-3.5 px-4">网站域名 / 日志源</th>
                <th className="py-3.5 px-3">监控状态</th>
                <th className="py-3.5 px-3 text-right">实时 QPS</th>
                <th className="py-3.5 px-3 text-right">总请求数</th>
                <th className="py-3.5 px-3 text-right">PV / UV</th>
                <th className="py-3.5 px-3 text-right">独立 IP</th>
                <th className="py-3.5 px-3 text-right">总流量</th>
                <th className="py-3.5 px-3 text-right">蜘蛛数</th>
                <th className="py-3.5 px-3 text-right">4xx / 5xx</th>
                <th className="py-3.5 px-3 text-right">平均耗时</th>
                <th className="py-3.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {sites.length === 0 && !loading && (
                <tr>
                  <td colSpan={11} className="py-16 text-center text-gmuted">
                    暂未添加监控站点，可点击右上角「扫描 Nginx / Apache 站点」或「手动添加站点」
                  </td>
                </tr>
              )}
              {sites.map((s) => (
                <tr key={s.id} className="hover:bg-gsurface/60 transition">
                  <td className="py-3.5 px-4">
                    <div className="flex items-center gap-2">
                      <Globe className="w-4 h-4 text-gblue shrink-0" />
                      <button
                        onClick={() => onSelectSiteAndView(s.id)}
                        className="font-semibold text-sm text-gtext hover:text-gblue text-left"
                      >
                        {s.name}
                      </button>
                      {s.server_type && (
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                            s.server_type === 'apache'
                              ? 'bg-orange-50 text-orange-700'
                              : 'bg-emerald-50 text-emerald-700'
                          }`}
                        >
                          {s.server_type}
                        </span>
                      )}
                      {s.ssl && (
                        <span className="px-1.5 py-0.5 rounded bg-ggreen-tint text-ggreen text-[10px] font-semibold">
                          HTTPS
                        </span>
                      )}
                      {s.use_custom_filter && (
                        <span className="px-1.5 py-0.5 rounded bg-gblue-tint text-gblue text-[10px] font-medium">
                          独立规则
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-gmuted font-mono mt-0.5 truncate max-w-xs" title={s.access_log_path}>
                      {s.access_log_path}
                    </div>
                  </td>
                  <td className="py-3.5 px-3">
                    <button
                      onClick={() => handleToggleEnable(s)}
                      className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full font-medium ${
                        s.enabled ? 'bg-ggreen-tint text-ggreen' : 'bg-gray-100 text-gmuted'
                      }`}
                    >
                      {s.enabled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <PauseCircle className="w-3.5 h-3.5" />}
                      {s.enabled ? '监控中' : '已暂停'}
                    </button>
                  </td>
                  <td className="py-3.5 px-3 text-right font-medium text-gtext">{(s.realtime_qps || 0).toFixed(1)}</td>
                  <td className="py-3.5 px-3 text-right font-semibold text-gtext">{formatNumber(s.requests)}</td>
                  <td className="py-3.5 px-3 text-right">
                    <span className="text-gtext font-medium">{formatNumber(s.pv)}</span>
                    <span className="text-gmuted"> / {formatNumber(s.uv)}</span>
                  </td>
                  <td className="py-3.5 px-3 text-right">{formatNumber(s.ip_count)}</td>
                  <td className="py-3.5 px-3 text-right font-medium">{formatBytes(s.bytes_sent)}</td>
                  <td className="py-3.5 px-3 text-right text-gblue">{formatNumber(s.spider_count)}</td>
                  <td className="py-3.5 px-3 text-right">
                    <span>{formatNumber(s.error_4xx)}</span>
                    <span className="text-gmuted"> / </span>
                    <span className={s.error_5xx > 0 ? 'text-gred font-semibold' : 'text-gmuted'}>
                      {formatNumber(s.error_5xx)}
                    </span>
                  </td>
                  <td className="py-3.5 px-3 text-right">{(s.avg_latency_ms || 0).toFixed(1)} ms</td>
                  <td className="py-3.5 px-4 text-right">
                    <div className="inline-flex items-center gap-1">
                      <button
                        onClick={() => onSelectSiteAndView(s.id)}
                        title="查看站点独立报表"
                        className="p-1.5 rounded-lg hover:bg-gblue-tint text-gblue"
                      >
                        <BarChart3 className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => onOpenSnippet(s.id, s.access_log_path)}
                        title="生成该站点增强日志配置"
                        className="p-1.5 rounded-lg hover:bg-gsurface text-gmuted hover:text-gtext"
                      >
                        <Code2 className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => {
                          setIsNewSite(false);
                          setEditingSite(JSON.parse(JSON.stringify(s)));
                        }}
                        title="编辑站点与独立过滤配置"
                        className="p-1.5 rounded-lg hover:bg-gsurface text-gmuted hover:text-gtext"
                      >
                        <Sliders className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => handleDelete(s)}
                        title="移除监控"
                        className="p-1.5 rounded-lg hover:bg-gred-tint text-gmuted hover:text-gred"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add / Edit Site & Per-Site Custom Filter Modal */}
      {editingSite && (
        <SiteEditModal
          site={editingSite}
          isNew={isNewSite}
          onClose={() => setEditingSite(null)}
          onSaved={() => {
            setEditingSite(null);
            loadSites();
            onSitesChanged();
            notify(isNewSite ? '站点添加成功' : '站点监控配置已保存');
          }}
          notify={notify}
        />
      )}
    </div>
  );
};

const SiteEditModal: React.FC<{
  site: any;
  isNew: boolean;
  onClose: () => void;
  onSaved: () => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ site, isNew, onClose, onSaved, notify }) => {
  const [form, setForm] = useState<any>(() => {
    const base = { ...site };
    if (!base.custom_filter) {
      base.custom_filter = {
        monitor_enabled: true,
        count_bot_traffic: true,
        exclude_extensions: ['js', 'css', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'woff', 'woff2'],
        skip_static_log: false,
        exclude_status_codes: [],
        exclude_url_prefixes: [],
        exclude_ips: [],
        post_body_mode: '500_only',
        post_body_max_bytes: 16384,
      };
    }
    return base;
  });

  const [extText, setExtText] = useState((form.custom_filter.exclude_extensions || []).join(', '));
  const [ipText, setIpText] = useState((form.custom_filter.exclude_ips || []).join(', '));
  const [urlText, setUrlText] = useState((form.custom_filter.exclude_url_prefixes || []).join(', '));

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload = {
      ...form,
      domains: form.name ? [form.name] : [],
      custom_filter: {
        ...form.custom_filter,
        exclude_extensions: extText.split(',').map((s: string) => s.trim()).filter(Boolean),
        exclude_ips: ipText.split(',').map((s: string) => s.trim()).filter(Boolean),
        exclude_url_prefixes: urlText.split(',').map((s: string) => s.trim()).filter(Boolean),
      },
    };
    try {
      if (isNew) {
        await apiFetch('/api/v1/sites', { method: 'POST', body: JSON.stringify(payload) });
      } else {
        await apiFetch(`/api/v1/sites/${site.id}`, { method: 'PUT', body: JSON.stringify(payload) });
      }
      onSaved();
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/35 flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl border border-gborder w-full max-w-xl max-h-[88vh] flex flex-col shadow-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
          <h3 className="text-base font-semibold text-gtext">{isNew ? '手动添加监控网站' : `站点设置 · ${site.name}`}</h3>
          <button onClick={onClose} className="p-1 rounded-full hover:bg-gsurface text-gmuted">
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={save} className="p-6 overflow-y-auto space-y-4 text-xs">
          <div>
            <label className="block font-medium text-gmuted mb-1">网站主域名 / 标识名称</label>
            <input
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              className="g-input"
              placeholder="例如 www.example.com"
              required
            />
          </div>
          <div>
            <label className="block font-medium text-gmuted mb-1">Nginx 访问日志绝对路径 (access.log)</label>
            <input
              value={form.access_log_path}
              onChange={(e) => setForm({ ...form, access_log_path: e.target.value })}
              className="g-input font-mono"
              placeholder="/www/wwwlogs/example.com.log"
              required
            />
          </div>
          <div>
            <label className="block font-medium text-gmuted mb-1">Nginx 错误日志路径 (error.log，可选)</label>
            <input
              value={form.error_log_path || ''}
              onChange={(e) => setForm({ ...form, error_log_path: e.target.value })}
              className="g-input font-mono"
              placeholder="/www/wwwlogs/example.com.error.log"
            />
          </div>

          <div className="pt-2 border-t border-gdivider">
            <label className="inline-flex items-center gap-2 cursor-pointer font-medium text-gtext">
              <input
                type="checkbox"
                checked={!!form.use_custom_filter}
                onChange={(e) => setForm({ ...form, use_custom_filter: e.target.checked })}
                className="rounded text-gblue"
              />
              <span>为此站点启用「独立监控过滤配置」（不勾选则跟随全局配置）</span>
            </label>
          </div>

          {form.use_custom_filter && (
            <div className="bg-gsurface p-4 rounded-xl border border-gdivider space-y-3">
              <div className="flex flex-wrap gap-5">
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={form.custom_filter.count_bot_traffic}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        custom_filter: { ...form.custom_filter, count_bot_traffic: e.target.checked },
                      })
                    }
                  />
                  <span>统计蜘蛛与机器访问</span>
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={form.custom_filter.skip_static_log}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        custom_filter: { ...form.custom_filter, skip_static_log: e.target.checked },
                      })
                    }
                  />
                  <span>静态资源完全不入明细库（极致省磁盘）</span>
                </label>
              </div>
              <div>
                <label className="block text-gmuted mb-1">不计入 PV 的静态扩展名（逗号分隔）</label>
                <input value={extText} onChange={(e) => setExtText(e.target.value)} className="g-input font-mono" />
              </div>
              <div>
                <label className="block text-gmuted mb-1">排除指定 IP / 网段（逗号分隔）</label>
                <input
                  value={ipText}
                  onChange={(e) => setIpText(e.target.value)}
                  className="g-input font-mono"
                  placeholder="127.0.0.1, 10.0.0.0/8"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">排除指定 URL 前缀（如健康检查路径）</label>
                <input
                  value={urlText}
                  onChange={(e) => setUrlText(e.target.value)}
                  className="g-input font-mono"
                  placeholder="/healthz, /metrics"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">POST 请求原文记录策略</label>
                <select
                  value={form.custom_filter.post_body_mode}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      custom_filter: { ...form.custom_filter, post_body_mode: e.target.value },
                    })
                  }
                  className="g-input"
                >
                  <option value="500_only">仅记录 500 错误请求的 POST 原文（默认）</option>
                  <option value="all">记录全部 POST 请求原文</option>
                  <option value="off">关闭 POST 原文记录</option>
                </select>
              </div>
            </div>
          )}

          <div className="pt-3 flex justify-end gap-2.5">
            <button type="button" onClick={onClose} className="g-btn-secondary">
              取消
            </button>
            <button type="submit" className="g-btn-primary">
              保存配置
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
