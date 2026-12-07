import React, { useEffect, useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import { Share2, AlertTriangle, ShieldBan, Search, ExternalLink } from 'lucide-react';
import { apiFetch, buildTimeQuery, formatBytes, formatNumber, GOOGLE_PALETTE, TimeRangeState } from '../api';
import { EChartBox } from '../components/EChartBox';
import { ConfirmDiffModal } from '../components/Modals';

const CAT_META: Record<string, { label: string; cls: string }> = {
  direct: { label: '直接访问 / 书签', cls: 'bg-gray-100 text-gmuted' },
  search: { label: '搜索引擎自然流量', cls: 'bg-ggreen-tint text-ggreen' },
  social: { label: '社交平台与社区', cls: 'bg-gblue-tint text-gblue' },
  internal: { label: '站内页面跳转', cls: 'bg-gsurface text-gmuted' },
  external: { label: '外部网站引流', cls: 'bg-gyellow-tint text-[#B06000]' },
};

export const ReferersPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onJumpLogs: (filter: { referer?: string }) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onJumpLogs, notify }) => {
  const [items, setItems] = useState<any[]>([]);
  const [hotlinkTarget, setHotlinkTarget] = useState<any | null>(null);
  const [creatingRule, setCreatingRule] = useState(false);
  const [category, setCategory] = useState('all');
  const [domain, setDomain] = useState('');
  const [search, setSearch] = useState('');

  const load = () => {
    apiFetch<{ items: any[] }>(`/api/v1/referers?${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}&limit=100&category=${category}&search=${encodeURIComponent(search)}`)
      .then((res) => setItems(res.items || []))
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    load();
  }, [siteId, timeRange, refreshTick, category, search]);

  const totals = useMemo(() => {
    let direct = 0;
    let search = 0;
    let external = 0;
    let hotlinkBytes = 0;
    let hotlinkDomains = 0;
    for (const it of items) {
      if (it.category === 'direct') direct += it.requests;
      else if (it.category === 'search') search += it.requests;
      else if (it.category === 'external' || it.category === 'social') external += it.requests;
      if (it.is_hotlink_suspect) {
        hotlinkBytes += it.static_bytes || 0;
        hotlinkDomains++;
      }
    }
    return { direct, search, external, hotlinkBytes, hotlinkDomains };
  }, [items]);

  const pieOption = useMemo<EChartsOption>(() => {
    const byCat: Record<string, number> = {};
    for (const it of items) {
      const lbl = CAT_META[it.category]?.label || it.category;
      byCat[lbl] = (byCat[lbl] || 0) + it.requests;
    }
    return {
      color: GOOGLE_PALETTE,
      tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#DADCE0' },
      legend: { bottom: 0, icon: 'circle', itemWidth: 8, textStyle: { color: '#5F6368', fontSize: 12 } },
      series: [
        {
          type: 'pie',
          radius: ['48%', '72%'],
          center: ['50%', '44%'],
          data: Object.entries(byCat).map(([name, value]) => ({ name, value })),
        },
      ],
    };
  }, [items]);

  const extBarOption = useMemo<EChartsOption>(() => {
    const extList = items.filter((i) => i.domain !== '(direct)' && i.category !== 'internal').slice(0, 8);
    return {
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#fff',
        borderColor: '#DADCE0',
        formatter: (p: any) => {
          const item = p?.[0];
          return item ? `${item.name}<br/>消耗带宽: <strong>${formatBytes(item.value)}</strong>` : '';
        },
      },
      grid: { top: 14, left: 16, right: 24, bottom: 20, containLabel: true },
      xAxis: {
        type: 'value',
        axisLabel: { color: '#5F6368', fontSize: 10, formatter: (v: number) => formatBytes(v) },
        splitLine: { lineStyle: { color: '#F1F3F4' } },
      },
      yAxis: {
        type: 'category',
        inverse: true,
        data: extList.map((i) => i.domain),
        axisLabel: { color: '#202124', fontSize: 11 },
      },
      series: [
        {
          type: 'bar',
          barMaxWidth: 18,
          itemStyle: { borderRadius: [0, 6, 6, 0], color: '#1A73E8' },
          data: extList.map((i) => ({
            value: i.bytes_sent,
            itemStyle: { color: i.is_hotlink_suspect ? '#EA4335' : '#1A73E8' },
          })),
        },
      ],
    };
  }, [items]);

  const handleCreateAntiHotlinkRule = async () => {
    if (!hotlinkTarget) return;
    setCreatingRule(true);
    try {
      await apiFetch('/api/v1/security/rules', {
        method: 'POST',
        body: JSON.stringify({
          name: `防盗链拦截: ${hotlinkTarget.domain}`,
          enabled: true,
          priority: 25,
          field: 'referer',
          operator: 'contains',
          pattern: hotlinkTarget.domain,
          window_sec: 10,
          threshold: 5,
          action: 'block',
          ban_duration: 3600,
        }),
      });
      notify(`已为盗链域名 ${hotlinkTarget.domain} 创建自定义防盗链拦截规则`);
      setHotlinkTarget(null);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setCreatingRule(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <RefCard label="搜索引擎自然来路" val={formatNumber(totals.search)} sub="百度 / Google / 必应搜索引流" accent="text-ggreen" />
        <RefCard label="外部网站与社交引流" val={formatNumber(totals.external)} sub="外链友链及社交媒体跳转" accent="text-gblue" />
        <RefCard label="直接访问 / 书签流量" val={formatNumber(totals.direct)} sub="无 Referer 直接打开请求" />
        <RefCard
          label="🚨 疑似盗链偷跑流量"
          val={formatBytes(totals.hotlinkBytes)}
          sub={`识别到 ${totals.hotlinkDomains} 个高频外站引用静态资源`}
          accent={totals.hotlinkDomains > 0 ? 'text-gred' : 'text-gtext'}
        />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="g-card p-5 lg:col-span-5">
          <h3 className="text-sm font-semibold text-gtext mb-2">全站流量来源渠道构成</h3>
          {items.length === 0 ? (
            <div className="h-[250px] flex items-center justify-center text-xs text-gmuted">暂无来路数据</div>
          ) : (
            <EChartBox option={pieOption} height={260} />
          )}
        </div>
        <div className="g-card p-5 lg:col-span-7">
          <h3 className="text-sm font-semibold text-gtext mb-2">外部引流域名消耗带宽 Top 榜（红色为疑似盗链）</h3>
          {items.length === 0 ? (
            <div className="h-[250px] flex items-center justify-center text-xs text-gmuted">暂无外链带宽记录</div>
          ) : (
            <EChartBox option={extBarOption} height={260} />
          )}
        </div>
      </div>

      {/* Referer & Anti-Hotlink Table */}
      <div className="g-card overflow-hidden">
        <div className="px-5 py-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Share2 className="w-4 h-4 text-gblue" />
              <h3 className="text-sm font-semibold text-gtext">来路域名排行与静态资源盗链监测明细</h3>
            </div>
            <p className="text-[11px] text-gmuted mt-0.5">
              当非本站的第三方外部域名请求中超过 70% 为图片/音视频/压缩包等静态资源时，系统自动标记为「疑似盗链」
            </p>
          </div>
          <form className="flex flex-wrap items-end gap-2 text-xs" onSubmit={(e) => { e.preventDefault(); setSearch(domain.trim()); }}>
            <label>渠道<select className="g-input !py-1.5" value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="all">全部渠道</option>
              {Object.entries(CAT_META).map(([key, meta]) => <option key={key} value={key}>{meta.label}</option>)}
              <option value="hotlink">疑似盗链</option>
            </select></label>
            <label>来源域名<input className="g-input !py-1.5" value={domain} onChange={(e) => setDomain(e.target.value)} /></label>
            <button type="submit" className="g-btn-secondary !text-xs">查询</button>
          </form>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-5">来源域名 (Referer Host)</th>
                <th className="py-3 px-4">渠道分类</th>
                <th className="py-3 px-4 text-right">总请求数</th>
                <th className="py-3 px-4 text-right">请求占比</th>
                <th className="py-3 px-4 text-right">消耗总带宽</th>
                <th className="py-3 px-4 text-right">静态资源带宽</th>
                <th className="py-3 px-5 text-right">溯源与防盗链</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {items.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-gmuted">
                    所选时段暂无来路域名记录
                  </td>
                </tr>
              )}
              {items.map((it) => {
                const cat = CAT_META[it.category] || CAT_META.external;
                return (
                  <tr key={it.domain} className="hover:bg-gsurface/60">
                    <td className="py-3 px-5 font-mono font-medium text-gtext flex items-center gap-2">
                      <span>{it.domain === '(direct)' ? '直接输入网址 / 无来路 (Direct)' : it.domain}</span>
                      {it.is_hotlink_suspect && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-gred-tint text-gred font-sans font-semibold text-[10px]">
                          <AlertTriangle className="w-3 h-3" />
                          疑似盗链
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${cat.cls}`}>
                        {cat.label}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right font-semibold">{formatNumber(it.requests)}</td>
                    <td className="py-3 px-4 text-right text-gblue">{it.percentage.toFixed(1)}%</td>
                    <td className="py-3 px-4 text-right font-medium">{formatBytes(it.bytes_sent)}</td>
                    <td className="py-3 px-4 text-right text-gmuted">{formatBytes(it.static_bytes)}</td>
                    <td className="py-3 px-5 text-right space-x-2 whitespace-nowrap">
                      {it.domain !== '(direct)' && (
                        <button
                          type="button"
                          onClick={() => onJumpLogs({ referer: it.domain })}
                          className="inline-flex items-center gap-1 text-gblue hover:underline font-medium"
                        >
                          <Search className="w-3 h-3" />
                          查明细
                        </button>
                      )}
                      {it.is_hotlink_suspect && (
                        <button
                          type="button"
                          onClick={() => setHotlinkTarget(it)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full border border-gred/40 text-gred hover:bg-gred hover:text-white transition font-medium"
                        >
                          <ShieldBan className="w-3 h-3" />
                          一键防盗链拦截
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmDiffModal
        open={hotlinkTarget !== null}
        title="确认创建外部盗链自动拦截规则？"
        diffs={
          hotlinkTarget
            ? [
                {
                  label: '目标盗链来源域名',
                  before: `${hotlinkTarget.domain} (已消耗静态流量 ${formatBytes(hotlinkTarget.static_bytes)})`,
                  after: '新增自定义拦截规则 (10秒 ≥ 5次盗链自动拉黑来源 IP)',
                },
              ]
            : []
        }
        impacts={[
          `规则生效后，凡携带 Referer 包含 ${hotlinkTarget?.domain || ''} 高频盗用您站点资源的请求源 IP 将被自动拦截 1 小时。`,
          '您可随时在「CC/DDoS 与自定义防御规则」列表中修改或停用该规则。',
        ]}
        confirmText="确认添加防盗链规则"
        danger
        loading={creatingRule}
        onConfirm={handleCreateAntiHotlinkRule}
        onClose={() => setHotlinkTarget(null)}
      />
    </div>
  );
};

const RefCard: React.FC<{ label: string; val: string; sub: string; accent?: string }> = ({
  label,
  val,
  sub,
  accent = 'text-gtext',
}) => (
  <div className="g-card p-5">
    <div className="text-xs text-gmuted">{label}</div>
    <div className={`text-2xl font-semibold mt-1.5 tabular-nums ${accent}`}>{val}</div>
    <div className="text-xs text-gmuted mt-1.5">{sub}</div>
  </div>
);
