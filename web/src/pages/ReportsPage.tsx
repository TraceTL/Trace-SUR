import React, { useEffect, useState } from 'react';
import { FileBarChart2, Printer, Mail, Trash2, Sparkles, CalendarClock } from 'lucide-react';
import { apiFetch, formatBytes, formatNumber, formatUnixTime } from '../api';

export const ReportsPage: React.FC<{
  siteId: string;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, notify }) => {
  const [items, setItems] = useState<any[]>([]);
  const [filterType, setFilterType] = useState('all');
  const [generating, setGenerating] = useState(false);
  const [sendingId, setSendingId] = useState('');

  const load = () => {
    apiFetch<{ items: any[] }>(`/api/v1/reports?period_type=${filterType}&site_id=${encodeURIComponent(siteId)}`)
      .then((res) => setItems(res.items || []))
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    load();
  }, [siteId, filterType]);

  const handleGenerate = async (periodType: 'weekly' | 'monthly') => {
    setGenerating(true);
    try {
      await apiFetch('/api/v1/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ period_type: periodType, site_id: siteId }),
      });
      notify(`已为您生成最新${periodType === 'weekly' ? '周报' : '月报'}快照`);
      load();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setGenerating(false);
    }
  };

  const handleEmail = async (id: string) => {
    setSendingId(id);
    try {
      await apiFetch(`/api/v1/reports/${id}/email`, { method: 'POST' });
      notify('报告已通过 SMTP 成功推送至收件箱');
      load();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSendingId('');
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('确认删除这份归档报告吗？')) return;
    try {
      await apiFetch(`/api/v1/reports/${id}`, { method: 'DELETE' });
      load();
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  return (
    <div className="space-y-5">
      {/* Schedule & Instant Trigger Header */}
      <div className="g-card p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <CalendarClock className="w-4 h-4 text-gblue" />
            <h2 className="text-base font-semibold text-gtext">定期数据周报 / 月报中心（支持 PDF 导出与邮件自动投递）</h2>
          </div>
          <p className="text-xs text-gmuted">
            系统每周一 00:05 自动生成上周周报，每月 1 日 00:10 自动生成上月月报（单站点一年自动沉淀 64+ 份运营汇报档案），也支持下方随时手动生成快照。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleGenerate('weekly')}
            disabled={generating}
            className="g-btn-secondary"
          >
            <Sparkles className="w-4 h-4 text-gblue" />
            立即生成近 7 天周报
          </button>
          <button
            onClick={() => handleGenerate('monthly')}
            disabled={generating}
            className="g-btn-primary"
          >
            <FileBarChart2 className="w-4 h-4" />
            立即生成近 30 天月报
          </button>
        </div>
      </div>

      {/* Filter Pills */}
      <div className="flex items-center gap-2">
        {[
          { k: 'all', label: '全部归档报告' },
          { k: 'weekly', label: '数据周报' },
          { k: 'monthly', label: '数据月报' },
        ].map((t) => (
          <button
            key={t.k}
            onClick={() => setFilterType(t.k)}
            className={`g-chip border ${
              filterType === t.k ? 'bg-gblue-tint border-gblue text-gblue' : 'bg-white border-gborder text-gmuted'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Reports Grid */}
      {items.length === 0 ? (
        <div className="g-card p-16 text-center text-sm text-gmuted">
          当前筛选下暂无归档报告，可点击右上角「立即生成近 7 天周报 / 近 30 天月报」立即体验 PDF 导出
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {items.map((rep) => {
            const d = rep.data || {};
            return (
              <div key={rep.id} className="g-card p-5 flex flex-col justify-between gap-4 hover:border-gblue/40">
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                            rep.period_type === 'monthly'
                              ? 'bg-gblue-tint text-gblue'
                              : 'bg-ggreen-tint text-ggreen'
                          }`}
                        >
                          {rep.period_type === 'monthly' ? '月度报表' : '每周报表'}
                        </span>
                        <span className="text-xs font-medium text-gmuted">{rep.site_name}</span>
                      </div>
                      <h3 className="text-base font-semibold text-gtext mt-1.5">{rep.period_label}</h3>
                    </div>
                    <div className="text-right">
                      <div className="text-[11px] text-gmuted">健康分</div>
                      <div className="text-xl font-bold text-ggreen tabular-nums">{d.health_score || 100}</div>
                    </div>
                  </div>

                  <div className="grid grid-cols-4 gap-2.5 mt-4 bg-gsurface rounded-xl p-3 text-xs tabular-nums">
                    <div>
                      <div className="text-gmuted text-[11px]">浏览量 PV</div>
                      <div className="font-semibold text-gtext mt-0.5">{formatNumber(d.pv || 0)}</div>
                    </div>
                    <div>
                      <div className="text-gmuted text-[11px]">独立访客 UV</div>
                      <div className="font-semibold text-gtext mt-0.5">{formatNumber(d.uv || 0)}</div>
                    </div>
                    <div>
                      <div className="text-gmuted text-[11px]">总流量</div>
                      <div className="font-semibold text-gtext mt-0.5">{formatBytes(d.bytes_sent || 0)}</div>
                    </div>
                    <div>
                      <div className="text-gmuted text-[11px]">蜘蛛抓取</div>
                      <div className="font-semibold text-gblue mt-0.5">{formatNumber(d.spider_requests || 0)}</div>
                    </div>
                  </div>
                </div>

                <div className="pt-3 border-t border-gdivider flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="text-gmuted">生成于 {formatUnixTime(rep.created_at)}</span>
                  <div className="flex items-center gap-2">
                    <a
                      href={`/api/v1/reports/${rep.id}/print`}
                      target="_blank"
                      rel="noreferrer"
                      className="g-btn-secondary !py-1.5 !px-3 !text-xs"
                    >
                      在线预览
                    </a>
                    <a
                      href={`/api/v1/reports/${rep.id}/print?pdf=1`}
                      target="_blank"
                      rel="noreferrer"
                      className="g-btn-primary !py-1.5 !px-3.5 !text-xs"
                    >
                      <Printer className="w-3.5 h-3.5" />
                      导出 PDF
                    </a>
                    <button
                      onClick={() => handleEmail(rep.id)}
                      disabled={sendingId === rep.id}
                      className="g-btn-secondary !py-1.5 !px-3 !text-xs"
                    >
                      <Mail className="w-3.5 h-3.5 text-gblue" />
                      {sendingId === rep.id ? '发送中...' : '邮件推送'}
                    </button>
                    <button
                      onClick={() => handleDelete(rep.id)}
                      className="p-1.5 rounded-lg text-gmuted hover:text-gred hover:bg-gred-tint"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
