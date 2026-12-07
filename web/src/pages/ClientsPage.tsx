import React, { useEffect, useState } from 'react';
import type { EChartsOption } from 'echarts';
import { MonitorSmartphone, Laptop, Globe } from 'lucide-react';
import { apiFetch, buildTimeQuery, formatNumber, GOOGLE_PALETTE, TimeRangeState } from '../api';
import { EChartBox } from '../components/EChartBox';

export const ClientsPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, notify }) => {
  const [data, setData] = useState<{ device: any[]; os: any[]; browser: any[] }>({
    device: [],
    os: [],
    browser: [],
  });

  useEffect(() => {
    apiFetch(`/api/v1/clients?${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}`)
      .then((res) =>
        setData({
          device: res.device || [],
          os: res.os || [],
          browser: res.browser || [],
        })
      )
      .catch((e) => notify(e.message, true));
  }, [siteId, timeRange, refreshTick]);

  const deviceLabels: Record<string, string> = {
    PC: 'PC 桌面端',
    Mobile: '移动手机/平板',
    Spider: '搜索引擎爬虫',
    Bot: '自动化工具/脚本',
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
      <ClientDimensionCard
        icon={<MonitorSmartphone className="w-4 h-4 text-gblue" />}
        title="访问终端类型分布"
        subtitle="区分 PC 端、移动端与自动化流量"
        items={data.device.map((d) => ({ ...d, name: deviceLabels[d.name] || d.name }))}
      />
      <ClientDimensionCard
        icon={<Laptop className="w-4 h-4 text-ggreen" />}
        title="访客操作系统 (OS)"
        subtitle="真实用户终端系统版本占比"
        items={data.os}
      />
      <ClientDimensionCard
        icon={<Globe className="w-4 h-4 text-gyellow" />}
        title="主流浏览器分布"
        subtitle="浏览器内核与应用内 WebView 占比"
        items={data.browser}
      />
    </div>
  );
};

const ClientDimensionCard: React.FC<{
  icon: React.ReactNode;
  title: string;
  subtitle: string;
  items: any[];
}> = ({ icon, title, subtitle, items }) => {
  const option: EChartsOption = {
    color: GOOGLE_PALETTE,
    tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#DADCE0' },
    legend: { bottom: 0, icon: 'circle', itemWidth: 8, textStyle: { color: '#5F6368', fontSize: 11 } },
    series: [
      {
        type: 'pie',
        radius: ['50%', '72%'],
        center: ['50%', '43%'],
        label: { show: false },
        data: items.map((i) => ({ name: i.name, value: i.requests })),
      },
    ],
  };

  return (
    <div className="g-card p-5 flex flex-col">
      <div className="flex items-center gap-2">
        {icon}
        <h3 className="text-sm font-semibold text-gtext">{title}</h3>
      </div>
      <p className="text-xs text-gmuted mt-0.5 mb-2">{subtitle}</p>

      {items.length === 0 ? (
        <div className="h-[220px] flex items-center justify-center text-xs text-gmuted">暂无统计数据</div>
      ) : (
        <EChartBox option={option} height={230} />
      )}

      <div className="mt-4 pt-3 border-t border-gdivider space-y-2 flex-1">
        {items.slice(0, 8).map((item, idx) => (
          <div key={item.name} className="flex items-center justify-between text-xs tabular-nums">
            <div className="flex items-center gap-2">
              <span
                className="w-2.5 h-2.5 rounded-full shrink-0"
                style={{ backgroundColor: GOOGLE_PALETTE[idx % GOOGLE_PALETTE.length] }}
              />
              <span className="text-gtext font-medium">{item.name}</span>
            </div>
            <div className="text-gmuted">
              <strong className="text-gtext mr-2">{formatNumber(item.requests)}</strong>
              <span>({item.percentage.toFixed(1)}%)</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
