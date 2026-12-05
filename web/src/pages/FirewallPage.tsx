import React, { useEffect, useState } from 'react';
import { ShieldBan, Plus, Unlock, ShieldCheck } from 'lucide-react';
import { apiFetch, formatUnixTime } from '../api';

export const FirewallPage: React.FC<{
  onOpenBlockModal: (ip: string) => void;
  refreshTick: number;
  notify: (m: string, err?: boolean) => void;
}> = ({ onOpenBlockModal, refreshTick, notify }) => {
  const [backend, setBackend] = useState('detecting');
  const [items, setItems] = useState<any[]>([]);

  const load = () => {
    apiFetch<{ backend: string; items: any[] }>('/api/v1/firewall/blocks')
      .then((res) => {
        setBackend(res.backend || 'simulated');
        setItems(res.items || []);
      })
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  const handleUnblock = async (ip: string) => {
    try {
      await apiFetch(`/api/v1/firewall/blocks?ip=${encodeURIComponent(ip)}`, { method: 'DELETE' });
      notify(`已从内核防火墙移除封禁: ${ip}`);
      load();
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  return (
    <div className="space-y-4">
      <div className="g-card p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-gblue" />
            <h2 className="text-base font-semibold text-gtext">系统内核防火墙封禁中心（零 Nginx 侵入）</h2>
            <span className="px-2.5 py-0.5 rounded-full bg-gblue-tint text-gblue text-xs font-mono font-medium">
              驱动引擎: {backend}
            </span>
          </div>
          <p className="text-xs text-gmuted">
            封禁条目直接下发至宿主机防火墙独立规则链 <code className="font-mono">trace_drop</code>，无需修改 Nginx 配置或执行 reload，在网络层直接丢弃恶意流量，到期自动解封。
          </p>
        </div>

        <button onClick={() => onOpenBlockModal('')} className="g-btn-primary !bg-gred hover:!bg-[#B3261E]">
          <Plus className="w-4 h-4" />
          手动添加封禁 IP / 网段
        </button>
      </div>

      <div className="g-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3.5 px-5">封禁目标 (IP / CIDR)</th>
                <th className="py-3.5 px-4">封禁原因</th>
                <th className="py-3.5 px-4">生效防火墙驱动</th>
                <th className="py-3.5 px-4">封禁时间</th>
                <th className="py-3.5 px-4">到期解封时间</th>
                <th className="py-3.5 px-5 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-16 text-center text-gmuted">
                    当前暂无被封禁的恶意 IP（你也可以在「IP 统计」或「实时日志」中一键拉黑可疑 IP）
                  </td>
                </tr>
              )}
              {items.map((b) => (
                <tr key={b.ip} className="hover:bg-gsurface/60">
                  <td className="py-3 px-5 font-mono font-semibold text-gred">{b.ip}</td>
                  <td className="py-3 px-4 text-gtext">{b.reason}</td>
                  <td className="py-3 px-4 font-mono text-gmuted">{b.backend}</td>
                  <td className="py-3 px-4 text-gmuted">{formatUnixTime(b.created_at)}</td>
                  <td className="py-3 px-4">
                    {b.expires_at === 0 ? (
                      <span className="px-2 py-0.5 rounded bg-gred-tint text-gred font-medium">永久封禁</span>
                    ) : (
                      <span className="text-gtext">{formatUnixTime(b.expires_at)}</span>
                    )}
                  </td>
                  <td className="py-3 px-5 text-right">
                    <button
                      onClick={() => handleUnblock(b.ip)}
                      className="inline-flex items-center gap-1 px-3 py-1 rounded-full border border-gborder hover:bg-ggreen-tint hover:text-ggreen hover:border-ggreen/40 transition font-medium"
                    >
                      <Unlock className="w-3.5 h-3.5" />
                      立即解封
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
