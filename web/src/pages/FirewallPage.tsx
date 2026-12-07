import React, { useEffect, useState } from 'react';
import { ShieldBan, Plus, Unlock, ShieldCheck, History } from 'lucide-react';
import { apiFetch, formatUnixTime } from '../api';
import { SlidingTabs } from '../components/MotionPrimitives';
import { WhitelistPanel } from '../components/DefenseRulesAndWhitelist';
import { BanHistoryPanel } from '../components/BanHistoryPanel';

export const FirewallPage: React.FC<{
  onOpenBlockModal: (ip: string) => void;
  refreshTick: number;
  notify: (m: string, err?: boolean) => void;
}> = ({ onOpenBlockModal, refreshTick, notify }) => {
  const [subTab, setSubTab] = useState<'blocks' | 'history' | 'whitelist'>('blocks');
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
          <div className="flex items-center flex-wrap gap-2">
            <ShieldCheck className="w-5 h-5 text-gblue" />
            <h2 className="text-base font-semibold text-gtext">IP 封禁与白名单</h2>
            <span className="px-2.5 py-0.5 rounded-full bg-gblue-tint text-gblue text-xs font-mono font-medium">
              驱动引擎: {backend}
            </span>
          </div>
          <p className="text-xs text-gmuted">
            手动封禁作用于 Web 端口（80 / 443）。SSH 防爆破使用独立规则。
          </p>
        </div>

        <div className="flex items-center flex-wrap gap-3">
          <SlidingTabs<typeof subTab>
            layoutId="firewall-page-tabs"
            size="xs"
            value={subTab}
            onChange={setSubTab}
            options={[
              {
                key: 'blocks',
                label: (
                  <>
                    <ShieldBan className="w-3.5 h-3.5" />
                    封禁记录 ({items.length})
                  </>
                ),
              },
              { key: 'history', label: <><History className="w-3.5 h-3.5" />封禁历史记录</> },
              {
                key: 'whitelist',
                label: (
                  <>
                    <ShieldCheck className="w-3.5 h-3.5" />
                    白名单豁免管理
                  </>
                ),
              },
            ]}
          />

          {subTab === 'blocks' && (
            <button onClick={() => onOpenBlockModal('')} className="g-btn-primary !bg-gred hover:!bg-[#B3261E] !text-xs">
              <Plus className="w-4 h-4" />
              手动封禁 IP / 网段
            </button>
          )}
        </div>
      </div>

      {subTab === 'whitelist' ? (
        <WhitelistPanel refreshTick={refreshTick} notify={notify} />
      ) : subTab === 'history' ? (
        <BanHistoryPanel refreshTick={refreshTick} notify={notify} onReban={onOpenBlockModal} onChange={load} />
      ) : (
        <div className="g-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-gsurface border-b border-gdivider text-gmuted">
                <tr>
                  <th className="py-3.5 px-5">封禁目标 (IP / CIDR)</th>
                  <th className="py-3.5 px-4">封禁原因</th>
                  <th className="py-3.5 px-4">驱动与生效状态</th>
                  <th className="py-3.5 px-4">封禁时间</th>
                  <th className="py-3.5 px-4">到期解封时间</th>
                  <th className="py-3.5 px-5 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gdivider">
                {items.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-16 text-center text-gmuted">
                      当前暂无被封禁的恶意 IP（也可在「安全态势」或「实时日志」中一键拉黑或加白）
                    </td>
                  </tr>
                )}
                {items.map((b) => (
                  <tr key={b.ip} className="hover:bg-gsurface/60">
                    <td className="py-3 px-5 font-mono font-semibold text-gred">{b.ip}</td>
                    <td className="py-3 px-4 text-gtext">{b.reason}</td>
                    <td className="py-3 px-4 text-gmuted">
                      <div className="font-mono">{b.backend}</div>
                      {b.enforcement && <div title={b.enforcement.note} className={b.enforcement.state === 'verified' ? 'text-ggreen' : 'text-[#B06000]'}>
                        {b.enforcement.state === 'verified' ? '内核规则已验证' : b.enforcement.state === 'expired' ? '记录已到期' : '内核规则未验证'}
                      </div>}
                    </td>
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
      )}
    </div>
  );
};
