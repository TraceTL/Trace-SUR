import React, { useEffect, useState } from 'react';
import {
  Plus,
  Trash2,
  Edit3,
  ShieldCheck,
  Sliders,
  Sparkles,
  CheckCircle2,
  X,
  Link2,
  Globe,
} from 'lucide-react';
import { apiFetch, formatNumber, formatUnixTime } from '../api';
import { ConfirmDiffModal } from './Modals';
import { MotionModal, SlidingTabs } from './MotionPrimitives';

const FIELD_LABELS: Record<string, string> = {
  uri: 'URL 路径 (URI)',
  query: 'URL 查询参数 (Query)',
  ua: '客户端 User-Agent',
  ip: '来源真实 IP / 网段',
  referer: '访问来路 (Referer)',
  method: 'HTTP 请求方法',
  post_body: 'POST 请求原文',
  country: '来源国家 (如 美国)',
  province: '来源省份 (如 广东)',
};

const OPERATOR_LABELS: Record<string, string> = {
  contains: '包含关键词',
  not_contains: '不包含关键词',
  equals: '完全等于',
  prefix: '前缀匹配',
  regex: '正则表达式 (Regex)',
};

const ACTION_BADGES: Record<string, { label: string; cls: string }> = {
  allow: { label: '白名单放行', cls: 'bg-ggreen-tint text-ggreen' },
  alert: { label: '仅记录告警', cls: 'bg-gyellow-tint text-[#B06000]' },
  block: { label: '封禁来源 IP', cls: 'bg-gred-tint text-gred' },
};

const RULE_TEMPLATES = [
  {
    name: '放行微信/支付宝异步回调接口',
    priority: 10,
    field: 'uri',
    operator: 'prefix',
    pattern: '/api/pay/notify',
    window_sec: 0,
    threshold: 1,
    action: 'allow',
    ban_duration: 0,
  },
  {
    name: '高频爆破登录接口自动拉黑',
    priority: 30,
    field: 'uri',
    operator: 'contains',
    pattern: '/wp-login.php',
    window_sec: 30,
    threshold: 15,
    action: 'block',
    ban_duration: 3600,
  },
  {
    name: '拦截常见恶意采集爬虫 UA',
    priority: 40,
    field: 'ua',
    operator: 'regex',
    pattern: '(?i)(python-requests|go-http-client|masscan|zgrab)',
    window_sec: 10,
    threshold: 8,
    action: 'block',
    ban_duration: 7200,
  },
  {
    name: '敏感 .env / .git 探测立即拉黑',
    priority: 20,
    field: 'uri',
    operator: 'regex',
    pattern: '(?i)(\\.env|\\.git/config|phpinfo\\.php)',
    window_sec: 0,
    threshold: 1,
    action: 'block',
    ban_duration: 86400,
  },
];

// ==================== 1. Custom Defense Rule Builder (#5) ====================

export const CustomRulesPanel: React.FC<{
  refreshTick?: number;
  notify: (m: string, err?: boolean) => void;
}> = ({ refreshTick = 0, notify }) => {
  const [rules, setRules] = useState<any[]>([]);
  const [editingRule, setEditingRule] = useState<any | null>(null);
  const [deletingRule, setDeletingRule] = useState<any | null>(null);
  const [saving, setSaving] = useState(false);

  const loadRules = () => {
    apiFetch<{ items: any[] }>('/api/v1/security/rules')
      .then((res) => setRules(res.items || []))
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    loadRules();
  }, [refreshTick]);

  const openCreateModal = (tpl?: any) => {
    setEditingRule(
      tpl
        ? { ...tpl, id: '', enabled: true }
        : {
            id: '',
            name: '',
            enabled: true,
            priority: 50,
            field: 'uri',
            operator: 'contains',
            pattern: '',
            window_sec: 0,
            threshold: 1,
            action: 'block',
            ban_duration: 3600,
          }
    );
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingRule?.name?.trim() || !editingRule?.pattern?.trim()) {
      notify('请填写规则名称与匹配特征内容', true);
      return;
    }
    setSaving(true);
    try {
      await apiFetch('/api/v1/security/rules', {
        method: 'POST',
        body: JSON.stringify({
          ...editingRule,
          priority: Number(editingRule.priority || 50),
          window_sec: Number(editingRule.window_sec || 0),
          threshold: Math.max(1, Number(editingRule.threshold || 1)),
          ban_duration: Number(editingRule.ban_duration ?? 3600),
        }),
      });
      notify(editingRule.id ? '自定义防御规则已更新生效' : '已新增自定义防御规则并热加载生效');
      setEditingRule(null);
      loadRules();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnable = async (r: any) => {
    try {
      await apiFetch('/api/v1/security/rules', {
        method: 'POST',
        body: JSON.stringify({ ...r, enabled: !r.enabled }),
      });
      notify(`规则「${r.name}」已${!r.enabled ? '启用' : '暂停'}`);
      loadRules();
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  const handleDeleteConfirmed = async () => {
    if (!deletingRule) return;
    setSaving(true);
    try {
      await apiFetch(`/api/v1/security/rules/${encodeURIComponent(deletingRule.id)}`, {
        method: 'DELETE',
      });
      notify(`已删除自定义规则：${deletingRule.name}`);
      setDeletingRule(null);
      loadRules();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="g-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Sliders className="w-4 h-4 text-gblue" />
              <h3 className="text-sm font-semibold text-gtext">自定义防御与精准放行规则引擎</h3>
              <span className="px-2 py-0.5 rounded-full bg-gblue-tint text-gblue text-[11px] font-semibold">
                共 {rules.length} 条规则
              </span>
            </div>
            <p className="text-xs text-gmuted mt-0.5">
              优先级数字越小越先执行，优先于内置 CC 与被动 WAF 评分引擎运行；支持正则匹配、滑动时间窗计数及一键放行/告警/封禁。
            </p>
          </div>
          <button type="button" onClick={() => openCreateModal()} className="g-btn-primary !text-xs">
            <Plus className="w-4 h-4" />
            新增自定义规则
          </button>
        </div>

        {/* One-click Rule Templates */}
        <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
          <span className="text-gmuted inline-flex items-center gap-1">
            <Sparkles className="w-3.5 h-3.5 text-gblue" />
            快捷模板：
          </span>
          {RULE_TEMPLATES.map((tpl, idx) => (
            <button
              type="button"
              key={idx}
              onClick={() => openCreateModal(tpl)}
              className="px-2.5 py-1 rounded-full bg-gsurface hover:bg-gblue-tint hover:text-gblue border border-gdivider transition text-[11px] font-medium text-gtext"
            >
              + {tpl.name}
            </button>
          ))}
        </div>
      </div>

      {/* Rules Table */}
      <div className="g-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-4">优先级</th>
                <th className="py-3 px-3">规则名称</th>
                <th className="py-3 px-3">匹配条件表达式</th>
                <th className="py-3 px-3">触发频率条件</th>
                <th className="py-3 px-3">执行动作</th>
                <th className="py-3 px-3 text-right">累计命中</th>
                <th className="py-3 px-3 text-center">启用状态</th>
                <th className="py-3 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {rules.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-gmuted">
                    暂无自定义防御规则，可点击右上角「新增自定义规则」或上方「快捷模板」快速创建
                  </td>
                </tr>
              )}
              {rules.map((r) => {
                const act = ACTION_BADGES[r.action] || ACTION_BADGES.alert;
                return (
                  <tr key={r.id} className="hover:bg-gsurface/50 transition">
                    <td className="py-3 px-4 font-mono text-gmuted">P{r.priority}</td>
                    <td className="py-3 px-3 font-semibold text-gtext">{r.name}</td>
                    <td className="py-3 px-3 max-w-xs">
                      <span className="text-gblue font-medium">{FIELD_LABELS[r.field] || r.field}</span>{' '}
                      <span className="text-gmuted">{OPERATOR_LABELS[r.operator] || r.operator}</span>{' '}
                      <code className="bg-gsurface px-1.5 py-0.5 rounded border border-gdivider font-mono break-all">
                        {r.pattern}
                      </code>
                    </td>
                    <td className="py-3 px-3 text-gmuted whitespace-nowrap">
                      {r.window_sec > 0 && r.threshold > 1
                        ? `${r.window_sec} 秒内 ≥ ${r.threshold} 次`
                        : '单次命中立即触发'}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${act.cls}`}>
                        {act.label}
                        {r.action === 'block'
                          ? r.ban_duration > 0
                            ? ` (${Math.round(r.ban_duration / 60)}m)`
                            : ' (永久)'
                          : ''}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right font-semibold text-gtext">
                      {formatNumber(r.hit_count || 0)}
                    </td>
                    <td className="py-3 px-3 text-center">
                      <input
                        type="checkbox"
                        checked={!!r.enabled}
                        onChange={() => handleToggleEnable(r)}
                        className="rounded text-gblue cursor-pointer"
                      />
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                      <button
                        type="button"
                        onClick={() => setEditingRule({ ...r })}
                        className="p-1.5 rounded-lg hover:bg-gsurface text-gmuted hover:text-gblue transition"
                        title="编辑规则"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeletingRule(r)}
                        className="p-1.5 rounded-lg hover:bg-gred-tint text-gmuted hover:text-gred transition"
                        title="删除规则"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add / Edit Custom Rule Modal */}
      <MotionModal open={editingRule !== null} onClose={() => setEditingRule(null)} maxWidthClass="max-w-xl">
        {editingRule && (
          <form onSubmit={handleSaveRule}>
            <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
              <div className="flex items-center gap-2 text-base font-semibold text-gtext">
                <Sliders className="w-5 h-5 text-gblue" />
                <span>{editingRule.id ? '编辑自定义防御规则' : '新增自定义防御规则'}</span>
              </div>
              <button
                type="button"
                onClick={() => setEditingRule(null)}
                className="p-1 rounded-full hover:bg-gsurface text-gmuted"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2">
                  <label className="block text-gmuted mb-1">规则名称</label>
                  <input
                    value={editingRule.name}
                    onChange={(e) => setEditingRule({ ...editingRule, name: e.target.value })}
                    placeholder="例如：拦截恶意后台爆破 / 放行第三方回调"
                    className="g-input"
                    required
                  />
                </div>
                <div>
                  <label className="block text-gmuted mb-1">优先级 (越小越优先)</label>
                  <input
                    type="number"
                    min={1}
                    max={999}
                    value={editingRule.priority}
                    onChange={(e) => setEditingRule({ ...editingRule, priority: Number(e.target.value) })}
                    className="g-input font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-gmuted mb-1">匹配字段</label>
                  <select
                    value={editingRule.field}
                    onChange={(e) => setEditingRule({ ...editingRule, field: e.target.value })}
                    className="g-input"
                  >
                    {Object.entries(FIELD_LABELS).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-gmuted mb-1">匹配运算符</label>
                  <select
                    value={editingRule.operator}
                    onChange={(e) => setEditingRule({ ...editingRule, operator: e.target.value })}
                    className="g-input"
                  >
                    {Object.entries(OPERATOR_LABELS).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-gmuted mb-1">匹配目标值 / 正则表达式</label>
                <input
                  value={editingRule.pattern}
                  onChange={(e) => setEditingRule({ ...editingRule, pattern: e.target.value })}
                  placeholder={
                    editingRule.operator === 'regex'
                      ? '例如 (?i)(union.*select|/etc/passwd)'
                      : '例如 /api/webhook 或 192.0.2.0/24'
                  }
                  className="g-input font-mono"
                  required
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 bg-gsurface p-3.5 rounded-xl border border-gdivider">
                <div>
                  <label className="block text-gmuted mb-1">滑动统计时间窗 (秒，0=单次立即触发)</label>
                  <input
                    type="number"
                    min={0}
                    max={3600}
                    value={editingRule.window_sec}
                    onChange={(e) => setEditingRule({ ...editingRule, window_sec: Number(e.target.value) })}
                    className="g-input font-mono bg-white"
                  />
                </div>
                <div>
                  <label className="block text-gmuted mb-1">窗口内命中次数阈值 (≥ N 次触发)</label>
                  <input
                    type="number"
                    min={1}
                    max={10000}
                    value={editingRule.threshold}
                    onChange={(e) => setEditingRule({ ...editingRule, threshold: Number(e.target.value) })}
                    disabled={!editingRule.window_sec || editingRule.window_sec <= 0}
                    className="g-input font-mono bg-white disabled:opacity-50"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-gmuted mb-1">命中后处置动作</label>
                  <select
                    value={editingRule.action}
                    onChange={(e) => setEditingRule({ ...editingRule, action: e.target.value })}
                    className="g-input font-medium"
                  >
                    <option value="allow">🟢 白名单直接放行（跳过后续 CC 与 WAF 检测）</option>
                    <option value="alert">🟡 仅记录安全审计告警（不封禁 IP）</option>
                    <option value="block">🔴 记录告警并通过内核防火墙封禁 IP</option>
                  </select>
                </div>
                {editingRule.action === 'block' && (
                  <div>
                    <label className="block text-gmuted mb-1">防火墙封禁时长 (秒，0=永久封禁)</label>
                    <input
                      type="number"
                      min={0}
                      value={editingRule.ban_duration}
                      onChange={(e) => setEditingRule({ ...editingRule, ban_duration: Number(e.target.value) })}
                      className="g-input font-mono"
                    />
                  </div>
                )}
              </div>
            </div>

            <div className="px-6 py-4 border-t border-gdivider flex justify-end gap-2.5">
              <button type="button" onClick={() => setEditingRule(null)} className="g-btn-secondary">
                取消
              </button>
              <button type="submit" disabled={saving} className="g-btn-primary">
                <CheckCircle2 className="w-4 h-4" />
                {saving ? '保存中...' : '保存并立即生效'}
              </button>
            </div>
          </form>
        )}
      </MotionModal>

      <ConfirmDiffModal
        open={deletingRule !== null}
        title="确认删除自定义防御规则？"
        diffs={
          deletingRule
            ? [
                {
                  label: `规则「${deletingRule.name}」`,
                  before: `${FIELD_LABELS[deletingRule.field] || deletingRule.field} ${deletingRule.pattern}`,
                  after: '永久删除',
                },
              ]
            : []
        }
        impacts={[
          deletingRule?.action === 'allow'
            ? '删除该放行规则后，原本被豁免的请求将重新进入内置 CC 与 WAF 检测流程。'
            : '删除该拦截/告警规则后，安全引擎将不再按此自定义特征单独拦截或记录事件。',
        ]}
        confirmText="确认删除规则"
        danger
        loading={saving}
        onConfirm={handleDeleteConfirmed}
        onClose={() => setDeletingRule(null)}
      />
    </div>
  );
};

// ==================== 2. Whitelist Management Center (#10) ====================

export const WhitelistPanel: React.FC<{
  refreshTick?: number;
  notify: (m: string, err?: boolean) => void;
}> = ({ refreshTick = 0, notify }) => {
  const [filterType, setFilterType] = useState<'all' | 'ip' | 'uri'>('all');
  const [items, setItems] = useState<any[]>([]);
  const [newType, setNewType] = useState<'ip' | 'uri'>('ip');
  const [newVal, setNewVal] = useState('');
  const [newRemark, setNewRemark] = useState('');
  const [adding, setAdding] = useState(false);
  const [removingItem, setRemovingItem] = useState<any | null>(null);
  const [removingBusy, setRemovingBusy] = useState(false);

  const loadItems = () => {
    const q = filterType === 'all' ? '' : `?type=${filterType}`;
    apiFetch<{ items: any[] }>(`/api/v1/security/whitelist${q}`)
      .then((res) => setItems(res.items || []))
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    loadItems();
  }, [filterType, refreshTick]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newVal.trim()) return;
    setAdding(true);
    try {
      await apiFetch('/api/v1/security/whitelist', {
        method: 'POST',
        body: JSON.stringify({
          type: newType,
          value: newVal.trim(),
          remark: newRemark.trim() || '管理员手动添加豁免',
          source: 'manual',
        }),
      });
      notify(
        newType === 'ip'
          ? `已将 IP/网段 ${newVal.trim()} 加入白名单（若此前被封已自动解封）`
          : `已将 URL 路径 ${newVal.trim()} 加入白名单`
      );
      setNewVal('');
      setNewRemark('');
      loadItems();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setAdding(false);
    }
  };

  const handleConfirmRemove = async () => {
    if (!removingItem) return;
    setRemovingBusy(true);
    try {
      await apiFetch(`/api/v1/security/whitelist?id=${encodeURIComponent(removingItem.id)}`, {
        method: 'DELETE',
      });
      notify(`已取消白名单: ${removingItem.value}`);
      setRemovingItem(null);
      loadItems();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setRemovingBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Add Whitelist Card */}
      <div className="g-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-ggreen" />
              <h3 className="text-sm font-semibold text-gtext">全局防误封白名单管理中心（IP 网段 & URL 路径）</h3>
            </div>
            <p className="text-xs text-gmuted mt-0.5">
              无论从单个攻击详情页一键加白，还是在此处手动录入，均支持随时查看审计来源并一键取消白名单。
            </p>
          </div>
          <SlidingTabs<typeof filterType>
            layoutId="whitelist-type-tabs"
            size="xs"
            value={filterType}
            onChange={setFilterType}
            options={[
              { key: 'all', label: '全部豁免项' },
              { key: 'ip', label: 'IP / CIDR 网段' },
              { key: 'uri', label: 'URL 路径前缀' },
            ]}
          />
        </div>

        <form onSubmit={handleAdd} className="grid grid-cols-1 md:grid-cols-12 gap-2.5 text-xs pt-1">
          <div className="md:col-span-3">
            <select
              value={newType}
              onChange={(e) => setNewType(e.target.value as 'ip' | 'uri')}
              className="g-input"
            >
              <option value="ip">豁免来源 IP / CIDR 网段</option>
              <option value="uri">豁免目标 URL 路径前缀</option>
            </select>
          </div>
          <div className="md:col-span-4">
            <input
              value={newVal}
              onChange={(e) => setNewVal(e.target.value)}
              placeholder={newType === 'ip' ? '如 203.0.113.8 或 203.0.113.0/24' : '如 /api/webhook/pay'}
              className="g-input font-mono"
              required
            />
          </div>
          <div className="md:col-span-3">
            <input
              value={newRemark}
              onChange={(e) => setNewRemark(e.target.value)}
              placeholder="备注说明（如：办公室固定出口 IP）"
              className="g-input"
            />
          </div>
          <div className="md:col-span-2 flex">
            <button type="submit" disabled={adding} className="g-btn-primary w-full justify-center !text-xs">
              <Plus className="w-3.5 h-3.5" />
              {adding ? '添加中...' : '加入白名单'}
            </button>
          </div>
        </form>
      </div>

      {/* Whitelist Table */}
      <div className="g-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-4">类型</th>
                <th className="py-3 px-4">豁免内容 (IP / CIDR / URL)</th>
                <th className="py-3 px-4">添加来源</th>
                <th className="py-3 px-4">备注说明</th>
                <th className="py-3 px-4">生效时间</th>
                <th className="py-3 px-5 text-right">管理操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-gmuted">
                    当前暂无白名单记录（也可点击任意一条安全审计流水打开详情抽屉一键加入白名单）
                  </td>
                </tr>
              )}
              {items.map((it) => (
                <tr key={it.id} className="hover:bg-gsurface/50 transition">
                  <td className="py-3 px-4 whitespace-nowrap">
                    {it.type === 'ip' ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-ggreen-tint text-ggreen font-semibold text-[11px]">
                        <Globe className="w-3 h-3" />
                        IP / 网段
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-gblue-tint text-gblue font-semibold text-[11px]">
                        <Link2 className="w-3 h-3" />
                        URL 路径
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-4 font-mono font-semibold text-gtext">{it.value}</td>
                  <td className="py-3 px-4 text-gmuted whitespace-nowrap">
                    {it.source === 'security_event'
                      ? '攻击详情页加白'
                      : it.source === 'system'
                      ? '系统配置同步'
                      : '手动录入'}
                  </td>
                  <td className="py-3 px-4 text-gtext max-w-xs truncate" title={it.remark}>
                    {it.remark || '-'}
                  </td>
                  <td className="py-3 px-4 text-gmuted whitespace-nowrap">{formatUnixTime(it.created_at)}</td>
                  <td className="py-3 px-5 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => setRemovingItem(it)}
                      className="inline-flex items-center gap-1 px-3 py-1 rounded-full border border-gborder hover:border-gred/40 hover:bg-gred-tint hover:text-gred transition font-medium"
                    >
                      <Trash2 className="w-3 h-3" />
                      取消白名单
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmDiffModal
        open={removingItem !== null}
        title="确认取消该白名单豁免项？"
        diffs={
          removingItem
            ? [
                {
                  label: removingItem.type === 'ip' ? 'IP / 网段白名单' : 'URL 路径白名单',
                  before: `${removingItem.value} (永久放行)`,
                  after: '取消白名单 (恢复安全规则监测)',
                },
              ]
            : []
        }
        impacts={[
          removingItem?.type === 'ip'
            ? '取消后，该 IP 将不再享受免检测与防封禁保护；若后续请求触发 CC 阈值或高危载荷且开启了自动联防，可能会被防火墙拦截。'
            : '取消后，发往该 URL 路径的请求将重新接受被动 WAF 注入评分与 CC 突发检测。',
        ]}
        confirmText="确认取消白名单"
        danger
        loading={removingBusy}
        onConfirm={handleConfirmRemove}
        onClose={() => setRemovingItem(null)}
      />
    </div>
  );
};
