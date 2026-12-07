import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  X,
  ShieldBan,
  Copy,
  Check,
  Code2,
  Terminal,
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  ShieldCheck,
  Unlock,
  FileSearch,
  Link2,
} from 'lucide-react';
import { apiFetch, formatBytes, formatUnixTime, statusColorClass } from '../api';
import { MotionModal, SlidingTabs } from './MotionPrimitives';

// ==================== 1. Block IP Firewall Modal ====================

export const BlockIPModal: React.FC<{
  ip: string | null;
  siteId?: string;
  onClose: () => void;
  onSuccess: () => void;
  notify: (msg: string, isErr?: boolean) => void;
}> = ({ ip, siteId = 'all', onClose, onSuccess, notify }) => {
  const [targetIP, setTargetIP] = useState(ip || '');
  const [duration, setDuration] = useState<number>(86400);
  const [reason, setReason] = useState('高频异常请求 / 恶意扫描');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (ip !== null) setTargetIP(ip);
  }, [ip]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetIP.trim()) return;
    setSubmitting(true);
    try {
      await apiFetch('/api/v1/firewall/blocks', {
        method: 'POST',
        body: JSON.stringify({
          ip: targetIP.trim(),
          reason: reason.trim(),
          site_id: siteId,
          duration_sec: duration,
        }),
      });
      notify(`已在系统内核防火墙层封禁 ${targetIP}`);
      onSuccess();
      onClose();
    } catch (err: any) {
      notify(err.message || '封禁失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const durations = [
    { label: '10 分钟', val: 600 },
    { label: '1 小时', val: 3600 },
    { label: '24 小时', val: 86400 },
    { label: '7 天', val: 7 * 86400 },
    { label: '永久封禁', val: 0 },
  ];

  return (
    <MotionModal open={ip !== null} onClose={onClose} maxWidthClass="max-w-md">
      <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
        <div className="flex items-center gap-2 text-base font-semibold text-gtext">
          <ShieldBan className="w-5 h-5 text-gred" />
          <span>内核防火墙一键拉黑 IP</span>
        </div>
        <button onClick={onClose} className="p-1 rounded-full hover:bg-gsurface text-gmuted transition">
          <X className="w-5 h-5" />
        </button>
      </div>
      <form onSubmit={handleSubmit} className="p-6 space-y-4">
        <div className="bg-gblue-tint/60 border border-gblue/20 rounded-xl p-3 text-xs text-gtext leading-relaxed">
          通过系统防火墙独立集合（<code className="font-mono">trace_drop</code>）拦截流量，不改动 Web 配置，并自动豁免管理员 IP 与白名单。自动封禁仅采用阶梯时长，手动拉黑支持永久封禁。
        </div>
        <div>
          <label className="block text-xs font-medium text-gmuted mb-1.5">目标 IP 或 CIDR 网段（如 1.2.3.0/24）</label>
          <input
            value={targetIP}
            onChange={(e) => setTargetIP(e.target.value)}
            placeholder="例如 183.60.12.99 或 183.60.12.0/24"
            className="g-input font-mono"
            required
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-gmuted mb-1.5">封禁时长（到期自动解封）</label>
          <div className="flex flex-wrap gap-2">
            {durations.map((d) => (
              <button
                type="button"
                key={d.val}
                onClick={() => setDuration(d.val)}
                className={`g-chip border ${
                  duration === d.val
                    ? 'bg-gblue-tint border-gblue text-gblue'
                    : 'bg-white border-gborder text-gmuted hover:bg-gsurface'
                }`}
              >
                {d.label}
              </button>
            ))}
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-gmuted mb-1.5">封禁原因备注</label>
          <input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            className="g-input"
            placeholder="填写封禁备注便于日后审计"
          />
        </div>
        <div className="pt-2 flex justify-end gap-2.5">
          <button type="button" onClick={onClose} className="g-btn-secondary">
            取消
          </button>
          <button type="submit" disabled={submitting} className="g-btn-primary !bg-gred hover:!bg-[#B3261E]">
            {submitting ? '正在下发规则...' : '立即封禁'}
          </button>
        </div>
      </form>
    </MotionModal>
  );
};

// ==================== 2. Zero-Intrusion Nginx Enhanced Log Snippet Modal ====================

export const SnippetModal: React.FC<{
  open: boolean;
  siteId?: string;
  logPath?: string;
  onClose: () => void;
}> = ({ open, siteId = 'all', logPath = '', onClose }) => {
  const [data, setData] = useState<any>(null);
  const [tab, setTab] = useState<'json_native' | 'openresty_lua' | 'apache_json'>('json_native');
  const [postMode, setPostMode] = useState<'500_only' | 'all' | 'off'>('500_only');
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    if (!open) return;
    const params = new URLSearchParams();
    if (siteId) params.set('site_id', siteId);
    if (logPath) params.set('log_path', logPath);
    params.set('post_mode', postMode);
    apiFetch(`/api/v1/snippets?${params.toString()}`)
      .then((res) => {
        setData(res);
        if (res?.env?.recommended_tab) {
          setTab(res.env.recommended_tab);
        }
      })
      .catch(() => {});
  }, [open, siteId, logPath, postMode]);

  const copyText = (key: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 2000);
  };

  const step1Code =
    tab === 'apache_json'
      ? data?.apache_json_global
      : tab === 'openresty_lua'
      ? data?.openresty_http
      : data?.native_json_http;

  const step2Code =
    tab === 'apache_json'
      ? data?.apache_json_vhost
      : tab === 'openresty_lua'
      ? data?.openresty_server
      : data?.native_json_server;

  return (
    <MotionModal open={open} onClose={onClose} maxWidthClass="max-w-3xl">
      <div className="max-h-[86vh] flex flex-col">
        <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
          <div className="flex items-center gap-2 text-base font-semibold text-gtext">
            <Code2 className="w-5 h-5 text-gblue" />
            <span>Nginx / Apache 增强日志配置生成器</span>
          </div>
          <button onClick={onClose} className="p-1 rounded-full hover:bg-gsurface text-gmuted transition">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto space-y-4">
          <div className="bg-gsurface border border-gdivider rounded-xl p-3.5 text-xs space-y-1">
            <div className="font-medium text-gtext">
              Trace 默认可直接解析标准 Nginx / Apache 日志；如需额外采集耗时、源端口、转发链或 POST 原文，可按需应用下方配置。
            </div>
            {data?.env && (
              <div className="text-gmuted">
                环境检测：
                {data.env.detected
                  ? `Nginx (${data.env.version}${data.env.has_lua_module ? ', 支持 Lua' : ''})`
                  : '未检测到 Nginx'}
                {' · '}
                {data.env.apache_detected ? `Apache (${data.env.apache_version || '已安装'})` : '未检测到 Apache'}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <SlidingTabs<typeof tab>
              layoutId="snippet-mode-tabs"
              value={tab}
              onChange={setTab}
              options={[
                { key: 'json_native', label: 'Nginx 原生 JSON' },
                { key: 'openresty_lua', label: 'OpenResty / Lua 增强' },
                { key: 'apache_json', label: 'Apache 2.4 JSON' },
              ]}
            />

            {tab === 'openresty_lua' && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-gmuted">POST 原文策略：</span>
                <select
                  value={postMode}
                  onChange={(e) => setPostMode(e.target.value as any)}
                  className="px-3 py-1.5 rounded-lg border border-gborder bg-white text-xs"
                >
                  <option value="500_only">仅 500 错误请求记录 POST 原文（推荐）</option>
                  <option value="all">记录所有 POST/PUT 请求原文</option>
                  <option value="off">不记录 POST 原文</option>
                </select>
              </div>
            )}
          </div>

          {tab === 'apache_json' && (
            <div className="text-xs text-gmuted bg-amber-50 border border-amber-200 rounded-xl px-3.5 py-2.5">
              说明：Apache 2.4 原生 <code className="font-mono">LogFormat</code> 支持微秒耗时（<code className="font-mono">%D</code>）、真实转发 IP 与完整请求头；受限于 Apache 模块架构，原生日志无法直接记录 POST 请求体。
            </div>
          )}

          {data && (
            <div className="space-y-4">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-gtext">
                    {tab === 'apache_json'
                      ? '第一步：全局 apache2.conf / httpd.conf 日志格式定义（只需添加一次）'
                      : '第一步：全局 http { ... } 块配置（只需添加一次）'}
                  </span>
                  <button
                    onClick={() => copyText('http', step1Code || '')}
                    className="inline-flex items-center gap-1 text-xs text-gblue hover:underline"
                  >
                    {copiedKey === 'http' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedKey === 'http' ? '已复制' : '复制代码'}
                  </button>
                </div>
                <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 text-xs font-mono overflow-x-auto leading-relaxed">
                  {step1Code}
                </pre>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-gtext">
                    {tab === 'apache_json'
                      ? '第二步：对应站点 <VirtualHost> 块配置'
                      : '第二步：对应网站 server { ... } 块配置'}
                  </span>
                  <button
                    onClick={() => copyText('srv', step2Code || '')}
                    className="inline-flex items-center gap-1 text-xs text-gblue hover:underline"
                  >
                    {copiedKey === 'srv' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedKey === 'srv' ? '已复制' : '复制代码'}
                  </button>
                </div>
                <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 text-xs font-mono overflow-x-auto leading-relaxed">
                  {step2Code}
                </pre>
              </div>

              <div className="text-xs text-gmuted flex items-center gap-2">
                <Terminal className="w-4 h-4 text-gblue shrink-0" />
                <span>
                  {tab === 'apache_json' ? (
                    <>
                      粘贴后执行 <code className="bg-gsurface px-1.5 py-0.5 rounded border border-gdivider font-mono">apachectl -t &amp;&amp; apachectl graceful</code>，Trace 将自动识别 JSON 日志。
                    </>
                  ) : (
                    <>
                      粘贴后执行 <code className="bg-gsurface px-1.5 py-0.5 rounded border border-gdivider font-mono">nginx -t &amp;&amp; nginx -s reload</code>，Trace 将自动识别新格式。
                    </>
                  )}
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </MotionModal>
  );
};

// ==================== 3. Google Cloud Logging Smooth Slide-Over Drawer ====================

export const LogDetailDrawer: React.FC<{
  entry: any | null;
  onClose: () => void;
  onBlockIP: (ip: string) => void;
}> = ({ entry, onClose, onBlockIP }) => {
  const [copiedBody, setCopiedBody] = useState(false);

  let formattedPost = entry?.post_body || '';
  if (formattedPost) {
    try {
      formattedPost = JSON.stringify(JSON.parse(formattedPost), null, 2);
    } catch {
      // keep plain text
    }
  }

  return (
    <AnimatePresence>
      {entry && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[1px] flex justify-end"
          onClick={onClose}
        >
          <motion.div
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ type: 'spring', stiffness: 400, damping: 36 }}
            className="bg-white w-full max-w-2xl h-full border-l border-gborder shadow-2xl flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${statusColorClass(entry.status)}`}>
                    HTTP {entry.status}
                  </span>
                  <span className="text-xs font-mono font-semibold text-gblue bg-gblue-tint px-2 py-0.5 rounded">
                    {entry.method}
                  </span>
                  <span className="text-xs text-gmuted tabular-nums">{formatUnixTime(entry.timestamp)}</span>
                </div>
                <div className="text-sm font-mono text-gtext mt-1.5 break-all line-clamp-2">{entry.uri}</div>
              </div>
              <button onClick={onClose} className="p-1.5 rounded-full hover:bg-gsurface text-gmuted transition">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5 flex-1 text-sm">
              <div className="flex items-center justify-between bg-gsurface p-3.5 rounded-xl border border-gdivider">
                <div>
                  <div className="text-xs text-gmuted">真实访客 IP（等保溯源含源端口）</div>
                  <div className="font-mono font-semibold text-gtext mt-0.5">
                    {entry.remote_ip}
                    {entry.remote_port > 0 && <span className="text-gblue ml-1">:{entry.remote_port}</span>}
                    <span className="ml-2 text-xs font-sans font-normal text-gmuted">
                      {[entry.country, entry.province, entry.city, entry.isp].filter(Boolean).join(' · ')}
                    </span>
                  </div>
                </div>
                {entry.is_local_self ? <span className="g-chip">本机 / 内网 IP</span> : <button
                  onClick={() => onBlockIP(entry.remote_ip)}
                  className="g-btn-secondary !border-gred/40 !text-gred hover:!bg-gred-tint !py-1.5 !px-3 !text-xs"
                >
                  <ShieldBan className="w-3.5 h-3.5" />
                  封禁此 IP
                </button>}
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <InfoCell label="所属站点" value={entry.site_name || entry.host || entry.site_id} />
                <InfoCell label="访问域名 (Host)" value={entry.host || '-'} mono />
                <InfoCell label="客户端源端口 ($remote_port)" value={entry.remote_port > 0 ? String(entry.remote_port) : '未开启增强日志'} mono />
                <InfoCell label="直连对端 IP ($remote_addr)" value={entry.direct_ip || entry.remote_ip} mono />
                <InfoCell label="完整代理转发 IP 链 (X-Forwarded-For)" value={entry.x_forwarded_for || '直连无代理'} mono span2 />
                <InfoCell label="协议版本" value={entry.protocol || 'HTTP/1.1'} mono />
                <InfoCell
                  label="响应耗时 / 传输大小"
                  value={`${entry.request_time_ms ? entry.request_time_ms.toFixed(2) + ' ms' : '-'}  /  ${formatBytes(entry.bytes_sent)}`}
                />
                <InfoCell
                  label="客户端环境 / 蜘蛛标识"
                  value={
                    entry.spider_label
                      ? `🕷️ ${entry.spider_label} (${entry.spider_name})`
                      : `${entry.device_type} · ${entry.os} · ${entry.browser}`
                  }
                  span2
                />
                <InfoCell label="访问来路 (Referer)" value={entry.referer || '直接访问 (Direct)'} mono span2 />
                <InfoCell label="完整 User-Agent" value={entry.user_agent || '-'} mono span2 />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-gtext">POST 请求原文 (Request Body)</span>
                  {formattedPost && (
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(formattedPost);
                        setCopiedBody(true);
                        setTimeout(() => setCopiedBody(false), 1800);
                      }}
                      className="inline-flex items-center gap-1 text-xs text-gblue hover:underline"
                    >
                      {copiedBody ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedBody ? '已复制原文' : '复制原文'}
                    </button>
                  )}
                </div>
                {formattedPost ? (
                  <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all max-h-72">
                    {formattedPost}
                  </pre>
                ) : (
                  <div className="bg-gsurface border border-gdivider rounded-xl p-4 text-xs text-gmuted flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>当前请求未携带或未记录 POST 请求原文。</span>
                  </div>
                )}
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
};

const InfoCell: React.FC<{ label: string; value: string; mono?: boolean; span2?: boolean }> = ({
  label,
  value,
  mono,
  span2,
}) => (
  <div className={`border border-gdivider rounded-xl p-3 bg-white ${span2 ? 'col-span-2' : ''}`}>
    <div className="text-[11px] text-gmuted mb-1">{label}</div>
    <div className={`text-xs text-gtext break-all ${mono ? 'font-mono' : 'font-medium'}`}>{value}</div>
  </div>
);

// ==================== 4. Settings & Action Secondary Confirmation Modal (#9) ====================

export interface DiffItem {
  label: string;
  before: string;
  after: string;
}

export const ConfirmDiffModal: React.FC<{
  open: boolean;
  title: string;
  description?: string;
  diffs: DiffItem[];
  impacts: string[];
  confirmText?: string;
  danger?: boolean;
  loading?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}> = ({
  open,
  title,
  description,
  diffs,
  impacts,
  confirmText = '确认生效变更',
  danger = false,
  loading = false,
  onConfirm,
  onClose,
}) => {
  return (
    <MotionModal open={open} onClose={onClose} maxWidthClass="max-w-xl">
      <div className="max-h-[85vh] flex flex-col">
        <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
          <div className="flex items-center gap-2 text-base font-semibold text-gtext">
            <AlertTriangle className={`w-5 h-5 ${danger ? 'text-gred' : 'text-gblue'}`} />
            <span>{title}</span>
          </div>
          <button onClick={onClose} className="p-1 rounded-full hover:bg-gsurface text-gmuted transition">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto space-y-4 text-xs">
          {description && <p className="text-gmuted leading-relaxed">{description}</p>}

          {diffs.length > 0 && (
            <div>
              <div className="font-semibold text-gtext mb-2">即将生效的配置变更明细（共 {diffs.length} 项）：</div>
              <div className="border border-gdivider rounded-xl divide-y divide-gdivider overflow-hidden bg-gsurface/40">
                {diffs.map((d, idx) => (
                  <div key={idx} className="p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <span className="font-medium text-gtext shrink-0">{d.label}</span>
                    <div className="flex items-center flex-wrap gap-1.5 font-mono text-[11px]">
                      <span className="px-2 py-0.5 rounded bg-gray-100 text-gmuted line-through max-w-[190px] truncate" title={d.before}>
                        {d.before || '未设置'}
                      </span>
                      <ArrowRight className="w-3.5 h-3.5 text-gmuted shrink-0" />
                      <span
                        className={`px-2 py-0.5 rounded font-semibold max-w-[210px] truncate ${
                          danger ? 'bg-gred-tint text-gred' : 'bg-gblue-tint text-gblue'
                        }`}
                        title={d.after}
                      >
                        {d.after || '未设置'}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div
            className={`rounded-xl p-3.5 border space-y-1.5 ${
              danger ? 'bg-gred-tint/40 border-gred/25' : 'bg-gblue-tint/50 border-gblue/20'
            }`}
          >
            <div className={`font-semibold flex items-center gap-1.5 ${danger ? 'text-gred' : 'text-gblue'}`}>
              <AlertCircle className="w-3.5 h-3.5 shrink-0" />
              <span>变更后将产生以下运行影响：</span>
            </div>
            <ul className="list-disc pl-5 space-y-1 text-gtext leading-relaxed">
              {impacts.map((imp, idx) => (
                <li key={idx}>{imp}</li>
              ))}
            </ul>
          </div>
        </div>

        <div className="px-6 py-4 border-t border-gdivider flex justify-end gap-2.5 bg-gsurface/30">
          <button type="button" onClick={onClose} disabled={loading} className="g-btn-secondary">
            返回检查
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={loading}
            className={`g-btn-primary ${danger ? '!bg-gred hover:!bg-[#B3261E]' : ''}`}
          >
            {loading ? '正在应用变更...' : confirmText}
          </button>
        </div>
      </div>
    </MotionModal>
  );
};

// ==================== 5. Single Security Event Forensic Detail Drawer (#10) ====================

export const SecurityEventDetailDrawer: React.FC<{
  eventId: number | null;
  onClose: () => void;
  onBlockIP: (ip: string) => void;
  onChanged: () => void;
  notify: (msg: string, isErr?: boolean) => void;
}> = ({ eventId, onClose, onBlockIP, onChanged, notify }) => {
  const [loading, setLoading] = useState(false);
  const [detail, setDetail] = useState<any>(null);
  const [copiedPayload, setCopiedPayload] = useState(false);
  const [busyAction, setBusyAction] = useState(false);
  const [confirmRemoveWL, setConfirmRemoveWL] = useState<{ type: 'ip' | 'uri'; value: string } | null>(null);

  const fetchDetail = (id: number) => {
    setLoading(true);
    apiFetch(`/api/v1/security/events/${id}`)
      .then((res) => setDetail(res))
      .catch((e) => notify(e.message || '加载安全事件详情失败', true))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    if (eventId !== null && eventId > 0) {
      fetchDetail(eventId);
    } else {
      setDetail(null);
    }
  }, [eventId]);

  const ev = detail?.event;
  const cleanURIPath = ev?.target_uri ? String(ev.target_uri).split('?')[0] : '';
  const isHttpURI = cleanURIPath.startsWith('/');

  const handleAddWhitelist = async (wType: 'ip' | 'uri', val: string) => {
    setBusyAction(true);
    try {
      await apiFetch('/api/v1/security/whitelist', {
        method: 'POST',
        body: JSON.stringify({
          type: wType,
          value: val,
          source: 'security_event',
          remark: `来自安全事件 #${ev.id} (${ev.attack_label}) 详情页一键加白`,
        }),
      });
      notify(
        wType === 'ip'
          ? `已将 IP ${val} 加入白名单（若此前被封禁已同步自动解封）`
          : `已将路径 ${val} 加入白名单豁免`
      );
      fetchDetail(ev.id);
      onChanged();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusyAction(false);
    }
  };

  const handleRemoveWhitelistConfirmed = async () => {
    if (!confirmRemoveWL || !ev) return;
    setBusyAction(true);
    try {
      await apiFetch(`/api/v1/security/whitelist?value=${encodeURIComponent(confirmRemoveWL.value)}`, {
        method: 'DELETE',
      });
      notify(`已取消白名单豁免: ${confirmRemoveWL.value}`);
      setConfirmRemoveWL(null);
      fetchDetail(ev.id);
      onChanged();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusyAction(false);
    }
  };

  const handleUnblockIP = async () => {
    if (!ev?.source_ip) return;
    setBusyAction(true);
    try {
      await apiFetch(`/api/v1/firewall/blocks?ip=${encodeURIComponent(ev.source_ip)}`, { method: 'DELETE' });
      notify(`已从内核防火墙解封 IP: ${ev.source_ip}`);
      fetchDetail(ev.id);
      onChanged();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusyAction(false);
    }
  };

  const sevBadge = (sev: string) => {
    if (sev === 'critical') return 'bg-gred-tint text-gred';
    if (sev === 'high') return 'bg-gyellow-tint text-[#B06000]';
    return 'bg-gblue-tint text-gblue';
  };

  return (
    <>
      <AnimatePresence>
        {eventId !== null && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.18 }}
            className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[1px] flex justify-end"
            onClick={onClose}
          >
            <motion.div
              initial={{ x: '100%' }}
              animate={{ x: 0 }}
              exit={{ x: '100%' }}
              transition={{ type: 'spring', stiffness: 400, damping: 36 }}
              className="bg-white w-full max-w-2xl h-full border-l border-gborder shadow-2xl flex flex-col"
              onClick={(e) => e.stopPropagation()}
            >
              {/* Header */}
              <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center flex-wrap gap-2">
                    <FileSearch className="w-4 h-4 text-gblue shrink-0" />
                    <span className="text-sm font-semibold text-gtext">单个攻击事件取证详情</span>
                    {ev && (
                      <>
                        <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${sevBadge(ev.severity)}`}>
                          {String(ev.severity || '').toUpperCase()}
                        </span>
                        {ev.rule_id && (
                          <span className="px-2 py-0.5 rounded bg-gsurface border border-gdivider font-mono text-[11px] text-gmuted">
                            规则 {ev.rule_id}
                          </span>
                        )}
                      </>
                    )}
                  </div>
                  {ev && (
                    <div className="text-xs text-gmuted mt-1">
                      事件编号 #{ev.id} · 捕获时间 {formatUnixTime(ev.timestamp)} · 累计触发{' '}
                      <strong className="text-gred">{ev.hit_count}</strong> 次
                    </div>
                  )}
                </div>
                <button onClick={onClose} className="p-1.5 rounded-full hover:bg-gsurface text-gmuted transition">
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Body */}
              {loading || !ev ? (
                <div className="p-12 text-center text-xs text-gmuted flex-1 flex items-center justify-center">
                  {loading ? '正在调取攻击载荷与关联访问日志...' : '未找到该安全事件'}
                </div>
              ) : (
                <div className="p-6 overflow-y-auto space-y-5 flex-1 text-xs">
                  {/* Source IP & Whitelist / Firewall Quick Action Card */}
                  <div className="bg-gsurface p-4 rounded-2xl border border-gdivider space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="text-[11px] text-gmuted">攻击来源 IP 与离线归属地溯源</div>
                        <div className="text-base font-mono font-bold text-gtext mt-0.5 flex items-center flex-wrap gap-2">
                          <span>{ev.source_ip}</span>
                          {detail.ip_whitelisted && (
                            <span className="px-2 py-0.5 rounded-full bg-ggreen-tint text-ggreen text-[11px] font-sans font-semibold">
                              ✓ 已在 IP 白名单
                            </span>
                          )}
                          {detail.is_blocked_now && (
                            <span className="px-2 py-0.5 rounded-full bg-gred-tint text-gred text-[11px] font-sans font-semibold">
                              {ev.category === 'ssh_brute' ? 'SSH 规则已验证' : 'Web 内核规则已验证'}
                            </span>
                          )}
                          {detail.block_enforcement && !detail.is_blocked_now && (
                            <span className="px-2 py-0.5 rounded-full bg-gyellow-tint text-[#B06000] text-[11px] font-sans font-semibold"
                              title={detail.block_enforcement.note}>
                              {detail.block_enforcement.state === 'expired' ? '封禁已到期' : '内核规则未验证'}
                            </span>
                          )}
                          {ev.request_blocked && <span className="g-chip text-gred">本次请求已返回 403</span>}
                          {detail.uri_whitelisted && (
                            <span className="px-2 py-0.5 rounded-full bg-gblue-tint text-gblue text-[11px] font-sans font-semibold">
                              ✓ 目标 URL 已加白
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-gmuted mt-1">
                          {[ev.country, ev.province, ev.city, ev.isp].filter(Boolean).join(' · ') || '未知地区'}
                        </div>
                      </div>

                      <div className="text-right">
                        <div className="text-[11px] text-gmuted">攻击分类</div>
                        <div className="text-sm font-semibold text-gtext mt-0.5">{ev.attack_label}</div>
                        {ev.anomaly_score > 0 && (
                          <div className="text-[11px] text-gred font-medium mt-0.5">
                            OWASP 异常总分: {ev.anomaly_score} 分
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Action Bar */}
                    <div className="pt-2 border-t border-gdivider flex flex-wrap items-center gap-2">
                      {detail.ip_whitelisted ? (
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={() => setConfirmRemoveWL({ type: 'ip', value: ev.source_ip })}
                          className="g-btn-secondary !py-1.5 !px-3 !text-xs !border-gyellow/50 !text-[#B06000]"
                        >
                          取消此 IP 白名单
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={() => handleAddWhitelist('ip', ev.source_ip)}
                          className="g-btn-secondary !py-1.5 !px-3 !text-xs !border-ggreen/40 !text-ggreen hover:!bg-ggreen-tint"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          误报？加入 IP 白名单 (自动解封)
                        </button>
                      )}

                      {isHttpURI &&
                        (detail.uri_whitelisted ? (
                          <button
                            type="button"
                            disabled={busyAction}
                            onClick={() => setConfirmRemoveWL({ type: 'uri', value: cleanURIPath })}
                            className="g-btn-secondary !py-1.5 !px-3 !text-xs"
                          >
                            取消此 URL 路径白名单
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busyAction}
                            onClick={() => handleAddWhitelist('uri', cleanURIPath)}
                            className="g-btn-secondary !py-1.5 !px-3 !text-xs !text-gblue !border-gblue/35 hover:!bg-gblue-tint"
                          >
                            <Link2 className="w-3.5 h-3.5" />
                            将此 URL 路径加入白名单
                          </button>
                        ))}

                      {detail.is_blocked_now || detail.has_block_record ? (
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={handleUnblockIP}
                          className="g-btn-secondary !py-1.5 !px-3 !text-xs hover:!bg-ggreen-tint hover:!text-ggreen"
                        >
                          <Unlock className="w-3.5 h-3.5" />
                          立即解封此 IP
                        </button>
                      ) : (
                        !detail.ip_whitelisted && (
                          <button
                            type="button"
                            onClick={() => onBlockIP(ev.source_ip)}
                            className="g-btn-secondary !py-1.5 !px-3 !text-xs !border-gred/40 !text-gred hover:!bg-gred-tint ml-auto"
                          >
                            <ShieldBan className="w-3.5 h-3.5" />
                            手动封禁此 IP
                          </button>
                        )
                      )}
                    </div>
                  </div>

                  {/* Metadata Grid */}
                  <div className="grid grid-cols-2 gap-3">
                    <InfoCell label="受攻击站点" value={ev.site_name || ev.site_id || '宿主机'} />
                    <InfoCell label="请求方法与协议分类" value={`${ev.method || '-'} · ${ev.category}`} mono />
                    <InfoCell label="完整目标路径 (Target URI)" value={ev.target_uri || '-'} mono span2 />
                    {ev.score_breakdown && (
                      <InfoCell label="规则引擎判定依据 / 评分明细" value={ev.score_breakdown} mono span2 />
                    )}
                    {ev.user_agent && <InfoCell label="客户端 User-Agent" value={ev.user_agent} mono span2 />}
                  </div>

                  {/* Payload Snippet */}
                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <span className="font-semibold text-gtext">命中的完整攻击载荷 / 突发特征摘要</span>
                      {ev.payload_snippet && (
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard.writeText(ev.payload_snippet);
                            setCopiedPayload(true);
                            setTimeout(() => setCopiedPayload(false), 1800);
                          }}
                          className="inline-flex items-center gap-1 text-gblue hover:underline"
                        >
                          {copiedPayload ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                          {copiedPayload ? '已复制载荷' : '复制载荷'}
                        </button>
                      )}
                    </div>
                    <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all">
                      {ev.payload_snippet || '无载荷记录'}
                    </pre>
                  </div>

                  {/* Related Raw Access Logs from this IP */}
                  <div>
                    <div className="font-semibold text-gtext mb-2">
                      该来源 IP 关联原始访问明细（最近 {(detail.related_logs || []).length} 条，辅助核实是否为正常访客）
                    </div>
                    {(detail.related_logs || []).length === 0 ? (
                      <div className="bg-gsurface border border-gdivider rounded-xl p-4 text-gmuted">
                        当前日志分片中暂无该 IP 的更多 HTTP 明细（例如宿主机层 SSH/SYN 事件或已超保留期）。
                      </div>
                    ) : (
                      <div className="border border-gdivider rounded-xl overflow-hidden">
                        <div className="overflow-x-auto max-h-64">
                          <table className="w-full text-left text-[11px] tabular-nums">
                            <thead className="bg-gsurface border-b border-gdivider text-gmuted sticky top-0">
                              <tr>
                                <th className="py-2 px-3">时间</th>
                                <th className="py-2 px-2">状态</th>
                                <th className="py-2 px-2">请求路径</th>
                                <th className="py-2 px-3 text-right">耗时</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-gdivider">
                              {(detail.related_logs || []).map((lg: any) => (
                                <tr key={lg.id} className="hover:bg-gsurface/50">
                                  <td className="py-2 px-3 text-gmuted whitespace-nowrap">
                                    {formatUnixTime(lg.timestamp)}
                                  </td>
                                  <td className="py-2 px-2 whitespace-nowrap">
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${statusColorClass(lg.status)}`}>
                                      {lg.status}
                                    </span>
                                  </td>
                                  <td className="py-2 px-2 font-mono max-w-[280px] truncate" title={lg.uri}>
                                    <span className="text-gblue mr-1">{lg.method}</span>
                                    {lg.uri}
                                  </td>
                                  <td className="py-2 px-3 text-right text-gmuted whitespace-nowrap">
                                    {lg.request_time_ms ? `${lg.request_time_ms.toFixed(1)} ms` : '-'}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Secondary Confirmation when cancelling Whitelist (#9 + #10) */}
      <ConfirmDiffModal
        open={confirmRemoveWL !== null}
        title="确认取消白名单豁免？"
        diffs={
          confirmRemoveWL
            ? [
                {
                  label: confirmRemoveWL.type === 'ip' ? 'IP / 网段白名单' : 'URL 路径白名单',
                  before: `${confirmRemoveWL.value} (豁免保护中)`,
                  after: '移除白名单 (恢复正常安全检测)',
                },
              ]
            : []
        }
        impacts={[
          confirmRemoveWL?.type === 'ip'
            ? '移除后，该 IP 发起的请求将重新受到 CrowdSec 令牌桶 CC 限流与 OWASP 被动 WAF 评分监测。'
            : '移除后，访问该 URL 路径的请求若包含高危注入特征或超频突发，将重新触发告警或自动封禁。',
          '若您后续发现仍属误报，可随时在「白名单管理中心」或攻击详情页重新添加。',
        ]}
        confirmText="确认取消白名单"
        danger
        loading={busyAction}
        onConfirm={handleRemoveWhitelistConfirmed}
        onClose={() => setConfirmRemoveWL(null)}
      />
    </>
  );
};
