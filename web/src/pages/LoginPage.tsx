import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Lock, User, ArrowRight } from 'lucide-react';
import { TLLogo } from '../components/TLLogo';
import { apiFetch } from '../api';
import { MATERIAL_EASE } from '../components/MotionPrimitives';

export const LoginPage: React.FC<{ onLoggedIn: (username: string) => void }> = ({ onLoggedIn }) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await apiFetch<{ username: string }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      onLoggedIn(res.username || username);
    } catch (err: any) {
      setError(err.message || '登录失败');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-gsurface flex flex-col items-center justify-center p-4">
      <motion.div
        initial={{ opacity: 0, y: 18, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.32, ease: MATERIAL_EASE }}
        className="w-full max-w-[420px] bg-white border border-gborder rounded-2xl px-10 py-11 shadow-[0_1px_3px_rgba(60,64,67,0.08)]"
      >
        <div className="flex flex-col items-center text-center mb-8">
          <TLLogo compact />
          <h1 className="text-[22px] font-normal text-gtext mt-4">登录 Trace 监控与安全中心</h1>
          <p className="text-sm text-gmuted mt-1.5">使用管理员账号进入实时流量报表与攻击防御中心</p>
        </div>

        {error && (
          <motion.div
            initial={{ opacity: 0, y: -6 }}
            animate={{ opacity: 1, y: 0 }}
            className="mb-5 px-3.5 py-2.5 rounded-lg bg-gred-tint text-gred text-xs font-medium"
          >
            {error}
          </motion.div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-gmuted mb-1.5">管理员账号</label>
            <div className="relative">
              <User className="w-4 h-4 text-gmuted absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="g-input !pl-10 !py-2.5"
                placeholder="admin"
                required
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-gmuted mb-1.5">登录密码</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-gmuted absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="g-input !pl-10 !py-2.5"
                placeholder="请输入密码"
                autoFocus
                required
              />
            </div>
          </div>

          <div className="pt-3 flex items-center justify-between">
            <span className="text-xs text-gmuted">
              遗忘密码可在终端执行 <code className="bg-gsurface px-1.5 py-0.5 rounded font-mono">trace</code>
            </span>
            <motion.button
              whileTap={{ scale: 0.96 }}
              type="submit"
              disabled={loading}
              className="g-btn-primary !px-6 !py-2.5"
            >
              <span>{loading ? '正在验证...' : '登录'}</span>
              <ArrowRight className="w-4 h-4" />
            </motion.button>
          </div>
        </form>
      </motion.div>

      <div className="mt-6 text-xs text-gmuted flex items-center gap-4">
        <span>Trace Analytics & Security</span>
        <span>·</span>
        <span>CC / DDoS 实时态势</span>
        <span>·</span>
        <span>零侵入高并发架构</span>
      </div>
    </div>
  );
};
