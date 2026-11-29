import React, { useCallback, useEffect, useState } from 'react';
import { emitClientInvalidate } from '../../../hooks';
import { copyToClipboard } from '../../../lib/clipboard';
import { useToast } from '../../../ui';
import { clientApi } from '../../api';
import {
  AuditBlockBatchItem, AuditBlockRule, AuditDeviceSummary, AuditFlowRecord, AuditReport,
  AuditRouteRuleDeleteRequest, AuditRouteRuleUpsertRequest, ClientRoutingReport,
} from '../../types';
import { AuditSelectedDevice, AuditSortKey } from './auditFlowModel';
import { getFlowCacheKey, isProtectedBootstrapTarget, SubnetBlockConfirmState } from './auditHelpers';

export function useAuditRouteRules({ active, isAuditOnlyMode, actionInFlightRef, loadAudit }: {
  active: boolean; isAuditOnlyMode: boolean; actionInFlightRef: React.MutableRefObject<number>; loadAudit: (silent?: boolean) => Promise<void>;
}) {
  const { success, error } = useToast();
  const [routingReport, setRoutingReport] = useState<ClientRoutingReport | null>(null);
  const [routeBusy, setRouteBusy] = useState(false);

  const refreshRoutingReport = useCallback(async () => {
    if (isAuditOnlyMode) return;
    try { setRoutingReport(await clientApi.getTrafficRouting()); } catch { /* ignore */ }
  }, [isAuditOnlyMode]);

  useEffect(() => { if (active && !isAuditOnlyMode) void refreshRoutingReport(); }, [active, isAuditOnlyMode, refreshRoutingReport]);
  const syncReport = async (rep?: ClientRoutingReport) => { if (rep) setRoutingReport(rep); else await refreshRoutingReport(); };

  const handleUpsertRouteRule = async (req: AuditRouteRuleUpsertRequest) => {
    const prevMatched = (routingReport?.customRules || []).find((r) => r.target === req.target && (r.matchType || 'domain_suffix') === (req.matchType || 'domain_suffix') && (r.sourceIp || '') === (req.sourceIp || ''));
    setRouteBusy(true); actionInFlightRef.current++;
    try {
      const res = await clientApi.upsertAuditRouteRule(req);
      await syncReport(res.report);
      const saved = res.rule, closedNote = res.closedConnections > 0 ? `（已踢断 ${res.closedConnections} 条旧连接）` : '';
      success(`${res.message || '已切换并固定出口规则'}${closedNote}`, 6000, saved ? {
        label: '撤销',
        onClick: async () => {
          actionInFlightRef.current++;
          try {
            const undoRes = prevMatched
              ? await clientApi.upsertAuditRouteRule({ target: prevMatched.target, matchType: prevMatched.matchType, outbound: prevMatched.outbound, sourceIp: prevMatched.sourceIp, closeConnections: true })
              : await clientApi.deleteAuditRouteRule({ target: saved.target, matchType: saved.matchType, sourceIp: saved.sourceIp, closeConnections: true });
            if (undoRes.report) setRoutingReport(undoRes.report);
            success(`已撤销对 ${saved.target} 的出口修改`, 3000); emitClientInvalidate('all'); await loadAudit(false);
          } catch (ue) { error((ue as Error)?.message || '撤销出口规则失败'); }
          finally { actionInFlightRef.current = Math.max(0, actionInFlightRef.current - 1); }
        },
      } : undefined);
      emitClientInvalidate('all'); await loadAudit(false);
    } catch (e) { error((e as Error)?.message || '切换出口失败'); }
    finally { setRouteBusy(false); actionInFlightRef.current = Math.max(0, actionInFlightRef.current - 1); }
  };

  const handleDeleteRouteRule = async (req: AuditRouteRuleDeleteRequest) => {
    setRouteBusy(true); actionInFlightRef.current++;
    try {
      const res = await clientApi.deleteAuditRouteRule(req);
      await syncReport(res.report); success(res.message || `已恢复 ${req.target} 默认分流`);
      emitClientInvalidate('all'); await loadAudit(false);
    } catch (e) { error((e as Error)?.message || '移除自定义出口规则失败'); }
    finally { setRouteBusy(false); actionInFlightRef.current = Math.max(0, actionInFlightRef.current - 1); }
  };

  return { routingReport, routeBusy, refreshRoutingReport, handleUpsertRouteRule, handleDeleteRouteRule };
}

export function useAuditActions({
  report, searchQuery, selectedDevice, onlySuspect, sortBy, sortDir,
  detailFlowKey, setDetailFlowKey, setPcdnBannerDismissed, actionInFlightRef, loadAudit,
}: {
  report: AuditReport | null; searchQuery: string; selectedDevice: AuditSelectedDevice | null;
  onlySuspect: boolean; sortBy: AuditSortKey; sortDir: 'asc' | 'desc'; detailFlowKey: string | null;
  setDetailFlowKey: (next: string | null) => void; setPcdnBannerDismissed: (next: boolean) => void;
  actionInFlightRef: React.MutableRefObject<number>; loadAudit: (silent?: boolean) => Promise<void>;
}) {
  const { success, error, toast } = useToast();
  const [blockBusy, setBlockBusy] = useState(false);
  const [batchBusy, setBatchBusy] = useState(false);
  const [pcdnToggleBusy, setPcdnToggleBusy] = useState(false);
  const [throttleBusy, setThrottleBusy] = useState(false);
  const [busyFlowKeys, setBusyFlowKeys] = useState<Set<string>>(() => new Set());
  const [busyDeviceIps, setBusyDeviceIps] = useState<Set<string>>(() => new Set());
  const [closingAll, setClosingAll] = useState(false);
  const [closeAllConfirmOpen, setCloseAllConfirmOpen] = useState(false);
  const [subnetBlockConfirm, setSubnetBlockConfirm] = useState<SubnetBlockConfirmState | null>(null);
  const [subnetBlocking, setSubnetBlocking] = useState(false);

  const runInFlight = async <T,>(fn: () => Promise<T>, errFallback: string, opts?: { invalidate?: boolean; reload?: boolean; setBusy?: (v: boolean) => void }): Promise<T | undefined> => {
    actionInFlightRef.current++; opts?.setBusy?.(true);
    try {
      const res = await fn();
      if (opts?.invalidate) emitClientInvalidate('adguard');
      if (opts?.reload !== false) await loadAudit(false);
      return res;
    } catch (e) { error((e as Error).message || errFallback); return undefined; }
    finally { opts?.setBusy?.(false); actionInFlightRef.current = Math.max(0, actionInFlightRef.current - 1); }
  };

  const withSetKey = <T,>(setter: React.Dispatch<React.SetStateAction<Set<string>>>, key: string, fn: () => Promise<T>) => {
    setter((p) => new Set(p).add(key));
    return fn().finally(() => setter((p) => { const n = new Set(p); n.delete(key); return n; }));
  };

  const handleCopyText = async (text: string, label?: string) => {
    const val = String(text || '').trim();
    if (!val) return;
    try { await copyToClipboard(val); success(`已复制${label ? ` ${label}: ` : ': '}${val}`, 2400); }
    catch { error('浏览器阻止了剪贴板访问，请手动复制'); }
  };

  const handleBlockFlow = async (f: AuditFlowRecord, deviceOnly = false) => {
    if (isProtectedBootstrapTarget(f.target)) return toast('受核心防断网基础设施保护，禁止拉黑此目标', 'info');
    const fk = getFlowCacheKey(f), scopedSource = deviceOnly && f.deviceIp && f.deviceIp !== '127.0.0.1' ? f.deviceIp : '';
    await withSetKey(setBusyFlowKeys, fk, () => runInFlight(async () => {
      const res = await clientApi.blockAuditTarget(f.target, scopedSource, f.reasons?.[0] || 'WebUI 安全审计拉黑');
      success(res.message || (scopedSource ? `已仅针对 ${scopedSource} 阻断 ${f.target}` : `已全屋拉黑 ${f.target}`), 6000, {
        label: '撤销', onClick: () => void runInFlight(async () => { await clientApi.unblockAuditTarget(f.target, scopedSource); success(`已撤销拉黑 ${f.target}`, 3000); }, '撤销拉黑失败', { invalidate: true }),
      });
      if (detailFlowKey === fk) setDetailFlowKey(null);
    }, '拉黑失败', { invalidate: true }));
  };

  const handleBlockBatch = async (flows: AuditFlowRecord[], deviceOnly: boolean): Promise<boolean> => {
    const items: AuditBlockBatchItem[] = [], seen = new Set<string>();
    let protectedSkipped = 0;
    for (const f of flows) {
      if (!f?.target) continue;
      if (isProtectedBootstrapTarget(f.target)) { protectedSkipped++; continue; }
      const src = deviceOnly && f.deviceIp && f.deviceIp !== '127.0.0.1' ? f.deviceIp : '', key = `${f.target.toLowerCase()}|${src}`;
      if (!seen.has(key)) { seen.add(key); items.push({ target: f.target, sourceIp: src, reason: f.reasons?.[0] || 'WebUI 安全审计批量拉黑' }); }
    }
    if (!items.length) { toast(protectedSkipped > 0 ? '所选目标均受防断网基础设施保护，无法拉黑' : '没有可拉黑的有效目标', 'info'); return false; }
    const res = await runInFlight(() => clientApi.blockAuditBatch(items), '批量拉黑失败', { invalidate: true, setBusy: setBatchBusy });
    if (!res) return false;
    success(res.message || `已批量生效 ${res.added} 条规则${res.killedConnections > 0 ? `，断开 ${res.killedConnections} 条活跃连接` : ''}`, 5000);
    return true;
  };

  const handleWhitelistBatch = async (flows: AuditFlowRecord[]): Promise<boolean> => {
    const targets = Array.from(new Set(flows.map((f) => String(f.target || '').trim().toLowerCase()).filter(Boolean)));
    if (!targets.length) return false;
    let okCount = 0;
    await runInFlight(async () => {
      for (const target of targets) { try { await clientApi.whitelistAuditTarget('add', target); okCount++; } catch { /* next */ } }
      if (!okCount) throw new Error('批量放行失败');
      success(`已批量放行 ${okCount} 个目标`, 4500);
    }, '批量放行失败', { invalidate: true, setBusy: setBatchBusy });
    return okCount > 0;
  };

  const handleManualBlock = async (rawTarget: string, rawDevice: string, overrideReason?: string): Promise<boolean> => {
    const target = rawTarget.trim();
    if (!target) { toast('请输入域名、IP 或 .srs/.json 规则集 URL', 'info'); return false; }
    if (isProtectedBootstrapTarget(target)) { toast('受核心防断网基础设施保护，禁止拉黑此目标', 'info'); return false; }
    const isRuleset = /^ruleset:/i.test(target) || /^https?:\/\//i.test(target) || /\.(srs|json)(\?|#|$)/i.test(target);
    const res = await runInFlight(() => clientApi.blockAuditTarget(target, rawDevice.trim(), overrideReason || (isRuleset ? 'WebUI 规则集整包导入' : 'WebUI 手动拉黑')), '添加拉黑规则失败', { invalidate: true, setBusy: setBlockBusy });
    if (!res) return false;
    success(res.message || '已添加封禁规则');
    return true;
  };

  const handleWhitelist = async (action: 'add' | 'remove', rawTarget: string): Promise<boolean> => {
    const target = rawTarget.trim();
    if (!target) { toast('请输入要加入白名单的域名或 IP', 'info'); return false; }
    const res = await runInFlight(() => clientApi.whitelistAuditTarget(action, target), '白名单操作失败', { invalidate: true });
    if (!res) return false;
    if (action === 'add') {
      success(res.message || `已放行 ${target}`, 6000, {
        label: '撤销', onClick: () => void runInFlight(async () => { await clientApi.whitelistAuditTarget('remove', target); success(`已从白名单移出 ${target}`, 3000); }, '撤销放行失败', { invalidate: true }),
      });
    } else success(res.message || `已移出白名单: ${target}`);
    return true;
  };

  const handleToggleDeviceOverseas = async (device: AuditDeviceSummary, nextAllow: boolean) => {
    const ip = String(device?.deviceIp || '').trim();
    if (!ip) return;
    const label = device.deviceName && device.deviceName !== ip ? `${device.deviceName} (${ip})` : ip;
    await withSetKey(setBusyDeviceIps, ip, () => runInFlight(async () => {
      const res = await clientApi.setAuditDeviceAccess(ip, nextAllow);
      success(res.message || (nextAllow ? `已允许 ${label} 访问外网（走 sing-box 分流）` : `已关闭 ${label} 外网代理（全部流量走 Direct）`), 5500, {
        label: '撤销', onClick: () => void runInFlight(async () => { await clientApi.setAuditDeviceAccess(ip, !nextAllow); success(`已恢复 ${label} 的原出站策略`, 3000); }, '撤销设备外网策略失败'),
      });
    }, '切换设备外网策略失败'));
  };

  const handleCloseFilteredConnections = async (flows: AuditFlowRecord[]) => {
    const connIds = Array.from(new Set(flows.flatMap((f) => [...(f.activeConnIds || []), ...(f.activeConnDetails || []).map((c) => c.id)]).filter(Boolean)));
    if (!connIds.length) return toast('当前命中记录中没有可断开的活跃连接', 'info');
    await runInFlight(async () => {
      const res = await clientApi.closeAuditConnections({ connIds });
      setCloseAllConfirmOpen(false); success(res.message || `已断开当前命中的 ${res.closed || connIds.length} 条活跃连接`);
    }, '断开当前命中连接失败', { setBusy: setClosingAll });
  };

  const handleExportCSV = async () => {
    try {
      const qs = new URLSearchParams(), dev = selectedDevice?.ip || searchQuery.trim();
      const isKnown = Boolean(selectedDevice?.ip || (dev && (report?.devices || []).some((d) => d.deviceIp.toLowerCase() === dev.toLowerCase() || (d.deviceName || '').toLowerCase() === dev.toLowerCase())));
      if (isKnown) qs.set('device', dev);
      if (onlySuspect) qs.set('suspicious', '1');
      if (sortBy) qs.set('sort', sortBy);
      if (sortDir) qs.set('dir', sortDir);
      qs.set('format', 'csv');
      const url = URL.createObjectURL(new Blob([await clientApi.downloadAuditCSV(qs)], { type: 'text/csv;charset=utf-8' }));
      const a = Object.assign(document.createElement('a'), { href: url, download: `singctl-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.csv` });
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
      success('CSV 导出已触发下载');
    } catch (e) { error((e as Error).message || '导出 CSV 失败'); }
  };

  return {
    blockBusy, batchBusy, pcdnToggleBusy, throttleBusy, busyFlowKeys, busyDeviceIps, closingAll,
    closeAllConfirmOpen, setCloseAllConfirmOpen, subnetBlockConfirm, setSubnetBlockConfirm, subnetBlocking,
    handleCopyText, handleBlockFlow, handleBlockBatch, handleWhitelistBatch, handleManualBlock,
    handleConfirmSubnetBlock: async () => {
      if (!subnetBlockConfirm) return;
      const t = subnetBlockConfirm;
      await runInFlight(async () => {
        const res = await clientApi.blockAuditTarget(t.cidr, t.sourceIp, t.reason);
        success(res.message || `已仅针对 ${t.sourceIp} 封禁网段 ${t.cidr}`); setSubnetBlockConfirm(null); setDetailFlowKey(null);
      }, '按设备封禁网段失败', { invalidate: true, setBusy: setSubnetBlocking });
    },
    handleUnblock: (r: AuditBlockRule) => runInFlight(async () => {
      const res = await clientApi.unblockAuditTarget(r.target, r.source_ip || '');
      success(res.message || `已解封 ${r.target}`);
    }, '解封失败', { invalidate: true }),
    handleWhitelist,
    handleTogglePCDNBlock: (nextEnabled: boolean) => runInFlight(async () => {
      const res = await clientApi.togglePCDNBlock(nextEnabled);
      success(res.message || (nextEnabled ? '已开启内置防 PCDN 拦截' : '已关闭内置防 PCDN 拦截'));
      if (nextEnabled) setPcdnBannerDismissed(false);
    }, '切换内置防 PCDN 拦截失败', { setBusy: setPcdnToggleBusy }),
    handleSetThrottle: (f: AuditFlowRecord, rateKbps: number) => runInFlight(async () => {
      const res = await clientApi.setAuditThrottle({ target: f.target, port: f.destPort || 0, rateKbps, comment: rateKbps > 0 ? `审计限速 ${rateKbps} KB/s (${f.appName || f.deviceName || f.target})` : '' });
      success(res.message || (rateKbps > 0 ? `已将 ${f.target} 上行限速为 ${rateKbps} KB/s` : `已解除 ${f.target} 上行限速`));
    }, '配置目标限速失败', { setBusy: setThrottleBusy }),
    handleCloseFlowConnections: (f: AuditFlowRecord) => withSetKey(setBusyFlowKeys, getFlowCacheKey(f), () => runInFlight(async () => {
      const res = await clientApi.closeAuditConnections({ connIds: f.activeConnIds, deviceIp: f.deviceIp, target: f.target, network: f.network });
      success(res.message || `已断开 ${f.target} 活跃连接`);
    }, '断开连接失败')),
    handleCloseSingleSubConn: async (connId: string, label?: string) => {
      if (!connId) return;
      await runInFlight(async () => { const res = await clientApi.closeAuditConnections({ connIds: [connId] }); success(res.message || `已断开子连接${label ? ` (${label})` : ''}`, 3000); }, '断开子连接失败');
    },
    handleCloseFilteredConnections,
    handleCloseAllConnections: () => runInFlight(async () => { const res = await clientApi.closeAuditConnections({ all: true }); setCloseAllConfirmOpen(false); success(res.message || '已断开所有活跃连接'); }, '断开全部活跃连接失败', { setBusy: setClosingAll }),
    handleToggleDeviceOverseas, handleExportCSV,
  };
}
