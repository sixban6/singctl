import React from 'react';
import {
  D_LANE_CN, D_LANE_LAN, D_LANE_PROXY, D_SEG_1, D_SEG_2, HoverBranch,
  M_LANE_CN, M_LANE_LAN, M_LANE_PROXY, M_SEG_1, M_SEG_2,
  ROSE, ROSE_BORDER, ROSE_SOFT, TrafficFlowViewModel, truncateLabel,
} from './trafficFlowModel';

const Particle: React.FC<{ path: string; dur: string; begin?: string; r?: number; fill: string; glow?: boolean }> = ({ path, dur, begin, r = 3.2, fill, glow = true }) => (
  <circle r={r} fill={fill} filter={glow ? 'url(#sc-particle-glow)' : undefined}><animateMotion path={path} dur={dur} begin={begin} repeatCount="indefinite" /></circle>
);

const LockPill: React.FC<{ x: number; y: number; w: number; label: string; title: string; stroke: string; iconStroke: string; textFill: string; onClick?: (e: React.MouseEvent) => void }> = ({ x, y, w, label, title, stroke, iconStroke, textFill, onClick }) => (
  <g transform={`translate(${x}, ${y})`} className={onClick ? 'cursor-pointer' : undefined} onClick={onClick}>
    <title>{title}</title>
    <rect x={-w / 2} y="-11" width={w} height="22" rx="11" fill="#0b1325" stroke={stroke} strokeWidth="1.2" />
    <g transform={`translate(${-w / 2 + 15}, 0)`}><rect x="-3.5" y="-0.5" width="7" height="5.2" rx="1" fill="none" stroke={iconStroke} strokeWidth="1.2" /><path d="M -2 -0.5 V -2.3 C -2 -3.8 2 -3.8 2 -2.3 V -0.5" fill="none" stroke={iconStroke} strokeWidth="1.2" /></g>
    <text x="6" y="3.8" textAnchor="middle" fill={textFill} fontSize="10" fontWeight="600">{label}</text>
  </g>
);

export const DesktopTrafficFlowSvg: React.FC<{ vm: TrafficFlowViewModel; hovered: HoverBranch; onHoverChange: (next: HoverBranch) => void; onNavigate: (tab: string, sub?: string) => void }> = ({ vm, hovered, onHoverChange, onNavigate }) => {
  const { sbRunning, dmRunning, failoverActive, tsConnected, gwRoleText, dnsFault, proxyFault, coreFault, cnFault, cnLaneFlowing, proxyLaneFlowing, modeTitle, modeTone, shieldTone, shieldFill, shieldPillText, primaryNodeLabel, primaryDelayColor, animate } = vm;
  const dim = (b: Exclude<HoverBranch, null>) => (hovered && hovered !== b ? 0.26 : 1);
  const segs = [
    { d: D_SEG_1, fault: !sbRunning, sheath: 'rgba(56,189,248,0.14)', core: '#38bdf8', active: sbRunning, begin: undefined },
    { d: D_SEG_2, fault: dnsFault || !sbRunning, sheath: 'rgba(52,211,153,0.14)', core: '#34d399', active: sbRunning && !dnsFault, begin: '0.45s' },
  ];
  const exits: Array<{ branch: Exclude<HoverBranch, null>; y: number; title: string; titleColor?: string; sub: string; subColor: string; dotColor: string; stroke: string; iconBg: string; onClick: () => void; icon: React.ReactNode }> = [
    { branch: 'lan', y: 18, title: '内网 · 组网', sub: tsConnected ? 'Tailscale 已通' : '局域网直达', subColor: '#94a3b8', dotColor: tsConnected ? '#34d399' : '#38bdf8', stroke: hovered === 'lan' ? '#22d3ee' : 'rgba(148,163,184,0.16)', iconBg: 'rgba(34,211,238,0.12)', onClick: () => onNavigate('net', 'ts'), icon: <><rect x="-8" y="-7" width="16" height="6" rx="1.5" fill="none" stroke="#22d3ee" strokeWidth="1.5" /><rect x="-8" y="1" width="16" height="6" rx="1.5" fill="none" stroke="#22d3ee" strokeWidth="1.5" /><circle cx="-4.5" cy="-4" r="1" fill="#22d3ee" /><circle cx="-4.5" cy="4" r="1" fill="#22d3ee" /></> },
    { branch: 'cn', y: 98, title: '国内直连', titleColor: cnLaneFlowing || cnFault ? '#f8fafc' : '#94a3b8', sub: !sbRunning ? '核心已停止' : dnsFault ? 'DNS 解析受阻' : cnLaneFlowing ? '就近 IP · 宽带满速' : '全局代理旁路', subColor: cnFault ? ROSE : '#94a3b8', dotColor: cnFault ? ROSE : cnLaneFlowing ? '#34d399' : '#475569', stroke: cnFault ? ROSE_BORDER : hovered === 'cn' ? '#34d399' : cnLaneFlowing ? 'rgba(52,211,153,0.24)' : 'rgba(148,163,184,0.12)', iconBg: cnFault ? ROSE_SOFT : cnLaneFlowing ? 'rgba(16,185,129,0.14)' : 'rgba(51,65,85,0.3)', onClick: () => onNavigate('sb'), icon: <path d="M 1 -9 L -7 1 H 0 L -1 9 L 7 -1 H 0 Z" fill="none" stroke={cnFault ? ROSE : cnLaneFlowing ? '#34d399' : '#64748b'} strokeWidth="1.6" strokeLinejoin="round" /> },
    { branch: 'proxy', y: 178, title: '海外 · AI', titleColor: proxyLaneFlowing || proxyFault ? '#f8fafc' : '#94a3b8', sub: primaryNodeLabel, subColor: primaryDelayColor, dotColor: primaryDelayColor, stroke: proxyFault ? ROSE : hovered === 'proxy' ? '#818cf8' : proxyLaneFlowing ? 'rgba(129,140,248,0.34)' : 'rgba(148,163,184,0.12)', iconBg: proxyFault ? ROSE_SOFT : proxyLaneFlowing ? 'rgba(99,102,241,0.16)' : 'rgba(51,65,85,0.3)', onClick: () => onNavigate('sb', 'nodes'), icon: <><circle r="8" fill="none" stroke={proxyFault ? ROSE : proxyLaneFlowing ? '#818cf8' : '#64748b'} strokeWidth="1.5" /><ellipse rx="3.8" ry="8" fill="none" stroke={proxyFault ? ROSE : proxyLaneFlowing ? '#818cf8' : '#64748b'} strokeWidth="1.2" /><line x1="-8" y1="0" x2="8" y2="0" stroke={proxyFault ? ROSE : proxyLaneFlowing ? '#818cf8' : '#64748b'} strokeWidth="1.2" /><path d="M 8 -9 L 9 -6.5 L 11.5 -5.5 L 9 -4.5 L 8 -2 L 7 -4.5 L 4.5 -5.5 L 7 -6.5 Z" fill={proxyFault ? ROSE : proxyLaneFlowing ? '#22d3ee' : '#64748b'} /></> },
  ];

  return (
    <svg viewBox="0 0 940 256" className="hidden md:block w-full h-auto" role="img" aria-label="全屋流量路径全景图">
      <defs>
        <pattern id="sc-flow-grid" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="rgba(148,163,184,0.08)" /></pattern>
        <radialGradient id="sc-prism-glow" cx="50%" cy="50%" r="50%"><stop offset="0%" stopColor={modeTone} stopOpacity="0.2" /><stop offset="100%" stopColor={modeTone} stopOpacity="0" /></radialGradient>
        <linearGradient id="sc-cn-sheath" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stopColor="#10b981" stopOpacity="0.16" /><stop offset="100%" stopColor="#34d399" stopOpacity="0.22" /></linearGradient>
        <linearGradient id="sc-proxy-sheath" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stopColor="#6366f1" stopOpacity="0.22" /><stop offset="100%" stopColor="#06b6d4" stopOpacity="0.26" /></linearGradient>
        <linearGradient id="sc-proxy-core" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stopColor="#818cf8" /><stop offset="100%" stopColor="#22d3ee" /></linearGradient>
        <filter id="sc-particle-glow" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="2.4" result="blur" /><feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
      </defs>
      <rect x="8" y="6" width="924" height="244" rx="18" fill="url(#sc-flow-grid)" />
      <circle cx="429" cy="128" r="88" fill="url(#sc-prism-glow)" />
      {segs.map((s, i) => (
        <g key={i}>
          <path d={s.d} stroke={s.fault ? ROSE_SOFT : s.sheath} strokeWidth="8" strokeLinecap="round" fill="none" />
          <path d={s.d} stroke={s.fault ? ROSE : s.core} strokeWidth="2.2" strokeDasharray={s.fault ? '4 5' : undefined} strokeOpacity="0.8" fill="none" />
          {animate && s.active && <Particle path={s.d} dur="1.3s" begin={s.begin} r={3.3} fill={s.core} />}
        </g>
      ))}
      <g style={{ opacity: dim('lan'), transition: 'opacity 0.2s' }}>
        <path d={D_LANE_LAN} stroke="rgba(34,211,238,0.12)" strokeWidth="7" fill="none" />
        <path d={D_LANE_LAN} stroke="#22d3ee" strokeWidth={hovered === 'lan' ? '2.8' : '2'} strokeDasharray="6 5" strokeOpacity="0.82" fill="none" />
        {animate && <Particle path={D_LANE_LAN} dur="2s" fill="#22d3ee" />}
      </g>
      <g style={{ opacity: dim('cn'), transition: 'opacity 0.2s' }}>
        <path d={D_LANE_CN} stroke={cnFault ? ROSE_SOFT : cnLaneFlowing ? 'url(#sc-cn-sheath)' : 'transparent'} strokeWidth="10" strokeLinecap="round" fill="none" />
        <path d={D_LANE_CN} stroke={cnFault ? ROSE : cnLaneFlowing ? '#10b981' : '#334155'} strokeWidth={hovered === 'cn' ? '2.8' : '2.2'} strokeDasharray={cnLaneFlowing ? undefined : '4 5'} strokeOpacity={cnFault || cnLaneFlowing ? 0.88 : 0.45} fill="none" />
        {animate && cnLaneFlowing && <><Particle path={D_LANE_CN} dur="1.85s" r={3.4} fill="#34d399" /><Particle path={D_LANE_CN} dur="1.85s" begin="0.92s" r={2.8} fill="#6ee7b7" glow={false} /></>}
        <LockPill x={600} y={128} w={64} label="DoH" title="国内纯 IP 加密 DoH · 本地缓存就近解析（点击管理）" stroke={cnFault ? ROSE_BORDER : cnLaneFlowing ? 'rgba(52,211,153,0.5)' : '#334155'} iconStroke={cnFault ? ROSE : cnLaneFlowing ? '#34d399' : '#64748b'} textFill={cnFault ? ROSE : cnLaneFlowing ? '#6ee7b7' : '#64748b'} onClick={(e) => { e.stopPropagation(); onNavigate('dns'); }} />
      </g>
      <g style={{ opacity: dim('proxy'), transition: 'opacity 0.2s' }}>
        <path d={D_LANE_PROXY} stroke={proxyFault ? ROSE_SOFT : proxyLaneFlowing ? 'url(#sc-proxy-sheath)' : 'rgba(51,65,85,0.2)'} strokeWidth="13" strokeLinecap="round" fill="none" />
        <path d={D_LANE_PROXY} stroke={proxyFault ? 'rgba(251,113,133,0.35)' : proxyLaneFlowing ? 'rgba(129,140,248,0.4)' : '#334155'} strokeWidth="13" strokeDasharray="2 6" strokeLinecap="round" fill="none" />
        <path d={D_LANE_PROXY} stroke={proxyFault ? ROSE : proxyLaneFlowing ? 'url(#sc-proxy-core)' : '#475569'} strokeWidth={hovered === 'proxy' ? '3' : '2.2'} strokeDasharray={proxyFault ? '5 5' : undefined} strokeOpacity={proxyFault || proxyLaneFlowing ? 0.95 : 0.45} fill="none" />
        {animate && proxyLaneFlowing && <><Particle path={D_LANE_PROXY} dur="2s" r={3.6} fill="#22d3ee" /><Particle path={D_LANE_PROXY} dur="2s" begin="1s" r={3.2} fill="#a78bfa" /></>}
        <LockPill x={572} y={173} w={70} label="零污染" title="远端零污染 DNS 解析 + TLS / Reality 加密隧道" stroke={proxyFault ? ROSE_BORDER : proxyLaneFlowing ? 'rgba(129,140,248,0.55)' : '#334155'} iconStroke={proxyFault ? ROSE : proxyLaneFlowing ? '#a5b4fc' : '#64748b'} textFill={proxyFault ? ROSE : proxyLaneFlowing ? '#c7d2fe' : '#64748b'} />
        <g transform="translate(642, 199)" className="cursor-pointer" onClick={(e) => { e.stopPropagation(); onNavigate('dm'); }}>
          <title>{!dmRunning ? '看门狗未运行（点击管理）' : proxyFault ? '检测到出口断流，点击查看看门狗自愈状态' : failoverActive ? '看门狗已自动切备（点击查看）' : '看门狗故障自动换线守护中'}</title>
          {(failoverActive || (dmRunning && proxyFault)) && animate && <circle r="15" fill="none" stroke={proxyFault ? ROSE : '#fbbf24'} strokeWidth="1.4"><animate attributeName="r" values="11;18" dur="1.6s" repeatCount="indefinite" /><animate attributeName="opacity" values="0.8;0" dur="1.6s" repeatCount="indefinite" /></circle>}
          <circle r="11.5" fill="#0b1325" stroke={proxyFault ? ROSE : !dmRunning ? '#475569' : failoverActive ? '#fbbf24' : 'rgba(52,211,153,0.6)'} strokeWidth="1.3" />
          <path d="M -5 0 H -2 L -0.8 -3.5 L 1 3.5 L 2.3 0 H 5" fill="none" stroke={proxyFault ? ROSE : !dmRunning ? '#64748b' : failoverActive ? '#fbbf24' : '#34d399'} strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
        </g>
      </g>
      {exits.map((ex) => (
        <g key={ex.branch} style={{ opacity: dim(ex.branch), transition: 'opacity 0.2s' }} transform={`translate(708, ${ex.y})`} className="cursor-pointer" onMouseEnter={() => onHoverChange(ex.branch)} onMouseLeave={() => onHoverChange(null)} onClick={ex.onClick}>
          <rect width="210" height="60" rx="16" fill="#0b1325" stroke={ex.stroke} strokeWidth="1.4" />
          <g transform="translate(30, 30)"><rect x="-15" y="-15" width="30" height="30" rx="9" fill={ex.iconBg} />{ex.icon}</g>
          <text x="56" y="26" fill={ex.titleColor || '#f8fafc'} fontSize="13" fontWeight="600">{ex.title}</text>
          <circle cx="60" cy="42" r="3" fill={ex.dotColor} />
          <text x="68" y="45.5" fill={ex.subColor} fontSize="11" fontWeight="500">{ex.sub}</text>
        </g>
      ))}
      <g transform="translate(22, 80)" className="cursor-pointer" onClick={() => onNavigate('net')}>
        <title>查看主路由 / 旁路由网关模式</title>
        <rect width="114" height="96" rx="20" fill="#0b1325" stroke="rgba(56,189,248,0.28)" strokeWidth="1.5" />
        <g transform="translate(57, 33)"><rect x="-20" y="-11" width="24" height="16" rx="2.5" fill="none" stroke="#38bdf8" strokeWidth="1.6" /><line x1="-24" y1="8" x2="7" y2="8" stroke="#38bdf8" strokeWidth="1.8" strokeLinecap="round" /><rect x="9" y="-8" width="11" height="17" rx="2.5" fill="#0b1325" stroke="#34d399" strokeWidth="1.6" /><circle cx="14.5" cy="6" r="0.9" fill="#34d399" /></g>
        <text x="57" y="64" textAnchor="middle" fill="#f8fafc" fontSize="13" fontWeight="600">家里设备</text>
        <rect x="27" y="72" width="60" height="16" rx="8" fill="rgba(56,189,248,0.12)" /><text x="57" y="83" textAnchor="middle" fill="#38bdf8" fontSize="10.5" fontWeight="500">{gwRoleText}</text>
      </g>
      <g transform="translate(196, 80)" className="cursor-pointer" onClick={() => onNavigate('dns')}>
        <title>管理防劫持 DNS 引擎与广告过滤</title>
        <rect width="108" height="96" rx="22" fill="#0d172a" stroke={shieldTone} strokeWidth="1.6" />
        <g transform="translate(54, 32)"><path d="M 0 -13 L 11 -8 V 1 C 11 8 6 12.5 0 14.5 C -6 12.5 -11 8 -11 1 V -8 Z" fill={shieldFill} stroke={shieldTone} strokeWidth="1.7" strokeLinejoin="round" /><path d={dnsFault ? 'M -3.5 -3 L 3.5 4 M 3.5 -3 L -3.5 4' : 'M -4 0.5 L -1 3.5 L 4.5 -2.5'} fill="none" stroke={dnsFault ? ROSE : shieldTone} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /></g>
        <text x="54" y="64" textAnchor="middle" fill="#f8fafc" fontSize="12.5" fontWeight="600">净网防劫持</text>
        <rect x="16" y="72" width="76" height="16" rx="8" fill={dnsFault ? ROSE_SOFT : 'rgba(16,185,129,0.12)'} /><text x="54" y="83" textAnchor="middle" fill={shieldTone} fontSize="10" fontWeight="500">{shieldPillText}</text>
      </g>
      <g transform="translate(366, 74)" className="cursor-pointer" onClick={() => onNavigate('sb')}>
        <title>配置 25 项应用智能分流开关（DNS 与流量同步生效）</title>
        {animate && (sbRunning || coreFault) && <rect x="-4" y="-4" width="134" height="116" rx="26" fill="none" stroke={modeTone} strokeWidth="1.2"><animate attributeName="opacity" values="0.45;0.08;0.45" dur={coreFault ? '1.8s' : '3s'} repeatCount="indefinite" /></rect>}
        <rect width="126" height="108" rx="22" fill="#0d172a" stroke={modeTone} strokeWidth="1.7" />
        <g transform="translate(63, 34)">
          <rect x="-16" y="-15" width="32" height="30" rx="9" fill={coreFault ? ROSE_SOFT : 'rgba(52,211,153,0.1)'} stroke="rgba(148,163,184,0.2)" strokeWidth="1.2" />
          <path d="M -9 0 C -2 0, 0 -7.5, 7.5 -7.5" fill="none" stroke="#22d3ee" strokeWidth="1.7" strokeLinecap="round" />
          <path d="M -9 0 L 8 0" fill="none" stroke={cnFault ? ROSE : '#34d399'} strokeWidth="1.7" strokeLinecap="round" />
          <path d="M -9 0 C -2 0, 0 7.5, 7.5 7.5" fill="none" stroke={proxyFault ? ROSE : '#818cf8'} strokeWidth="1.7" strokeLinecap="round" />
          <circle cx="-9" cy="0" r="2.4" fill="#f8fafc" /><circle cx="8.5" cy="-7.5" r="2" fill="#22d3ee" /><circle cx="8.5" cy="0" r="2" fill={cnFault ? ROSE : '#34d399'} /><circle cx="8.5" cy="7.5" r="2" fill={proxyFault ? ROSE : '#818cf8'} />
        </g>
        <text x="63" y="71" textAnchor="middle" fill="#f8fafc" fontSize="13.5" fontWeight="700">{modeTitle}</text>
        <rect x="23" y="80" width="80" height="17" rx="8.5" fill={coreFault ? ROSE_SOFT : 'rgba(148,163,184,0.1)'} />
        <text x="63" y="91.5" textAnchor="middle" fill={coreFault ? ROSE : '#94a3b8'} fontSize="10.5">{!sbRunning ? '点击去启动' : coreFault ? '连通性受阻' : '25 项应用分流'}</text>
      </g>
    </svg>
  );
};

export const MobileTrafficFlowSvg: React.FC<{ vm: TrafficFlowViewModel; onNavigate: (tab: string, sub?: string) => void }> = ({ vm, onNavigate }) => {
  const { sbRunning, failoverActive, tsConnected, gwRoleText, lanIP, dnsFault, proxyFault, coreFault, cnFault, cnLaneFlowing, proxyLaneFlowing, modeTitle, modeTone, shieldTone, shieldPillText, primaryNodeLabel, primaryDelayColor, animate } = vm;
  const stages = [
    { x: 104, y: 10, w: 152, h: 54, rx: 15, stroke: 'rgba(56,189,248,0.3)', title: '家里设备', sub: `${gwRoleText} · ${lanIP || '网关'}`, subColor: '#38bdf8', onClick: () => onNavigate('net') },
    { x: 112, y: 90, w: 136, h: 58, rx: 16, stroke: shieldTone, title: '🛡️ 净网防劫持', sub: shieldPillText, subColor: shieldTone, onClick: () => onNavigate('dns') },
    { x: 100, y: 174, w: 160, h: 62, rx: 17, stroke: modeTone, title: modeTitle, sub: !sbRunning ? '点击启动内核' : coreFault ? '连通性受阻' : '25 项应用分流', subColor: coreFault ? ROSE : '#94a3b8', onClick: () => onNavigate('sb') },
  ];
  const exits = [
    { x: 8, title: '内网组网', sub: tsConnected ? '已组网' : '局域网直达', subColor: '#94a3b8', stroke: 'rgba(34,211,238,0.28)', ring: 'rgba(34,211,238,0.15)', dot: '#22d3ee', onClick: () => onNavigate('net', 'ts') },
    { x: 126, title: '国内直连', sub: !sbRunning ? '已停止' : dnsFault ? '解析受阻' : cnLaneFlowing ? '宽带满速' : '全局旁路', subColor: cnFault ? ROSE : '#94a3b8', stroke: cnFault ? ROSE_BORDER : cnLaneFlowing ? 'rgba(52,211,153,0.3)' : 'rgba(148,163,184,0.14)', ring: cnFault ? ROSE_SOFT : 'rgba(16,185,129,0.15)', dot: cnFault ? ROSE : cnLaneFlowing ? '#34d399' : '#64748b', onClick: () => onNavigate('sb') },
    { x: 244, title: '海外 · AI', sub: truncateLabel(primaryNodeLabel, 11), subColor: primaryDelayColor, stroke: proxyFault ? ROSE : proxyLaneFlowing ? 'rgba(129,140,248,0.4)' : 'rgba(148,163,184,0.14)', ring: proxyFault ? ROSE_SOFT : 'rgba(99,102,241,0.18)', dot: primaryDelayColor, onClick: () => onNavigate('sb', 'nodes') },
  ];
  return (
    <svg viewBox="0 0 360 400" className="md:hidden w-full h-auto" role="img" aria-label="全屋流量路径全景图">
      <path d={M_SEG_1} stroke={!sbRunning ? ROSE : '#38bdf8'} strokeWidth="2.2" strokeDasharray={!sbRunning ? '4 4' : undefined} strokeOpacity="0.8" fill="none" />
      <path d={M_SEG_2} stroke={dnsFault || !sbRunning ? ROSE : '#34d399'} strokeWidth="2.2" strokeDasharray={dnsFault || !sbRunning ? '4 4' : undefined} strokeOpacity="0.82" fill="none" />
      <path d={M_LANE_LAN} stroke="#22d3ee" strokeWidth="2" strokeDasharray="5 4" fill="none" />
      <path d={M_LANE_CN} stroke={cnFault ? ROSE_SOFT : cnLaneFlowing ? 'rgba(16,185,129,0.18)' : 'transparent'} strokeWidth="8" strokeLinecap="round" fill="none" />
      <path d={M_LANE_CN} stroke={cnFault ? ROSE : cnLaneFlowing ? '#10b981' : '#334155'} strokeWidth="2.2" strokeDasharray={cnLaneFlowing ? undefined : '4 4'} fill="none" />
      <path d={M_LANE_PROXY} stroke={proxyFault ? ROSE_SOFT : proxyLaneFlowing ? 'rgba(129,140,248,0.24)' : 'transparent'} strokeWidth="9" strokeLinecap="round" fill="none" />
      <path d={M_LANE_PROXY} stroke={proxyFault ? ROSE : proxyLaneFlowing ? '#818cf8' : '#475569'} strokeWidth="2.2" strokeDasharray={proxyFault ? '4 4' : undefined} fill="none" />
      {animate && (
        <>
          {sbRunning && <><circle r="2.8" fill="#38bdf8"><animateMotion path={M_SEG_1} dur="1.1s" repeatCount="indefinite" /></circle>{!dnsFault && <circle r="2.8" fill="#34d399"><animateMotion path={M_SEG_2} dur="1.1s" begin="0.35s" repeatCount="indefinite" /></circle>}</>}
          <circle r="2.8" fill="#22d3ee"><animateMotion path={M_LANE_LAN} dur="1.9s" repeatCount="indefinite" /></circle>
          {cnLaneFlowing && <circle r="3" fill="#34d399"><animateMotion path={M_LANE_CN} dur="1.7s" repeatCount="indefinite" /></circle>}
          {proxyLaneFlowing && <circle r="3.2" fill="#22d3ee"><animateMotion path={M_LANE_PROXY} dur="1.9s" repeatCount="indefinite" /></circle>}
        </>
      )}
      <g transform="translate(180, 268)" onClick={() => onNavigate('dns')}><rect x="-22" y="-9" width="44" height="18" rx="9" fill="#0b1325" stroke={cnFault ? ROSE_BORDER : 'rgba(52,211,153,0.45)'} /><text x="0" y="3.5" textAnchor="middle" fill={cnFault ? ROSE : '#6ee7b7'} fontSize="9.5" fontWeight="600">🔒DoH</text></g>
      <g transform="translate(262, 268)" onClick={() => onNavigate('dm')}><rect x="-26" y="-9" width="52" height="18" rx="9" fill="#0b1325" stroke={proxyFault ? ROSE_BORDER : failoverActive ? '#fbbf24' : 'rgba(129,140,248,0.5)'} /><text x="0" y="3.5" textAnchor="middle" fill={proxyFault ? ROSE : failoverActive ? '#fbbf24' : '#c7d2fe'} fontSize="9.5" fontWeight="600">🔒零污染</text></g>
      {stages.map((s, i) => (
        <g key={i} transform={`translate(${s.x}, ${s.y})`} onClick={s.onClick}>
          <rect width={s.w} height={s.h} rx={s.rx} fill="#0d172a" stroke={s.stroke} strokeWidth="1.5" />
          <text x={s.w / 2} y={s.h / 2 - 2} textAnchor="middle" fill="#f8fafc" fontSize="12.5" fontWeight="600">{s.title}</text>
          <text x={s.w / 2} y={s.h / 2 + 16} textAnchor="middle" fill={s.subColor} fontSize="10">{s.sub}</text>
        </g>
      ))}
      {exits.map((ex) => (
        <g key={ex.x} transform={`translate(${ex.x}, 300)`} onClick={ex.onClick}>
          <rect width="108" height="88" rx="15" fill="#0b1325" stroke={ex.stroke} strokeWidth="1.3" />
          <circle cx="54" cy="24" r="8.5" fill={ex.ring} /><circle cx="54" cy="24" r="3.2" fill={ex.dot} />
          <text x="54" y="51" textAnchor="middle" fill="#f8fafc" fontSize="12" fontWeight="600">{ex.title}</text>
          <text x="54" y="70" textAnchor="middle" fill={ex.subColor} fontSize="10">{ex.sub}</text>
        </g>
      ))}
    </svg>
  );
};
