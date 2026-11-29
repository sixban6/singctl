// 文件职责：定义客户端流量审计报告、流记录、设备汇总、威胁等级状态机与 UTF-8 CSV 导出模型。
package audit

import (
	"encoding/csv"
	"fmt"
	"io"
	"singctl/internal/config"
	"strconv"
	"strings"
)

type ThreatLevel string

const (
	ThreatNormal     ThreatLevel = "normal"
	ThreatNotice     ThreatLevel = "notice"
	ThreatSuspicious ThreatLevel = "suspicious"
	ThreatHighRisk   ThreatLevel = "high_risk"
)

var (
	threatLabels = map[ThreatLevel]string{ThreatHighRisk: "高危", ThreatSuspicious: "可疑", ThreatNotice: "关注"}
	threatRanks  = map[ThreatLevel]int{ThreatHighRisk: 4, ThreatSuspicious: 3, ThreatNotice: 2}
	aiLabels     = map[AIVerdict]string{AISafeToBlock: "可安全拉黑", AICaution: "谨慎拉黑", AIDoNotBlock: "建议放行"}
)

func (t ThreatLevel) Label() string {
	if s := threatLabels[t]; s != "" {
		return s
	}
	return "正常"
}
func (t ThreatLevel) SeverityRank() int {
	if r := threatRanks[t]; r > 0 {
		return r
	}
	return 1
}

type EnforcementState string

const (
	EnforcementObserved    EnforcementState = "observed"
	EnforcementBlocked     EnforcementState = "blocked"
	EnforcementWhitelisted EnforcementState = "whitelisted"
)

type AIVerdict string

const (
	AISafeToBlock AIVerdict = "safe_to_block"
	AICaution     AIVerdict = "caution"
	AIDoNotBlock  AIVerdict = "do_not_block"
	AIUnknown     AIVerdict = "unknown"
)

func (v AIVerdict) Label() string {
	if s := aiLabels[v]; s != "" {
		return s
	}
	return "待确认"
}

type AIReviewResult struct {
	Source      string    `json:"source"`
	Category    string    `json:"category"`
	Verdict     AIVerdict `json:"verdict"`
	VerdictText string    `json:"verdictText"`
	Impact      string    `json:"impact"`
	Recommend   string    `json:"recommend"`
}
type DirectIPSubnetCluster struct {
	CIDR          string   `json:"cidr"`
	UniqueIPs     int      `json:"uniqueIps"`
	FlowCount     int      `json:"flowCount"`
	ActiveConns   int      `json:"activeConns"`
	UploadBytes   int64    `json:"uploadBytes"`
	DownloadBytes int64    `json:"downloadBytes"`
	SampleIPs     []string `json:"sampleIps,omitempty"`
	Suspicious    bool     `json:"suspicious"`
}
type PCDNSwarmSummary struct {
	UniqueSlash16 int     `json:"uniqueSlash16"`
	UniqueIPs     int     `json:"uniqueIps"`
	FlowCount     int     `json:"flowCount"`
	UploadBytes   int64   `json:"uploadBytes"`
	DownloadBytes int64   `json:"downloadBytes"`
	UploadRatio   float64 `json:"uploadRatio"`
	Suspicious    bool    `json:"suspicious"`
}
type ActiveConnDetail struct {
	ID          string   `json:"id"`
	SourcePort  string   `json:"sourcePort,omitempty"`
	DestIP      string   `json:"destIp,omitempty"`
	DestPort    string   `json:"destPort,omitempty"`
	InboundType string   `json:"inboundType,omitempty"`
	Rule        string   `json:"rule,omitempty"`
	Chains      []string `json:"chains,omitempty"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
	UploadBps   float64  `json:"uploadBps,omitempty"`
	DownloadBps float64  `json:"downloadBps,omitempty"`
	Start       string   `json:"start,omitempty"`
	DurationSec int64    `json:"durationSec,omitempty"`
}
type FlowRecord struct {
	Key                string                 `json:"key"`
	DeviceIP           string                 `json:"deviceIp"`
	DeviceName         string                 `json:"deviceName"`
	DeviceMAC          string                 `json:"deviceMac,omitempty"`
	DeviceRole         string                 `json:"deviceRole,omitempty"`
	Target             string                 `json:"target"`
	AppName            string                 `json:"appName,omitempty"`
	RawHost            string                 `json:"rawHost,omitempty"`
	DestIP             string                 `json:"destIp,omitempty"`
	DestPort           int                    `json:"destPort"`
	IsDirectIP         bool                   `json:"isDirectIp"`
	SubnetCluster      *DirectIPSubnetCluster `json:"subnetCluster,omitempty"`
	PCDNKind           string                 `json:"pcdnKind,omitempty"`
	PCDNSwarm          *PCDNSwarmSummary      `json:"pcdnSwarm,omitempty"`
	Network            string                 `json:"network"`
	Outbound           string                 `json:"outbound"`
	Chains             []string               `json:"chains,omitempty"`
	Rule               string                 `json:"rule,omitempty"`
	UploadBytes        int64                  `json:"uploadBytes"`
	DownloadBytes      int64                  `json:"downloadBytes"`
	UploadRatio        float64                `json:"uploadRatio"`
	AvgUploadBps       float64                `json:"avgUploadBps,omitempty"`
	CurrentUploadBps   float64                `json:"currentUploadBps,omitempty"`
	CurrentDownloadBps float64                `json:"currentDownloadBps,omitempty"`
	ThrottledRateKBps  int                    `json:"throttledRateKbps,omitempty"`
	ConnCount          int                    `json:"connCount"`
	ActiveConns        int                    `json:"activeConns"`
	ActiveConnIDs      []string               `json:"activeConnIds,omitempty"`
	ActiveConnDetails  []ActiveConnDetail     `json:"activeConnDetails,omitempty"`
	FirstSeen          string                 `json:"firstSeen"`
	LastSeen           string                 `json:"lastSeen"`
	LastSeenUnix       int64                  `json:"lastSeenUnix,omitempty"`
	ActiveSpanSec      int64                  `json:"activeSpanSec,omitempty"`
	NightHits          int                    `json:"nightHits"`
	IntervalCV         float64                `json:"intervalCv"`
	DomainEntropy      float64                `json:"domainEntropy"`
	SecurityScore      int                    `json:"securityScore"`
	PrivacyScore       int                    `json:"privacyScore"`
	DominantAxis       string                 `json:"dominantAxis"`
	RiskScore          int                    `json:"riskScore"`
	Threat             ThreatLevel            `json:"threat"`
	ThreatLabel        string                 `json:"threatLabel"`
	State              EnforcementState       `json:"state"`
	Reasons            []string               `json:"reasons"`
	NonlinearFactors   map[string]float64     `json:"nonlinearFactors"`
	AIReview           *AIReviewResult        `json:"aiReview,omitempty"`
}
type DeviceSummary struct {
	DeviceIP         string  `json:"deviceIp"`
	DeviceName       string  `json:"deviceName"`
	DeviceMAC        string  `json:"deviceMac,omitempty"`
	DeviceRole       string  `json:"deviceRole,omitempty"`
	UploadBytes      int64   `json:"uploadBytes"`
	DownloadBytes    int64   `json:"downloadBytes"`
	UploadRatio      float64 `json:"uploadRatio"`
	FlowCount        int     `json:"flowCount"`
	ActiveConns      int     `json:"activeConns"`
	SuspiciousCount  int     `json:"suspiciousCount"`
	HighRiskCount    int     `json:"highRiskCount"`
	MaxSecurityScore int     `json:"maxSecurityScore"`
	MaxPrivacyScore  int     `json:"maxPrivacyScore"`
	MaxRiskScore     int     `json:"maxRiskScore"`
	AllowOverseas    bool    `json:"allowOverseas"`
}
type Report struct {
	GeneratedAt       string                     `json:"generatedAt"`
	Reachable         bool                       `json:"reachable"`
	ControllerAddr    string                     `json:"controllerAddr,omitempty"`
	Message           string                     `json:"message,omitempty"`
	TotalFlows        int                        `json:"totalFlows"`
	SuspiciousFlows   int                        `json:"suspiciousFlows"`
	HighRiskFlows     int                        `json:"highRiskFlows"`
	BlockedCount      int                        `json:"blockedCount"`
	WhitelistCount    int                        `json:"whitelistCount"`
	AIEnabled         bool                       `json:"aiEnabled"`
	PCDNBlockEnabled  bool                       `json:"pcdnBlockEnabled"`
	PCDNRuleCount     int                        `json:"pcdnRuleCount"`
	PCDNDetectedFlows int                        `json:"pcdnDetectedFlows"`
	Devices           []DeviceSummary            `json:"devices"`
	Flows             []FlowRecord               `json:"flows"`
	BlockRules        []config.BlockRule         `json:"blockRules"`
	Throttles         []config.AuditThrottleRule `json:"throttles,omitempty"`
	Whitelist         []string                   `json:"whitelist,omitempty"`
	DirectDevices     []string                   `json:"directDevices,omitempty"`
}
type BlockActionResult struct {
	Target            string `json:"target"`
	SourceIP          string `json:"sourceIp,omitempty"`
	ConfigSaved       bool   `json:"configSaved"`
	SingBoxSynced     bool   `json:"singboxSynced"`
	DNSBlocked        bool   `json:"dnsBlocked"`
	DNSMode           string `json:"dnsMode,omitempty"`
	KilledConnections int    `json:"killedConnections"`
	Message           string `json:"message"`
}
type DeviceAccessResult struct {
	OK                bool     `json:"ok"`
	DeviceIP          string   `json:"deviceIp"`
	AllowOverseas     bool     `json:"allowOverseas"`
	DirectDevices     []string `json:"directDevices"`
	ConfigSaved       bool     `json:"configSaved"`
	SingBoxSynced     bool     `json:"singboxSynced"`
	KilledConnections int      `json:"killedConnections"`
	Message           string   `json:"message"`
}

func (r *Report) WriteCSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"first_seen", "last_seen", "device_name", "device_ip", "device_mac", "device_role", "target", "app_name", "dest_ip", "dest_port", "is_direct_ip", "network", "outbound", "upload_bytes", "download_bytes", "upload_ratio", "conn_count", "active_conns", "interval_cv", "domain_entropy", "security_score", "privacy_score", "dominant_axis", "risk_score", "threat_level", "threat_label", "state", "reasons", "ai_verdict", "ai_category", "ai_impact"}); err != nil {
		return err
	}
	if r != nil {
		for _, f := range r.Flows {
			var aiV, aiC, aiI string
			if f.AIReview != nil {
				aiV, aiC, aiI = f.AIReview.VerdictText, f.AIReview.Category, f.AIReview.Impact
			}
			if err := cw.Write([]string{
				f.FirstSeen, f.LastSeen, f.DeviceName, f.DeviceIP, f.DeviceMAC, f.DeviceRole, f.Target, f.AppName, f.DestIP,
				strconv.Itoa(f.DestPort), strconv.FormatBool(f.IsDirectIP), f.Network, f.Outbound,
				strconv.FormatInt(f.UploadBytes, 10), strconv.FormatInt(f.DownloadBytes, 10), fmt.Sprintf("%.2f", f.UploadRatio),
				strconv.Itoa(f.ConnCount), strconv.Itoa(f.ActiveConns), fmt.Sprintf("%.4f", f.IntervalCV), fmt.Sprintf("%.4f", f.DomainEntropy),
				strconv.Itoa(f.SecurityScore), strconv.Itoa(f.PrivacyScore), f.DominantAxis, strconv.Itoa(f.RiskScore),
				string(f.Threat), f.ThreatLabel, string(f.State), strings.Join(f.Reasons, "; "), aiV, aiC, aiI,
			}); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}
