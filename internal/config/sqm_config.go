// 文件职责：定义客户端 SQM / CAKE 智能队列整形配置模型（SQMConfig）及默认值、归一化与深拷贝辅助方法。
package config

import "strings"

const (
	SQMQdiscCAKE    = "cake"
	SQMDiffServ4    = "diffserv4"
	SQMDiffServ3    = "diffserv3"
	SQMDiffServBest = "besteffort"
	SQMLinkEthernet = "ethernet"
)

type SQMConfig struct {
	Enabled      bool   `yaml:"enabled,omitempty" json:"enabled"`
	Interface    string `yaml:"interface,omitempty" json:"interface,omitempty"`
	UploadKbps   int    `yaml:"upload_kbps,omitempty" json:"uploadKbps,omitempty"`
	DownloadKbps int    `yaml:"download_kbps,omitempty" json:"downloadKbps,omitempty"`
	Qdisc        string `yaml:"qdisc,omitempty" json:"qdisc,omitempty"`
	DiffServ     string `yaml:"diffserv,omitempty" json:"diffserv,omitempty"`
	LinkLayer    string `yaml:"link_layer,omitempty" json:"linkLayer,omitempty"`
	Overhead     int    `yaml:"overhead,omitempty" json:"overhead,omitempty"`
	NAT          *bool  `yaml:"nat,omitempty" json:"nat,omitempty"`
	AckFilter    *bool  `yaml:"ack_filter,omitempty" json:"ackFilter,omitempty"`
}

func (s SQMConfig) EffectiveQdisc() string {
	switch strings.ToLower(strings.TrimSpace(s.Qdisc)) {
	case "", SQMQdiscCAKE:
		return SQMQdiscCAKE
	default:
		return strings.ToLower(strings.TrimSpace(s.Qdisc))
	}
}

func (s SQMConfig) EffectiveDiffServ() string {
	switch strings.ToLower(strings.TrimSpace(s.DiffServ)) {
	case "", SQMDiffServ4:
		return SQMDiffServ4
	case SQMDiffServ3, SQMDiffServBest, "diffserv8":
		return strings.ToLower(strings.TrimSpace(s.DiffServ))
	default:
		return SQMDiffServ4
	}
}

func (s SQMConfig) EffectiveLinkLayer() string {
	switch strings.ToLower(strings.TrimSpace(s.LinkLayer)) {
	case "", SQMLinkEthernet:
		return SQMLinkEthernet
	case "pppoe", "atm", "none":
		return strings.ToLower(strings.TrimSpace(s.LinkLayer))
	default:
		return SQMLinkEthernet
	}
}

func (s SQMConfig) EffectiveOverhead() int {
	if s.Overhead > 0 && s.Overhead <= 128 {
		return s.Overhead
	}
	if s.EffectiveLinkLayer() == "pppoe" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.Interface)), "pppoe") {
		return 44
	}
	return 18
}

func (s SQMConfig) EffectiveNAT() bool       { return boolPtrOrTrue(s.NAT) }
func (s SQMConfig) EffectiveAckFilter() bool { return boolPtrOrTrue(s.AckFilter) }

func (s *SQMConfig) SetNAT(v bool) {
	if s != nil {
		setDefaultTrueBoolPtr(&s.NAT, v)
	}
}

func (s *SQMConfig) SetAckFilter(v bool) {
	if s != nil {
		setDefaultTrueBoolPtr(&s.AckFilter, v)
	}
}

func (s SQMConfig) IsEmpty() bool {
	return !s.Enabled && strings.TrimSpace(s.Interface) == "" && s.UploadKbps == 0 && s.DownloadKbps == 0 &&
		strings.TrimSpace(s.Qdisc) == "" && strings.TrimSpace(s.DiffServ) == "" && strings.TrimSpace(s.LinkLayer) == "" &&
		s.Overhead == 0 && s.NAT == nil && s.AckFilter == nil
}

func (s SQMConfig) Clone() SQMConfig {
	out := s
	out.NAT = cloneBoolPtr(s.NAT)
	out.AckFilter = cloneBoolPtr(s.AckFilter)
	return out
}
