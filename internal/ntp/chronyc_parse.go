// 文件职责：负责解析 chronyc -c tracking 与 chronyc -c -n sources 的 CSV 遥测输出。
package ntp

import (
	"fmt"
	"math"
	"math/bits"
	"strconv"
	"strings"
)

type TrackingInfo struct {
	RefID            string  `json:"refId"`
	RefName          string  `json:"refName"`
	Stratum          int     `json:"stratum"`
	SystemOffsetMs   float64 `json:"systemOffsetMs"`
	LastOffsetMs     float64 `json:"lastOffsetMs"`
	RMSOffsetMs      float64 `json:"rmsOffsetMs"`
	FreqPPM          float64 `json:"freqPpm"`
	RootDelayMs      float64 `json:"rootDelayMs"`
	RootDispersionMs float64 `json:"rootDispersionMs"`
	LeapStatus       string  `json:"leapStatus"`
	Synchronized     bool    `json:"synchronized"`
}

type SourceInfo struct {
	Mode          string  `json:"mode"`
	State         string  `json:"state"`
	StateLabel    string  `json:"stateLabel"`
	Name          string  `json:"name"`
	Stratum       int     `json:"stratum"`
	PollSec       int     `json:"pollSec"`
	ReachOctal    string  `json:"reachOctal"`
	ReachPercent  int     `json:"reachPercent"`
	LastRxSec     int     `json:"lastRxSec"`
	OffsetMs      float64 `json:"offsetMs"`
	ErrorMarginMs float64 `json:"errorMarginMs"`
}

var sourceStateLabels = map[string]string{
	"*": "当前主选源",
	"+": "参与共识融合",
	"-": "候选未入选",
	"?": "失联 / 样本不足",
	"x": "异常源 (Falseticker)",
	"~": "抖动过大已过滤",
}

func parseFloatSecToMs(raw string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*1_000_000.0) / 1000.0
}

func parseFloatRounded(raw string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*1000.0) / 1000.0
}

func ParseTrackingCSV(raw string) (TrackingInfo, error) {
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Split(trimmed, ",")
		if len(fields) < 13 {
			return TrackingInfo{}, fmt.Errorf("invalid chronyc tracking CSV: expected >=13 fields, got %d", len(fields))
		}
		stratum, _ := strconv.Atoi(strings.TrimSpace(fields[2]))
		leap := strings.TrimSpace(fields[len(fields)-1])
		refID := strings.TrimSpace(fields[0])
		refName := strings.TrimSpace(fields[1])
		rootDispIdx := 11
		if len(fields) == 13 {
			rootDispIdx = 10
		}
		synced := stratum > 0 && !strings.EqualFold(leap, "Not synchronised") && refID != "00000000"
		return TrackingInfo{
			RefID:            refID,
			RefName:          refName,
			Stratum:          stratum,
			SystemOffsetMs:   parseFloatSecToMs(fields[4]),
			LastOffsetMs:     parseFloatSecToMs(fields[5]),
			RMSOffsetMs:      parseFloatSecToMs(fields[6]),
			FreqPPM:          parseFloatRounded(fields[7]),
			RootDelayMs:      parseFloatSecToMs(fields[10]),
			RootDispersionMs: parseFloatSecToMs(fields[rootDispIdx]),
			LeapStatus:       leap,
			Synchronized:     synced,
		}, nil
	}
	return TrackingInfo{}, fmt.Errorf("empty chronyc tracking CSV")
}

func ParseSourcesCSV(raw string) []SourceInfo {
	var out []SourceInfo
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Split(trimmed, ",")
		if len(fields) < 10 {
			continue
		}
		state := strings.TrimSpace(fields[1])
		label := sourceStateLabels[state]
		if label == "" {
			label = "未知状态"
		}
		stratum, _ := strconv.Atoi(strings.TrimSpace(fields[3]))
		pollPow, err := strconv.Atoi(strings.TrimSpace(fields[4]))
		pollSec := 0
		if err == nil && pollPow >= 0 && pollPow <= 20 {
			pollSec = 1 << pollPow
		}
		reachRaw := strings.TrimSpace(fields[5])
		reachBits, rErr := strconv.ParseUint(reachRaw, 8, 8)
		reachPct := 0
		if rErr == nil {
			reachPct = int(math.Round(float64(bits.OnesCount8(uint8(reachBits))) * 100.0 / 8.0))
		}
		lastRx, _ := strconv.Atoi(strings.TrimSpace(fields[6]))
		out = append(out, SourceInfo{
			Mode:          strings.TrimSpace(fields[0]),
			State:         state,
			StateLabel:    label,
			Name:          strings.TrimSpace(fields[2]),
			Stratum:       stratum,
			PollSec:       pollSec,
			ReachOctal:    reachRaw,
			ReachPercent:  reachPct,
			LastRxSec:     lastRx,
			OffsetMs:      parseFloatSecToMs(fields[7]),
			ErrorMarginMs: parseFloatSecToMs(fields[9]),
		})
	}
	return out
}
