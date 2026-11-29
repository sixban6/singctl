// 文件职责：实现按需周边无线信道干扰扫描解析、隐私脱敏与 2.4G/5G 最优无干扰信道评分推荐算法。
package wifiopt

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
)

var reScanChannel, reScanSignal = regexp.MustCompile(`Channel:\s*(\d+)`), regexp.MustCompile(`Signal:\s*(-?\d+)\s*dBm`)

type scannedCell struct{ Channel, SignalDBm int }

// Scan 按需扫描周边 2.4G/5G 信道干扰并返回脱敏后的信道评分与最优推荐。
func (s *Service) Scan(ctx context.Context) (*ScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	st, supported, _, err := s.probe(ctx)
	if err != nil {
		return nil, err
	}
	if !supported {
		return nil, ErrUnsupported
	}
	var if2G, if5G string
	cur2G, cur5G := 0, 0
	for _, sec := range st.WirelessUCI.byType("wifi-iface") {
		dev := st.RadioByDev[sec.opt("device")]
		if sec.opt("disabled") == "1" || dev == nil || dev.opt("disabled") == "1" {
			continue
		}
		ifName := st.IfNameBySec[sec.Name]
		if ifName == "" {
			continue
		}
		band := normalizeBand(dev.opt("band"), dev.opt("htmode"), parseInt(dev.opt("channel")))
		if band == "2g" && if2G == "" {
			if2G, cur2G = ifName, st.Iwinfo[ifName].Channel
		} else if band == "5g" && if5G == "" {
			if5G, cur5G = ifName, st.Iwinfo[ifName].Channel
		}
	}
	res := &ScanResult{ScannedAt: s.now().Unix(), Channels2G: []ChannelStat{}, Channels5G: []ChannelStat{}}
	if if2G != "" {
		raw, scanErr := s.runCmd(ctx, "iwinfo", if2G, "scan")
		if scanErr != nil {
			res.Warnings = append(res.Warnings, "2.4G 扫描返回告警: "+scanErr.Error())
		}
		res.Channels2G, res.Recommended2GCh = score2GChannels(parseScanCells(string(raw)), cur2G)
	}
	var cells5G []scannedCell
	if if5G != "" {
		raw, scanErr := s.runCmd(ctx, "iwinfo", if5G, "scan")
		if scanErr != nil {
			res.Warnings = append(res.Warnings, "5G 扫描返回告警: "+scanErr.Error())
		}
		cells5G = parseScanCells(string(raw))
	}
	res.Channels5G, res.Recommended5GCh = score5GChannels(cells5G, cur5G)
	var parts []string
	if res.Recommended2GCh > 0 {
		parts = append(parts, fmt.Sprintf("2.4G 推荐正交信道 %d", res.Recommended2GCh))
	}
	if res.Recommended5GCh > 0 {
		parts = append(parts, fmt.Sprintf("5G 推荐非 DFS 信道 %d", res.Recommended5GCh))
	}
	res.Summary = strings.Join(parts, "；")
	return res, nil
}
func parseScanCells(raw string) []scannedCell {
	var cells []scannedCell
	curCh, curSig := 0, 0
	flush := func() {
		if curCh > 0 {
			if curSig == 0 {
				curSig = -95
			}
			cells = append(cells, scannedCell{curCh, curSig})
		}
		curCh, curSig = 0, 0
	}
	for line := range strings.SplitSeq(raw, "\n") {
		tr := strings.TrimSpace(line)
		if strings.HasPrefix(tr, "Cell ") {
			flush()
			continue
		}
		if m := reScanChannel.FindStringSubmatch(tr); len(m) == 2 {
			curCh = parseInt(m[1])
		}
		if m := reScanSignal.FindStringSubmatch(tr); len(m) == 2 {
			curSig = parseInt(m[1])
		}
	}
	flush()
	return cells
}
func signalWeight(dbm int) float64 {
	if dbm <= -100 {
		return 0.1
	}
	if dbm >= -30 {
		return 100
	}
	return math.Pow(10, float64(dbm+95)/22.0)
}
func tallyChannelCells(cells []scannedCell, valid func(int) bool) (map[int]int, map[int]int) {
	counts, strongest := make(map[int]int), make(map[int]int)
	for _, c := range cells {
		if !valid(c.Channel) {
			continue
		}
		counts[c.Channel]++
		if cur, ok := strongest[c.Channel]; !ok || c.SignalDBm > cur {
			strongest[c.Channel] = c.SignalDBm
		}
	}
	return counts, strongest
}
func score2GChannels(cells []scannedCell, currentCh int) ([]ChannelStat, int) {
	countMap, strongestMap := tallyChannelCells(cells, func(ch int) bool { return ch >= 1 && ch <= 13 })
	distWeights := [5]float64{1.0, 1.15, 0.85, 0.45, 0.15}
	stats := make([]ChannelStat, 0, 13)
	bestCh, bestScore := 1, math.MaxFloat64
	for ch := 1; ch <= 13; ch++ {
		score := 0.0
		for _, c := range cells {
			if c.Channel < 1 || c.Channel > 13 {
				continue
			}
			dist := max(c.Channel-ch, ch-c.Channel)
			if dist <= 4 {
				score += signalWeight(c.SignalDBm) * distWeights[dist]
			}
		}
		score = math.Round(score*10) / 10
		level := "clean"
		if score >= 25 || countMap[ch] >= 4 {
			level = "busy"
		} else if score >= 6 || countMap[ch] >= 2 {
			level = "moderate"
		}
		nonOverlap := isNonOverlapping2GChannel(ch)
		if nonOverlap && score < bestScore {
			bestScore, bestCh = score, ch
		}
		stats = append(stats, ChannelStat{Channel: ch, Band: "2g", APCount: countMap[ch], StrongestDBm: strongestMap[ch], Score: score, Level: level, NonOverlapping: nonOverlap, Current: ch == currentCh})
	}
	for i := range stats {
		stats[i].Recommended = stats[i].Channel == bestCh
	}
	return stats, bestCh
}
func score5GChannels(cells []scannedCell, currentCh int) ([]ChannelStat, int) {
	candidates := []int{36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165}
	countMap, strongestMap := tallyChannelCells(cells, func(ch int) bool { return slices.Contains(candidates, ch) })
	stats := make([]ChannelStat, 0, len(candidates))
	preferredOrder := []int{149, 153, 157, 161, 36, 40, 44, 48}
	bestCh, bestScore := 149, math.MaxFloat64
	scoreByCh := make(map[int]float64, len(candidates))
	for _, ch := range candidates {
		score := 0.0
		for _, c := range cells {
			if c.Channel == ch {
				score += signalWeight(c.SignalDBm)
			}
		}
		dfs := isDFSChannel(ch)
		if dfs {
			score += 200
		}
		score = math.Round(score*10) / 10
		scoreByCh[ch] = score
		level := "clean"
		if dfs || score >= 25 || countMap[ch] >= 3 {
			level = "busy"
		} else if score >= 5 || countMap[ch] >= 1 {
			level = "moderate"
		}
		stats = append(stats, ChannelStat{Channel: ch, Band: "5g", APCount: countMap[ch], StrongestDBm: strongestMap[ch], Score: score, Level: level, NonOverlapping: true, DFS: dfs, Current: ch == currentCh})
	}
	for _, ch := range preferredOrder {
		if sc := scoreByCh[ch]; sc < bestScore {
			bestScore, bestCh = sc, ch
		}
	}
	for i := range stats {
		stats[i].Recommended = stats[i].Channel == bestCh
	}
	return stats, bestCh
}
