package netdiag

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var ipRegex, rttRegex = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`), regexp.MustCompile(`([\d\.]+)\s*ms`)

type TraceOptions struct {
	Target  string
	MaxHops int
	Timeout time.Duration
}

func RunTrace(ctx context.Context, opts TraceOptions) (*TraceResult, error) {
	if opts.MaxHops <= 0 {
		opts.MaxHops = 25
	}
	if opts.Timeout <= 0 {
		opts.Timeout = time.Second
	}
	start := time.Now()
	res := &TraceResult{Target: opts.Target}
	hops, err := executeSystemTrace(ctx, ResolveTargetIP(ctx, opts.Target), opts.MaxHops, opts.Timeout)
	if err != nil {
		return nil, fmt.Errorf("trace execution failed: %w", err)
	}
	routeFlags := map[string]*bool{"CN2": &res.HasCN2, "163": &res.Has163, "4837": &res.Has4837, "9929": &res.Has9929, "CMI": &res.HasCMI, "CMIN2": &res.HasCMIN2}
	for i := range hops {
		if hops[i].IP != "" && hops[i].IP != "*" {
			tag, carrier, route, asn := InspectHop(hops[i].IP, hops[i].Host)
			hops[i].Tag, hops[i].Carrier, hops[i].ASN = tag, carrier, asn
			if flag := routeFlags[route]; flag != nil {
				*flag = true
			}
		}
	}
	res.Hops = hops
	res.DurationSecs = time.Since(start).Seconds()
	res.Identified, res.RouteType, res.Details = ClassifyRoute(hops)
	return res, nil
}
func executeSystemTrace(ctx context.Context, target string, maxHops int, timeout time.Duration) ([]HopInfo, error) {
	timeoutMs, timeoutSec := int(timeout.Milliseconds()), max(1, int(timeout.Seconds()))
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "tracert", "-d", "-h", strconv.Itoa(maxHops), "-w", strconv.Itoa(timeoutMs), target)
	case "darwin":
		cmd = exec.CommandContext(ctx, "traceroute", "-n", "-m", strconv.Itoa(maxHops), "-w", strconv.Itoa(timeoutSec), "-q", "1", target)
	default:
		if _, err := exec.LookPath("traceroute"); err == nil {
			cmd = exec.CommandContext(ctx, "traceroute", "-n", "-m", strconv.Itoa(maxHops), "-w", strconv.Itoa(timeoutSec), "-q", "1", target)
		} else if _, err := exec.LookPath("tracepath"); err == nil {
			cmd = exec.CommandContext(ctx, "tracepath", "-n", "-m", strconv.Itoa(maxHops), target)
		} else {
			return nil, fmt.Errorf("traceroute/tracepath command not found on system")
		}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var hops []HopInfo
	scanner := bufio.NewScanner(stdout)
	for hopIndex := 1; scanner.Scan(); {
		line := strings.TrimSpace(scanner.Text())
		lower := strings.ToLower(line)
		if line == "" || strings.HasPrefix(lower, "traceroute") || strings.HasPrefix(lower, "tracing") || strings.Contains(line, "over a maximum") {
			continue
		}
		if hop := parseTraceLine(line, hopIndex); hop != nil {
			hops = append(hops, *hop)
			hopIndex++
		}
	}
	_ = cmd.Wait()
	return hops, nil
}
func parseTraceLine(line string, expectedHop int) *HopInfo {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}
	hopNum, err := strconv.Atoi(strings.TrimSuffix(fields[0], ":"))
	if err != nil {
		hopNum = expectedHop
	}
	hop := &HopInfo{Hop: hopNum}
	if ipMatch := ipRegex.FindString(line); ipMatch != "" {
		hop.IP = ipMatch
	} else if strings.Contains(line, "*") {
		hop.IP = "*"
	}
	if rttMatch := rttRegex.FindStringSubmatch(line); len(rttMatch) >= 2 {
		if val, err := strconv.ParseFloat(rttMatch[1], 64); err == nil {
			hop.RTT = time.Duration(val * float64(time.Millisecond))
		}
	}
	return hop
}
