package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiReverse = "\x1b[7m"

	// Cohesive dark dashboard palette (AdGuardian-Term inspired)
	ansiAccent   = "\x1b[38;5;45m"  // bright teal-cyan (focused borders, sparkline, active)
	ansiBlue     = "\x1b[38;5;75m"  // soft sky blue (IPs, info headers)
	ansiGreen    = "\x1b[38;5;78m"  // emerald (outbound edges, ok status)
	ansiYellow   = "\x1b[38;5;221m" // amber (medium severity, artifacts)
	ansiOrange   = "\x1b[38;5;208m" // warm orange (high severity)
	ansiRed      = "\x1b[38;5;203m" // crisp coral-red (critical severity, target)
	ansiMagenta  = "\x1b[38;5;177m" // violet (entity relations, inbound edges)
	ansiCyan     = "\x1b[38;5;81m"  // cyan (timestamps, hosts)
	ansiWhite    = "\x1b[38;5;252m" // crisp light text
	ansiMuted    = "\x1b[38;5;244m" // muted labels
	ansiBorder   = "\x1b[38;5;240m" // subtle slate border (unfocused)
	ansiBgHdr    = "\x1b[48;5;235m\x1b[38;5;252m"
	ansiBgPillOn = "\x1b[48;5;31m\x1b[97m\x1b[1m"
	ansiBgSel    = "\x1b[48;5;24m\x1b[97m"
	ansiBgSelDim = "\x1b[48;5;237m\x1b[97m"
	ansiBgTarget = "\x1b[48;5;52m\x1b[97m"
	ansiBgBox    = "\x1b[48;5;234m\x1b[38;5;252m"
	ansiBgFoot   = "\x1b[48;5;235m\x1b[38;5;250m"
)

type ViewMode int

const (
	ViewEvents ViewMode = iota
	ViewGraph
)

type PaneID int

const (
	PaneNodes PaneID = iota
	PaneGraph
	PaneInspector
	PaneEventList
	PaneLeadup
)

type InspectorTab int

const (
	TabEvents InspectorTab = iota
	TabTraces
	TabPaths
	TabInfo
)

type ModalKind int

const (
	ModalNone ModalKind = iota
	ModalFilter
	ModalEventFilter
	ModalAddNode
	ModalAddEdge
	ModalAddEvent
	ModalAddTrace
	ModalPathFind
	ModalNote
	ModalExport
	ModalExtract
	ModalConfirmDelete
	ModalHelp
)

type FormField struct {
	Label string
	Value string
}

type ModalState struct {
	Kind       ModalKind
	Title      string
	Fields     []FormField
	ActiveIdx  int
	Hint       string
	ConfirmMsg string
	DeleteKind string // "edge" or "node"
	DeleteID   int
}

type GraphRow struct {
	Edge    Edge
	Outward bool // true: focused -> dst, false: src -> focused
}

type AppState struct {
	DBPath     string
	ActiveView ViewMode
	Summary    GraphSummary

	// Event-first view state
	Events             []EventListItem
	TotalEventsMatched int
	SelectedEventIdx   int
	EventScroll        int
	EventQuery         string
	FindingsOnly       bool
	LoadingEvents      bool
	eventRefreshSeq    int
	PinnedEvents       map[int]bool
	Leadup             *EventLeadup
	LeadupCache        map[int]*EventLeadup
	LoadingLeadupID    int
	LeadupSelIdx       int
	LeadupScroll       int
	EventHistory       []int

	// Graph explorer view state
	Nodes           []Node
	SelectedNodeIdx int
	NodeScroll      int
	TypeFilter      string // "", "host", "cred_user", "artifact", "ip_domain", "other"
	QueryFilter     string
	InspectorTab    InspectorTab
	Detail          *NodeDetail
	DetailCache     map[int]*NodeDetail
	LoadingNodeID   int
	LoadingList     bool
	LoadingPaths    bool
	refreshSeq      int
	History         []int
	GraphRows       []GraphRow
	GraphSelIdx     int
	GraphScroll     int
	InspScroll      int

	cachedInspDetail  *NodeDetail
	cachedInspTab     InspectorTab
	cachedInspWidth   int
	cachedInspPaths   int
	cachedInspPathH   string
	cachedInspDecoded bool
	cachedInspLines   []string

	ShowDecoded bool
	FocusPane   PaneID
	Paths      []PathResult
	PathHeader string

	StatusMsg string
	Modal     *ModalState
	Quit      bool
}

var sparkBlocks = []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

func sanitizeOneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

func clipRunes(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	s = sanitizeOneLine(s)
	r := []rune(s)
	if len(r) <= maxW {
		return s
	}
	if maxW <= 3 {
		return string(r[:maxW])
	}
	return string(r[:maxW-3]) + "..."
}

func padRunes(s string, width int) string {
	if width <= 0 {
		return ""
	}
	c := clipRunes(s, width)
	n := len([]rune(c))
	if n >= width {
		return c
	}
	return c + strings.Repeat(" ", width-n)
}

// visibleRuneLen counts printed runes ignoring ANSI CSI escape sequences.
func visibleRuneLen(s string) int {
	n := 0
	inEsc := false
	for _, r := range s {
		if inEsc {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
				inEsc = false
			}
			continue
		}
		if r == '\x1b' {
			inEsc = true
			continue
		}
		n++
	}
	return n
}

// clipVisible truncates a string with ANSI codes to at most maxW printed runes.
func clipVisible(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	if visibleRuneLen(s) <= maxW {
		return s
	}
	var out strings.Builder
	vis := 0
	inEsc := false
	hadAnsi := false
	for _, r := range s {
		if inEsc {
			out.WriteRune(r)
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
				inEsc = false
			}
			continue
		}
		if r == '\x1b' {
			inEsc = true
			hadAnsi = true
			out.WriteRune(r)
			continue
		}
		if vis >= maxW {
			break
		}
		out.WriteRune(r)
		vis++
	}
	if hadAnsi {
		out.WriteString(ansiReset)
	}
	return out.String()
}

// padVisible clips or right-pads an ANSI-styled line to exact printed width.
func padVisible(s string, width int) string {
	if width <= 0 {
		return ""
	}
	v := visibleRuneLen(s)
	if v > width {
		s = clipVisible(s, width)
		v = visibleRuneLen(s)
	}
	if v < width {
		return s + strings.Repeat(" ", width-v)
	}
	return s
}

func formatCount(n int) string {
	if n < 1000 {
		return fmt.Sprintf("%d", n)
	}
	s := fmt.Sprintf("%d", n)
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func renderSparkline(bins []int, width int) string {
	if width <= 0 {
		return ""
	}
	if len(bins) == 0 {
		return ansiMuted + strings.Repeat("▁", width) + ansiReset
	}
	maxVal := 0
	for _, v := range bins {
		if v > maxVal {
			maxVal = v
		}
	}
	var b strings.Builder
	b.WriteString(ansiAccent)
	for i := 0; i < width; i++ {
		srcIdx := i * len(bins) / width
		v := bins[srcIdx]
		if maxVal == 0 || v <= 0 {
			b.WriteString(ansiBorder)
			b.WriteRune('▁')
			b.WriteString(ansiAccent)
			continue
		}
		lvl := v * (len(sparkBlocks) - 1) / maxVal
		if lvl < 1 {
			lvl = 1
		}
		if lvl >= len(sparkBlocks) {
			lvl = len(sparkBlocks) - 1
		}
		b.WriteRune(sparkBlocks[lvl])
	}
	b.WriteString(ansiReset)
	return b.String()
}

// renderBox builds a rounded Unicode panel with exact width w and height h.
func renderBox(title, rightTitle string, body []string, w, h int, focused bool, accent string) []string {
	if w < 4 {
		w = 4
	}
	if h < 2 {
		h = 2
	}
	if accent == "" {
		accent = ansiAccent
	}
	bCol := ansiBorder
	tCol := ansiWhite
	if focused {
		bCol = accent
		tCol = ansiBold + accent
	}
	innerW := w - 2

	topLeft := bCol + "╭─" + ansiReset
	topTitle := ""
	tLen := 0
	if title != "" {
		tPlain := clipRunes(" "+title+" ", maxInt(1, innerW-2))
		tLen = len([]rune(tPlain))
		topTitle = tCol + tPlain + ansiReset
	}
	rPlain := ""
	rLen := 0
	if rightTitle != "" && innerW-tLen-4 > 4 {
		rPlain = clipRunes(" "+rightTitle+" ", innerW-tLen-4)
		rLen = len([]rune(rPlain))
	}
	dashCount := innerW - 1 - tLen - rLen
	if dashCount < 0 {
		dashCount = 0
	}
	topRight := ""
	if rLen > 0 {
		topRight = ansiMuted + rPlain + ansiReset
	}
	top := topLeft + topTitle + bCol + strings.Repeat("─", dashCount) + ansiReset + topRight + bCol + "╮" + ansiReset

	lines := make([]string, h)
	lines[0] = top
	bodyRows := h - 2
	for r := 0; r < bodyRows; r++ {
		content := ""
		if r < len(body) {
			content = body[r]
		}
		lines[r+1] = bCol + "│" + ansiReset + padVisible(content, innerW) + bCol + "│" + ansiReset
	}
	lines[h-1] = bCol + "╰" + strings.Repeat("─", innerW) + "╯" + ansiReset
	return lines
}

func joinHorizontal(left, right []string, leftW, rightW int, gap string) []string {
	h := maxInt(len(left), len(right))
	out := make([]string, h)
	emptyL := strings.Repeat(" ", leftW)
	emptyR := strings.Repeat(" ", rightW)
	for i := 0; i < h; i++ {
		l := emptyL
		if i < len(left) {
			l = left[i]
		}
		r := emptyR
		if i < len(right) {
			r = right[i]
		}
		out[i] = l + gap + r
	}
	return out
}

func typeBadge(nodeType string) (string, string) {
	switch strings.ToLower(nodeType) {
	case "host":
		return "HOST", ansiCyan
	case "ip":
		return " IP ", ansiBlue
	case "cred":
		return "CRED", ansiRed
	case "user":
		return "USER", ansiMagenta
	case "artifact":
		return "ARTF", ansiYellow
	case "domain":
		return "DOMN", ansiGreen
	case "process":
		return "PROC", ansiWhite
	default:
		u := strings.ToUpper(nodeType)
		if len(u) > 4 {
			u = u[:4]
		}
		for len(u) < 4 {
			u += " "
		}
		return u, ansiWhite
	}
}

func sevBadge(sev string) (string, string) {
	switch strings.ToLower(sev) {
	case "critical":
		return "CRIT", ansiBold + ansiRed
	case "high":
		return "HIGH", ansiOrange
	case "medium":
		return "MED ", ansiYellow
	case "low":
		return "LOW ", ansiBlue
	default:
		return "INFO", ansiMuted
	}
}

func sevColor(sev string) string {
	_, c := sevBadge(sev)
	return c
}

func stageColor(stage string) string {
	switch strings.ToLower(stage) {
	case "target":
		return ansiBold + ansiRed
	case "trace":
		return ansiAccent
	case "entity":
		return ansiMagenta
	default:
		return ansiMuted
	}
}

func shortTS(ts string) string {
	s := strings.TrimSpace(ts)
	if s == "" {
		return "undated"
	}
	if len(s) > 19 {
		return s[:19]
	}
	return s
}

func buildGraphRows(detail *NodeDetail) []GraphRow {
	if detail == nil {
		return nil
	}
	rows := make([]GraphRow, 0, len(detail.InboundEdges)+len(detail.OutboundEdges))
	for _, e := range detail.InboundEdges {
		rows = append(rows, GraphRow{Edge: e, Outward: false})
	}
	for _, e := range detail.OutboundEdges {
		rows = append(rows, GraphRow{Edge: e, Outward: true})
	}
	return rows
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func wrapRunes(s string, maxW, maxLines int) []string {
	if maxW <= 0 || maxLines <= 0 {
		return nil
	}
	clean := sanitizeOneLine(s)
	r := []rune(clean)
	if len(r) == 0 {
		return nil
	}
	var out []string
	for i := 0; i < len(r) && len(out) < maxLines; i += maxW {
		end := i + maxW
		if end > len(r) {
			end = len(r)
		}
		chunk := string(r[i:end])
		if len(out) == maxLines-1 && end < len(r) && maxW > 3 {
			chunk = string(r[i:i+maxW-3]) + "..."
		}
		out = append(out, chunk)
	}
	return out
}

func (a *AppState) buildInspectorLines(width int) []string {
	if a.cachedInspLines != nil &&
		a.cachedInspDetail == a.Detail &&
		a.cachedInspTab == a.InspectorTab &&
		a.cachedInspWidth == width &&
		a.cachedInspDecoded == a.ShowDecoded &&
		(a.InspectorTab != TabPaths || (!a.LoadingPaths && a.cachedInspPaths == len(a.Paths) && a.cachedInspPathH == a.PathHeader)) {
		return a.cachedInspLines
	}
	var out []string
	if a.InspectorTab == TabPaths && a.LoadingPaths {
		return []string{ansiAccent + "Searching attack paths..." + ansiReset}
	}
	if a.Detail == nil {
		if a.LoadingList {
			return []string{ansiMuted + "Loading case graph..." + ansiReset}
		}
		return []string{ansiMuted + "No node selected. Press 'a' to add a node or ingest logs with --db." + ansiReset}
	}
	n := a.Detail.Node
	switch a.InspectorTab {
	case TabEvents:
		if len(a.Detail.Events) == 0 {
			out = append(out, ansiMuted+"No events linked to this node yet. Press 'v' to add one."+ansiReset)
			break
		}
		for _, ev := range a.Detail.Events {
			ts := emptyDash(shortTS(ev.TS))
			tag := ""
			if ev.Manual == 1 {
				tag = " [M]"
			}
			hdr := fmt.Sprintf("[%s] (%s)%s %s:%d", ts, ev.Role, tag, ev.Source, ev.LineNo)
			out = append(out, ansiCyan+clipRunes(hdr, width)+ansiReset)
			out = append(out, "  "+clipRunes(ev.Text, maxInt(10, width-2)))
			if ev.DecodedText != "" {
				if a.ShowDecoded {
					wLines := wrapRunes(ev.DecodedText, maxInt(10, width-8), 3)
					for wi, wl := range wLines {
						pfx := "  [B64] "
						if wi > 0 {
							pfx = "        "
						}
						out = append(out, ansiGreen+ansiBold+pfx+ansiReset+ansiGreen+wl+ansiReset)
					}
				} else {
					out = append(out, ansiMuted+"  [B64 payload hidden — press B to show]"+ansiReset)
				}
			}
			if ev.Notes != "" {
				out = append(out, ansiMagenta+"  NOTE: "+clipRunes(ev.Notes, maxInt(10, width-8))+ansiReset)
			}
		}
		if a.Detail.TotalEvents > len(a.Detail.Events) {
			out = append(out, ansiMuted+fmt.Sprintf("  (showing %d of %d linked events)", len(a.Detail.Events), a.Detail.TotalEvents)+ansiReset)
		}
	case TabTraces:
		if len(a.Detail.Traces) == 0 {
			out = append(out, ansiMuted+"No traces linked to this node yet. Press 't' to add it to a trace."+ansiReset)
			break
		}
		for _, tr := range a.Detail.Traces {
			mTag := ""
			if tr.Manual == 1 {
				mTag = " [M]"
			}
			hdr := fmt.Sprintf("[%s] %s (%s | %s)%s", tr.TraceID, tr.Title, tr.Kind, strings.ToUpper(tr.Severity), mTag)
			out = append(out, sevColor(tr.Severity)+clipRunes(hdr, width)+ansiReset)
			if tr.Description != "" {
				out = append(out, ansiMuted+"  "+clipRunes(tr.Description, maxInt(10, width-2))+ansiReset)
			}
			for _, st := range tr.Steps {
				ts := shortTS(st.EventTS)
				line := fmt.Sprintf("  %d. [%s] %s — %s", st.StepIndex, st.Stage, ts, st.Summary)
				out = append(out, clipRunes(line, width))
				if st.EventText != "" && st.EventText != st.Summary {
					out = append(out, ansiMuted+"     "+clipRunes(st.EventText, maxInt(10, width-5))+ansiReset)
				}
				if st.EventDecoded != "" {
					if a.ShowDecoded {
						wLines := wrapRunes(st.EventDecoded, maxInt(10, width-11), 3)
						for wi, wl := range wLines {
							pfx := "     [B64] "
							if wi > 0 {
								pfx = "           "
							}
							out = append(out, ansiGreen+ansiBold+pfx+ansiReset+ansiGreen+wl+ansiReset)
						}
					} else {
						out = append(out, ansiMuted+"     [B64 payload available — press B to show]"+ansiReset)
					}
				}
			}
			out = append(out, "")
		}
	case TabPaths:
		if a.PathHeader != "" {
			out = append(out, ansiBold+clipRunes(a.PathHeader, width)+ansiReset)
		}
		if len(a.Paths) == 0 {
			out = append(out, ansiMuted+"No computed paths yet. Press 'p' to find attack paths from the focused node."+ansiReset)
			break
		}
		for i, p := range a.Paths {
			mode := "directed"
			if p.Chronological {
				mode = "chronological"
			}
			out = append(out, ansiGreen+fmt.Sprintf("Path #%d (%d hops, %s): %s -> %s", i+1, p.Hops, mode, p.Src, p.Dst)+ansiReset)
			for _, e := range p.Edges {
				ts := ""
				if e.TS != "" {
					ts = "[" + shortTS(e.TS) + "] "
				}
				line := fmt.Sprintf("  %s%s:%s --[%s]--> %s:%s", ts, e.SrcType, e.SrcLabel, e.RelType, e.DstType, e.DstLabel)
				out = append(out, clipRunes(line, width))
			}
			out = append(out, "")
		}
	case TabInfo:
		out = append(out, ansiCyan+"ID       : "+ansiReset+fmt.Sprintf("%d (%s)", n.ID, n.NodeKey))
		out = append(out, ansiCyan+"Type     : "+ansiReset+n.NodeType)
		out = append(out, ansiCyan+"Label    : "+ansiReset+n.Label)
		out = append(out, ansiCyan+"Severity : "+ansiReset+sevColor(n.Severity)+strings.ToUpper(n.Severity)+ansiReset)
		manualStr := "auto"
		if n.Manual == 1 {
			manualStr = "manual"
		}
		out = append(out, ansiCyan+"Origin   : "+ansiReset+manualStr)
		out = append(out, ansiCyan+"Seen     : "+ansiReset+fmt.Sprintf("%s  ..  %s", emptyDash(n.FirstSeen), emptyDash(n.LastSeen)))
		evCntStr := fmt.Sprintf("%d", len(a.Detail.Events))
		if a.Detail.TotalEvents > len(a.Detail.Events) {
			evCntStr = fmt.Sprintf("%d/%d", len(a.Detail.Events), a.Detail.TotalEvents)
		}
		out = append(out, ansiCyan+"Counts   : "+ansiReset+fmt.Sprintf("in=%d out=%d events=%s traces=%d", len(a.Detail.InboundEdges), len(a.Detail.OutboundEdges), evCntStr, len(a.Detail.Traces)))
		out = append(out, ansiCyan+"Notes    :"+ansiReset)
		if n.Notes == "" {
			out = append(out, ansiMuted+"  (none — press 'n' to edit)"+ansiReset)
		} else {
			for _, ln := range strings.Split(n.Notes, "\n") {
				out = append(out, "  "+clipRunes(ln, maxInt(10, width-2)))
			}
		}
	}
	a.cachedInspDetail = a.Detail
	a.cachedInspTab = a.InspectorTab
	a.cachedInspWidth = width
	a.cachedInspPaths = len(a.Paths)
	a.cachedInspPathH = a.PathHeader
	a.cachedInspDecoded = a.ShowDecoded
	a.cachedInspLines = out
	return out
}

func renderTopHeader(a *AppState, w int) string {
	dbName := filepath.Base(a.DBPath)
	p1 := " [1] Events & Trace "
	p2 := " [2] Graph Explorer "
	var pills strings.Builder
	if a.ActiveView == ViewEvents {
		pills.WriteString(ansiBgPillOn + p1 + ansiBgHdr + " " + ansiMuted + p2 + ansiBgHdr)
	} else {
		pills.WriteString(ansiMuted + p1 + ansiBgHdr + " " + ansiBgPillOn + p2 + ansiBgHdr)
	}
	left := ansiBgHdr + ansiBold + ansiAccent + " ◆ MOTLHALA CASE GRAPH " + ansiReset + ansiBgHdr + ansiMuted + "│ " + ansiWhite + dbName + ansiBgHdr + "  " + pills.String()
	right := ""
	if a.Summary.TimeStart != "" && w >= 96 {
		right = ansiMuted + shortTS(a.Summary.TimeStart) + " → " + shortTS(a.Summary.TimeEnd) + " "
	}
	space := w - visibleRuneLen(left) - visibleRuneLen(right)
	if space < 0 {
		return padVisible(left, w) + ansiReset
	}
	return left + strings.Repeat(" ", space) + right + ansiReset
}

func renderKPIRow(a *AppState, w int) []string {
	if w < 84 {
		cW := w / 2
		rW := w - cW
		c1 := renderBox("Events", "", []string{
			fmt.Sprintf(" %s%s%s total  %s|%s  %d hosts", ansiBold+ansiCyan, formatCount(a.Summary.Events), ansiReset, ansiBorder, ansiReset, a.Summary.HostsCount),
		}, cW, 3, false, ansiCyan)
		crit := a.Summary.SevCounts["critical"]
		high := a.Summary.SevCounts["high"]
		c2 := renderBox("Findings", "", []string{
			fmt.Sprintf(" %s%s%s  %s%dC%s %s%dH%s  %s%d traces%s", ansiBold+ansiOrange, formatCount(a.Summary.Findings), ansiReset, ansiRed, crit, ansiReset, ansiOrange, high, ansiReset, ansiGreen, a.Summary.Traces, ansiReset),
		}, rW, 3, false, ansiOrange)
		return joinHorizontal(c1, c2, cW, rW, "")
	}

	c1W := w * 22 / 100
	c2W := w * 24 / 100
	c3W := w * 24 / 100
	c4W := w - c1W - c2W - c3W

	c1 := renderBox("Events", "", []string{
		fmt.Sprintf(" %s%s%s  %s|%s  %s%d hosts%s", ansiBold+ansiCyan, formatCount(a.Summary.Events), ansiReset, ansiBorder, ansiReset, ansiMuted, a.Summary.HostsCount, ansiReset),
	}, c1W, 3, false, ansiCyan)

	crit := a.Summary.SevCounts["critical"]
	high := a.Summary.SevCounts["high"]
	med := a.Summary.SevCounts["medium"]
	c2 := renderBox("Findings", "", []string{
		fmt.Sprintf(" %s%s%s  %s%dC%s %s%dH%s %s%dM%s", ansiBold+ansiOrange, formatCount(a.Summary.Findings), ansiReset, ansiRed, crit, ansiReset, ansiOrange, high, ansiReset, ansiYellow, med, ansiReset),
	}, c2W, 3, false, ansiOrange)

	c3 := renderBox("Case Graph", "", []string{
		fmt.Sprintf(" %s%dN%s  %s%dE%s  %s%dT%s", ansiCyan, a.Summary.Nodes, ansiReset, ansiGreen, a.Summary.Edges, ansiReset, ansiMagenta, a.Summary.Traces, ansiReset),
	}, c3W, 3, false, ansiGreen)

	sparkW := maxInt(8, c4W-4)
	c4 := renderBox("Activity Timeline", "", []string{
		" " + renderSparkline(a.Summary.Sparkline, sparkW),
	}, c4W, 3, false, ansiAccent)

	row := joinHorizontal(c1, c2, c1W, c2W, "")
	row = joinHorizontal(row, c3, c1W+c2W, c3W, "")
	row = joinHorizontal(row, c4, c1W+c2W+c3W, c4W, "")
	return row
}

func renderEventsView(a *AppState, w, bodyH int) []string {
	evH := maxInt(7, bodyH*50/100)
	luH := bodyH - evH
	if luH < 6 {
		luH = 6
		evH = maxInt(5, bodyH-luH)
	}
	innerW := maxInt(20, w-2)

	// --- Top Panel: Events Table ---
	evTitle := fmt.Sprintf("Events (%d)", len(a.Events))
	if a.TotalEventsMatched > len(a.Events) {
		evTitle = fmt.Sprintf("Events (%d/%d)", len(a.Events), a.TotalEventsMatched)
	}
	if a.LoadingEvents {
		evTitle = "Loading events..."
	}
	var tags []string
	if a.FindingsOnly {
		tags = append(tags, "FINDINGS")
	}
	if a.EventQuery != "" {
		tags = append(tags, "/"+a.EventQuery)
	}
	if len(a.PinnedEvents) > 0 {
		tags = append(tags, fmt.Sprintf("PIN:%d", len(a.PinnedEvents)))
	}
	evRight := strings.Join(tags, " ")

	colHdr := fmt.Sprintf("   %-19s  %-12s  %-4s  %-18s  %s", "TIME", "HOST", "SEV", "RULE / SOURCE", "EVENT")
	evBody := make([]string, 0, evH-2)
	evBody = append(evBody, ansiBold+ansiBlue+padRunes(colHdr, innerW)+ansiReset)

	listVis := maxInt(1, evH-3)
	if len(a.Events) == 0 {
		msg := " No events found. Adjust search (/) or toggle findings (f)."
		if a.LoadingEvents {
			msg = " Loading events from SQLite..."
		}
		evBody = append(evBody, ansiMuted+msg+ansiReset)
	} else {
		if a.SelectedEventIdx < a.EventScroll {
			a.EventScroll = a.SelectedEventIdx
		}
		if a.SelectedEventIdx >= a.EventScroll+listVis {
			a.EventScroll = a.SelectedEventIdx - listVis + 1
		}
		if a.EventScroll < 0 {
			a.EventScroll = 0
		}
		cmdW := maxInt(12, innerW-63)
		for r := 0; r < listVis; r++ {
			idx := a.EventScroll + r
			if idx >= len(a.Events) {
				break
			}
			ev := a.Events[idx]
			pinMark := " "
			if a.PinnedEvents[ev.ID] {
				pinMark = "✓"
			}
			selMark := " "
			if idx == a.SelectedEventIdx {
				selMark = "▸"
			}
			badge, bCol := sevBadge(ev.Severity)
			ruleOrSrc := ev.RuleName
			if ruleOrSrc == "" {
				ruleOrSrc = ev.Source
			}
			if ev.DecodedText != "" {
				ruleOrSrc = "[B64] " + ruleOrSrc
			}
			hostS := padRunes(emptyDash(ev.Host), 12)
			tsS := padRunes(shortTS(ev.TS), 19)
			rsS := padRunes(ruleOrSrc, 18)
			txtS := clipRunes(ev.Text, cmdW)
			if idx == a.SelectedEventIdx {
				bg := ansiBgSel
				if a.FocusPane != PaneEventList {
					bg = ansiBgSelDim
				}
				line := fmt.Sprintf("%s%s %s  %s  %s  %s  %s", selMark, pinMark, tsS, hostS, badge, rsS, txtS)
				evBody = append(evBody, bg+padRunes(line, innerW)+ansiReset)
			} else {
				pinCol := ansiGreen
				if pinMark == " " {
					pinCol = ansiMuted
				}
				evBody = append(evBody, fmt.Sprintf(" %s%s%s %s%s%s  %s  %s%s%s  %s%s%s  %s",
					pinCol, pinMark, ansiReset,
					ansiCyan, tsS, ansiReset,
					hostS,
					bCol, badge, ansiReset,
					ansiMuted, rsS, ansiReset,
					txtS,
				))
			}
		}
	}
	evBox := renderBox(evTitle, evRight, evBody, w, evH, a.FocusPane == PaneEventList, ansiAccent)

	// --- Bottom Panel: Lead-Up Trace ---
	luTitle := "Lead-Up Trace"
	luRight := "Enter:jump  b:back  Space:pin  x:extract"
	if a.LoadingLeadupID != 0 {
		luTitle = fmt.Sprintf("Loading trace for event #%d...", a.LoadingLeadupID)
	} else if a.Leadup != nil {
		luTitle = fmt.Sprintf("Lead-Up Trace → Event #%d (%d step(s))", a.Leadup.Target.ID, len(a.Leadup.Steps))
		if len(a.Leadup.LinkedNodes) > 0 {
			var nLbls []string
			for i, ln := range a.Leadup.LinkedNodes {
				if i >= 3 {
					break
				}
				nLbls = append(nLbls, ln.NodeType+":"+ln.Label)
			}
			luRight = strings.Join(nLbls, " · ")
		}
	}

	luBody := make([]string, 0, luH-2)
	if a.LoadingLeadupID != 0 && a.Leadup == nil {
		luBody = append(luBody, ansiAccent+" Tracing prior events (TRACE > ENTITY > HOST)..."+ansiReset)
	} else if a.Leadup == nil || len(a.Leadup.Steps) == 0 {
		luBody = append(luBody, ansiMuted+" Select an event above to see the chronological trace leading up to it."+ansiReset)
	} else {
		// Build display lines (step rows + subtle connector arrows between steps)
		type luLine struct {
			stepIdx int // -1 for arrow connector
			text    string
		}
		var disp []luLine
		cmdW := maxInt(12, innerW-48)
		for i, st := range a.Leadup.Steps {
			reasonTag := st.Reason
			if st.IsTarget {
				reasonTag = "★ TARGET"
			} else if st.DecodedText != "" {
				reasonTag = "[B64] " + reasonTag
			}
			tagS := padRunes(reasonTag, 18)
			tsS := padRunes(shortTS(st.TS), 19)
			pinMark := " "
			if a.PinnedEvents[st.EventID] {
				pinMark = "✓"
			}
			hostLbl := ""
			if st.Host != "" {
				hostLbl = st.Host + " | "
			}
			txtS := clipRunes(hostLbl+st.Text, cmdW)
			isSel := i == a.LeadupSelIdx
			if isSel {
				bg := ansiBgSel
				if a.FocusPane != PaneLeadup {
					bg = ansiBgSelDim
				}
				if st.IsTarget && a.FocusPane != PaneLeadup {
					bg = ansiBgTarget
				}
				raw := fmt.Sprintf("▸%s #%02d %s  %s  %s", pinMark, st.StepIndex, tagS, tsS, txtS)
				disp = append(disp, luLine{stepIdx: i, text: bg + padRunes(raw, innerW) + ansiReset})
			} else if st.IsTarget {
				disp = append(disp, luLine{stepIdx: i, text: ansiBgTarget + padRunes(fmt.Sprintf(" %s #%02d %s  %s  %s", pinMark, st.StepIndex, tagS, tsS, txtS), innerW) + ansiReset})
			} else {
				sCol := stageColor(st.Stage)
				pCol := ansiGreen
				if pinMark == " " {
					pCol = ansiMuted
				}
				disp = append(disp, luLine{stepIdx: i, text: fmt.Sprintf(" %s%s%s %s#%02d %s%s  %s%s%s  %s",
					pCol, pinMark, ansiReset,
					sCol, st.StepIndex, tagS, ansiReset,
					ansiCyan, tsS, ansiReset,
					txtS,
				)})
			}
			if st.DecodedText != "" && a.ShowDecoded {
				decW := maxInt(12, innerW-13)
				decLine := ansiGreen + "       ↳ [B64] " + clipRunes(st.DecodedText, decW) + ansiReset
				disp = append(disp, luLine{stepIdx: -1, text: decLine})
			}
			if i < len(a.Leadup.Steps)-1 {
				disp = append(disp, luLine{stepIdx: -1, text: ansiBorder + "      ↓" + ansiReset})
			}
		}

		// Keep selected step row visible inside viewport
		selDisp := 0
		for di, dl := range disp {
			if dl.stepIdx == a.LeadupSelIdx {
				selDisp = di
				break
			}
		}
		luVis := maxInt(1, luH-2)
		if selDisp < a.LeadupScroll {
			a.LeadupScroll = selDisp
		}
		if selDisp >= a.LeadupScroll+luVis {
			a.LeadupScroll = selDisp - luVis + 1
		}
		if a.LeadupScroll < 0 {
			a.LeadupScroll = 0
		}
		for r := 0; r < luVis && a.LeadupScroll+r < len(disp); r++ {
			luBody = append(luBody, disp[a.LeadupScroll+r].text)
		}
	}
	luBox := renderBox(luTitle, luRight, luBody, w, luH, a.FocusPane == PaneLeadup, ansiAccent)
	return append(evBox, luBox...)
}

func renderGraphView(a *AppState, w, bodyH int) []string {
	leftW := maxInt(26, minInt(40, w*30/100))
	rightW := w - leftW
	graphH := maxInt(6, bodyH*46/100)
	inspH := bodyH - graphH

	// Left: Nodes box
	leftTitle := fmt.Sprintf("Nodes (%d)", len(a.Nodes))
	if a.LoadingList {
		leftTitle = "Loading nodes..."
	} else if a.TypeFilter == "" && a.QueryFilter == "" && a.Summary.Nodes > len(a.Nodes) {
		leftTitle = fmt.Sprintf("Nodes (%d/%d)", len(a.Nodes), a.Summary.Nodes)
	}
	leftRight := "c:type / find"
	if a.TypeFilter != "" {
		leftRight = strings.ToUpper(a.TypeFilter)
	}
	listVis := maxInt(1, bodyH-2)
	if a.SelectedNodeIdx < a.NodeScroll {
		a.NodeScroll = a.SelectedNodeIdx
	}
	if a.SelectedNodeIdx >= a.NodeScroll+listVis {
		a.NodeScroll = a.SelectedNodeIdx - listVis + 1
	}
	if a.NodeScroll < 0 {
		a.NodeScroll = 0
	}
	leftInnerW := maxInt(8, leftW-2)
	leftBody := make([]string, 0, listVis)
	for r := 0; r < listVis; r++ {
		idx := a.NodeScroll + r
		if idx >= len(a.Nodes) {
			break
		}
		n := a.Nodes[idx]
		badge, bCol := typeBadge(n.NodeType)
		mFlag := ""
		if n.Manual == 1 {
			mFlag = "*"
		}
		rawLabel := fmt.Sprintf("%s%s (%d/%d e:%d)", n.Label, mFlag, n.InDegree, n.OutDegree, n.EventCount)
		labelRoom := maxInt(4, leftInnerW-7)
		clipped := padRunes(rawLabel, labelRoom)
		if idx == a.SelectedNodeIdx {
			bg := ansiBgSel
			if a.FocusPane != PaneNodes {
				bg = ansiBgSelDim
			}
			leftBody = append(leftBody, bg+"["+badge+"] "+clipped+ansiReset)
		} else {
			leftBody = append(leftBody, bCol+"["+badge+"]"+ansiReset+" "+sevColor(n.Severity)+clipped+ansiReset)
		}
	}
	leftBox := renderBox(leftTitle, leftRight, leftBody, leftW, bodyH, a.FocusPane == PaneNodes, ansiAccent)

	// Top-right: Graph Neighborhood box
	gTitle := "Graph Neighborhood"
	gRight := "Enter:pivot  b:back"
	if a.LoadingNodeID != 0 && (a.Detail == nil || a.Detail.Node.ID != a.LoadingNodeID) {
		lbl := ""
		if a.SelectedNodeIdx >= 0 && a.SelectedNodeIdx < len(a.Nodes) && a.Nodes[a.SelectedNodeIdx].ID == a.LoadingNodeID {
			lbl = " " + a.Nodes[a.SelectedNodeIdx].Label
		}
		gTitle = fmt.Sprintf("Loading node detail%s...", lbl)
	} else if a.Detail != nil {
		b, _ := typeBadge(a.Detail.Node.NodeType)
		inS := fmt.Sprintf("%d", len(a.Detail.InboundEdges))
		if a.Detail.TotalInbound > len(a.Detail.InboundEdges) {
			inS = fmt.Sprintf("%d/%d", len(a.Detail.InboundEdges), a.Detail.TotalInbound)
		}
		outS := fmt.Sprintf("%d", len(a.Detail.OutboundEdges))
		if a.Detail.TotalOutbound > len(a.Detail.OutboundEdges) {
			outS = fmt.Sprintf("%d/%d", len(a.Detail.OutboundEdges), a.Detail.TotalOutbound)
		}
		gTitle = fmt.Sprintf("Focus: [%s] %s", b, a.Detail.Node.Label)
		gRight = fmt.Sprintf("in:%s out:%s", inS, outS)
	}
	gInnerW := maxInt(8, rightW-2)
	gVis := maxInt(1, graphH-2)
	gBody := make([]string, 0, gVis)
	if len(a.GraphRows) == 0 {
		if a.Detail == nil {
			gBody = append(gBody, ansiMuted+" (no node selected)"+ansiReset)
		} else {
			gBody = append(gBody, ansiMuted+" (isolated node — press 'e' to connect an edge)"+ansiReset)
		}
	} else {
		if a.GraphSelIdx < a.GraphScroll {
			a.GraphScroll = a.GraphSelIdx
		}
		if a.GraphSelIdx >= a.GraphScroll+gVis {
			a.GraphScroll = a.GraphSelIdx - gVis + 1
		}
		if a.GraphScroll < 0 {
			a.GraphScroll = 0
		}
		for r := 0; r < gVis; r++ {
			idx := a.GraphScroll + r
			if idx >= len(a.GraphRows) {
				break
			}
			gr := a.GraphRows[idx]
			e := gr.Edge
			mTag := ""
			if e.Manual == 1 {
				mTag = " [M]"
			}
			trTag := ""
			if e.TraceCode != "" {
				trTag = " (" + e.TraceCode + ")"
			}
			var txt string
			if gr.Outward {
				txt = fmt.Sprintf(" --[%s]--> [%s] %s%s%s", e.RelType, strings.ToUpper(e.DstType), e.DstLabel, trTag, mTag)
			} else {
				txt = fmt.Sprintf(" <--[%s]-- [%s] %s%s%s", e.RelType, strings.ToUpper(e.SrcType), e.SrcLabel, trTag, mTag)
			}
			if e.TS != "" {
				txt += "  @" + shortTS(e.TS)
			}
			if idx == a.GraphSelIdx {
				bg := ansiBgSel
				if a.FocusPane != PaneGraph {
					bg = ansiBgSelDim
				}
				gBody = append(gBody, bg+padRunes(txt, gInnerW)+ansiReset)
			} else {
				col := ansiGreen
				if !gr.Outward {
					col = ansiMagenta
				}
				gBody = append(gBody, col+padRunes(txt, gInnerW)+ansiReset)
			}
		}
	}
	graphBox := renderBox(gTitle, gRight, gBody, rightW, graphH, a.FocusPane == PaneGraph, ansiAccent)

	// Bottom-right: Inspector box
	iInnerW := maxInt(8, rightW-2)
	tabs := []struct {
		id   InspectorTab
		name string
	}{
		{TabEvents, "E:Events"},
		{TabTraces, "T:Traces"},
		{TabPaths, "P:Paths"},
		{TabInfo, "I:Info"},
	}
	var tabParts []string
	for _, tb := range tabs {
		if tb.id == a.InspectorTab {
			tabParts = append(tabParts, "["+tb.name+"]")
		} else {
			tabParts = append(tabParts, tb.name)
		}
	}
	iTitle := strings.Join(tabParts, "  ")
	body := a.buildInspectorLines(iInnerW)
	iVis := maxInt(1, inspH-2)
	maxScroll := maxInt(0, len(body)-iVis)
	if a.InspScroll > maxScroll {
		a.InspScroll = maxScroll
	}
	if a.InspScroll < 0 {
		a.InspScroll = 0
	}
	iBody := make([]string, 0, iVis)
	for r := 0; r < iVis; r++ {
		idx := a.InspScroll + r
		if idx >= len(body) {
			break
		}
		iBody = append(iBody, body[idx])
	}
	b64Right := "B:b64 OFF"
	if a.ShowDecoded {
		b64Right = "B:b64 ON"
	}
	inspBox := renderBox(iTitle, b64Right, iBody, rightW, inspH, a.FocusPane == PaneInspector, ansiAccent)
	rightCol := append(graphBox, inspBox...)
	return joinHorizontal(leftBox, rightCol, leftW, rightW, "")
}

func RenderScreen(a *AppState, w, h int) string {
	if w < 56 || h < 14 {
		return "\x1b[H\x1b[2JTerminal too small (need >= 56x14). Press q to quit."
	}
	var sb strings.Builder
	sb.WriteString("\x1b[H")
	sb.WriteString(renderTopHeader(a, w) + "\r\n")

	usedTop := 1
	if h >= 18 {
		kpis := renderKPIRow(a, w)
		for _, ln := range kpis {
			sb.WriteString(ln + "\r\n")
		}
		usedTop += len(kpis)
	}

	bodyH := maxInt(6, h-usedTop-1)
	var body []string
	if a.ActiveView == ViewEvents {
		body = renderEventsView(a, w, bodyH)
	} else {
		body = renderGraphView(a, w, bodyH)
	}
	for _, ln := range body {
		sb.WriteString(ln + "\x1b[K\r\n")
	}

	foot := a.StatusMsg
	if foot == "" {
		if a.ActiveView == ViewEvents {
			foot = " [1]Events [2]Graph │ Tab:pane  Enter:trace/jump  b:back  Space:pin  B:b64  f:findings  /:search  x:extract  ?:help  q:quit "
		} else {
			foot = " [1]Events [2]Graph │ Tab:pane  Enter:pivot  b:back  c:type  B:b64  a/e/v/t/p/n/d  x:extract  /:find  ?:help  q:quit "
		}
	}
	sb.WriteString(ansiBgFoot + padRunes(foot, w) + ansiReset)

	if a.Modal != nil {
		renderModal(&sb, a.Modal, w, h)
	}
	return sb.String()
}

func renderModal(sb *strings.Builder, m *ModalState, w, h int) {
	boxW := minInt(w-6, 72)
	if boxW < 40 {
		boxW = 40
	}
	var content []string
	if m.Kind == ModalHelp {
		content = []string{
			ansiBold + ansiAccent + "Views & Navigation:" + ansiReset,
			"  1 / 2          Switch view ([1] Events & Trace / [2] Graph Explorer)",
			"  Tab/Shift+Tab  Cycle panes in current view (also h/l, Left/Right)",
			"  Up/Down, j/k   Move selection or scroll",
			"  PgUp/PgDn      Jump 10 rows (also Ctrl+U / Ctrl+D)",
			"  Home/End, g/G  Jump to top / bottom",
			"  Enter          Events: jump to lead-up event | Graph: pivot to neighbor",
			"  b              Navigate back in jump/pivot history",
			"",
			ansiBold + ansiAccent + "Events, Tracing & Extraction:" + ansiReset,
			"  Space          Pin / unpin focused event for batch extract",
			"  c              Events: clear pins | Graph: cycle node type filter",
			"  f              Toggle findings-only in Events view",
			"  B              Toggle decoded Base64 payload display (Traces/Events/Lead-Up)",
			"  /              Search full DB (events in [1], nodes in [2])",
			"  x              Extract (leadup / pinned / node_traces / case) to Typst/CSV",
			"",
			ansiBold + ansiAccent + "Graph Authoring ([2] Graph Explorer):" + ansiReset,
			"  a node  e edge  v event  t trace  p path  n note  d delete  r reload  q quit",
		}
	} else if m.Kind == ModalConfirmDelete {
		content = []string{m.ConfirmMsg, "", ansiMuted + "Press Enter/y to confirm, Esc/n to cancel." + ansiReset}
	} else {
		for i, f := range m.Fields {
			prefix := "  "
			valCol := ""
			if i == m.ActiveIdx {
				prefix = "▸ "
				valCol = ansiReverse
			}
			line := fmt.Sprintf("%s%-12s: %s", prefix, f.Label, f.Value)
			content = append(content, valCol+padRunes(line, boxW-4)+ansiReset)
		}
		if m.Hint != "" {
			content = append(content, "", ansiMuted+clipRunes(m.Hint, boxW-4)+ansiReset)
		}
	}

	boxH := len(content) + 4
	top := maxInt(2, (h-boxH)/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := " " + clipRunes(m.Title, boxW-6) + " "
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	writeAt(top+1, left, ansiBgBox+ansiAccent+"│"+ansiReset+ansiBgBox+strings.Repeat(" ", inner)+ansiAccent+"│"+ansiReset)
	for i, ln := range content {
		writeAt(top+2+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, boxW-4)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	writeAt(top+2+len(content), left, ansiBgBox+ansiAccent+"│"+ansiReset+ansiBgBox+strings.Repeat(" ", inner)+ansiAccent+"│"+ansiReset)
	writeAt(top+3+len(content), left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}
