package main

import (
	"fmt"
	"strings"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiReverse = "\x1b[7m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiBlue    = "\x1b[34m"
	ansiMagenta = "\x1b[35m"
	ansiCyan    = "\x1b[36m"
	ansiWhite   = "\x1b[37m"
	ansiBgSel   = "\x1b[48;5;24m\x1b[97m"
	ansiBgHdr   = "\x1b[48;5;236m\x1b[97m"
	ansiBgBox   = "\x1b[48;5;235m\x1b[97m"
)

type PaneID int

const (
	PaneNodes PaneID = iota
	PaneGraph
	PaneInspector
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
	ModalAddNode
	ModalAddEdge
	ModalAddEvent
	ModalAddTrace
	ModalPathFind
	ModalNote
	ModalExport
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
	DBPath          string
	Summary         GraphSummary
	Nodes           []Node
	SelectedNodeIdx int
	NodeScroll      int
	TypeFilter      string // "", "host", "cred_user", "artifact", "ip_domain", "other"
	QueryFilter     string

	FocusPane    PaneID
	InspectorTab InspectorTab
	Detail        *NodeDetail
	DetailCache   map[int]*NodeDetail
	LoadingNodeID int
	LoadingList   bool
	LoadingPaths  bool
	refreshSeq    int
	History       []int
	GraphRows    []GraphRow
	GraphSelIdx  int
	GraphScroll  int
	InspScroll   int

	cachedInspDetail *NodeDetail
	cachedInspTab    InspectorTab
	cachedInspWidth  int
	cachedInspPaths  int
	cachedInspPathH  string
	cachedInspLines  []string

	Paths      []PathResult
	PathHeader string

	StatusMsg string
	Modal     *ModalState
	Quit      bool
}

func clipRunes(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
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
	c := clipRunes(s, width)
	n := len([]rune(c))
	if n >= width {
		return c
	}
	return c + strings.Repeat(" ", width-n)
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

func sevColor(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return ansiBold + ansiRed
	case "high":
		return ansiRed
	case "medium":
		return ansiYellow
	default:
		return ansiCyan
	}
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

func (a *AppState) buildInspectorLines(width int) []string {
	if a.cachedInspLines != nil &&
		a.cachedInspDetail == a.Detail &&
		a.cachedInspTab == a.InspectorTab &&
		a.cachedInspWidth == width &&
		(a.InspectorTab != TabPaths || (!a.LoadingPaths && a.cachedInspPaths == len(a.Paths) && a.cachedInspPathH == a.PathHeader)) {
		return a.cachedInspLines
	}
	var out []string
	if a.InspectorTab == TabPaths && a.LoadingPaths {
		return []string{"Searching attack paths..."}
	}
	if a.Detail == nil {
		if a.LoadingList {
			return []string{"Loading case graph..."}
		}
		return []string{"No node selected. Press 'a' to add a node or ingest logs with --db."}
	}
	n := a.Detail.Node
	switch a.InspectorTab {
	case TabEvents:
		if len(a.Detail.Events) == 0 {
			out = append(out, "No events linked to this node yet. Press 'v' to add one.")
			break
		}
		for _, ev := range a.Detail.Events {
			ts := ev.TS
			if ts == "" {
				ts = "undated"
			}
			tag := ""
			if ev.Manual == 1 {
				tag = " [M]"
			}
			hdr := fmt.Sprintf("[%s] (%s)%s %s:%d", ts, ev.Role, tag, ev.Source, ev.LineNo)
			out = append(out, ansiCyan+clipRunes(hdr, width)+ansiReset)
			out = append(out, "  "+clipRunes(ev.Text, maxInt(10, width-2)))
			if ev.Notes != "" {
				out = append(out, ansiMagenta+"  NOTE: "+clipRunes(ev.Notes, maxInt(10, width-8))+ansiReset)
			}
		}
		if a.Detail.TotalEvents > len(a.Detail.Events) {
			out = append(out, ansiDim+fmt.Sprintf("  (showing %d of %d linked events)", len(a.Detail.Events), a.Detail.TotalEvents)+ansiReset)
		}
	case TabTraces:
		if len(a.Detail.Traces) == 0 {
			out = append(out, "No traces linked to this node yet. Press 't' to add it to a trace.")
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
				out = append(out, ansiDim+"  "+clipRunes(tr.Description, maxInt(10, width-2))+ansiReset)
			}
			for _, st := range tr.Steps {
				ts := st.EventTS
				if ts == "" {
					ts = "undated"
				}
				line := fmt.Sprintf("  %d. [%s] %s — %s", st.StepIndex, st.Stage, ts, st.Summary)
				out = append(out, clipRunes(line, width))
				if st.EventText != "" && st.EventText != st.Summary {
					out = append(out, ansiDim+"     "+clipRunes(st.EventText, maxInt(10, width-5))+ansiReset)
				}
			}
			out = append(out, "")
		}
	case TabPaths:
		if a.PathHeader != "" {
			out = append(out, ansiBold+clipRunes(a.PathHeader, width)+ansiReset)
		}
		if len(a.Paths) == 0 {
			out = append(out, "No computed paths yet. Press 'p' to find attack paths from the focused node.")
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
					ts = "[" + e.TS + "] "
				}
				line := fmt.Sprintf("  %s%s:%s --[%s]--> %s:%s", ts, e.SrcType, e.SrcLabel, e.RelType, e.DstType, e.DstLabel)
				out = append(out, clipRunes(line, width))
			}
			out = append(out, "")
		}
	case TabInfo:
		out = append(out, fmt.Sprintf("ID       : %d (%s)", n.ID, n.NodeKey))
		out = append(out, fmt.Sprintf("Type     : %s", n.NodeType))
		out = append(out, fmt.Sprintf("Label    : %s", n.Label))
		out = append(out, fmt.Sprintf("Severity : %s", strings.ToUpper(n.Severity)))
		manualStr := "auto"
		if n.Manual == 1 {
			manualStr = "manual"
		}
		out = append(out, fmt.Sprintf("Origin   : %s", manualStr))
		out = append(out, fmt.Sprintf("Seen     : %s  ..  %s", emptyDash(n.FirstSeen), emptyDash(n.LastSeen)))
		evCntStr := fmt.Sprintf("%d", len(a.Detail.Events))
		if a.Detail.TotalEvents > len(a.Detail.Events) {
			evCntStr = fmt.Sprintf("%d/%d", len(a.Detail.Events), a.Detail.TotalEvents)
		}
		out = append(out, fmt.Sprintf("Counts   : in=%d out=%d events=%s traces=%d", len(a.Detail.InboundEdges), len(a.Detail.OutboundEdges), evCntStr, len(a.Detail.Traces)))
		out = append(out, "Notes    :")
		if n.Notes == "" {
			out = append(out, ansiDim+"  (none — press 'n' to edit)"+ansiReset)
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
	a.cachedInspLines = out
	return out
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

func RenderScreen(a *AppState, w, h int) string {
	if w < 50 || h < 14 {
		return "\x1b[H\x1b[2JTerminal too small (need >= 50x14). Press q to quit."
	}
	var sb strings.Builder
	sb.WriteString("\x1b[H")

	// Top status banner (row 1)
	filterLbl := "ALL"
	if a.TypeFilter != "" {
		filterLbl = strings.ToUpper(a.TypeFilter)
	}
	if a.QueryFilter != "" {
		filterLbl += " /" + a.QueryFilter
	}
	topText := fmt.Sprintf(" MOTLHALA CASE GRAPH | %s | nodes:%d edges:%d events:%d traces:%d | filter:%s",
		a.DBPath, a.Summary.Nodes, a.Summary.Edges, a.Summary.Events, a.Summary.Traces, filterLbl)
	sb.WriteString(ansiBgHdr + ansiBold + padRunes(topText, w) + ansiReset + "\r\n")

	bodyH := h - 2 // top bar + bottom bar
	leftW := maxInt(24, minInt(38, w*30/100))
	rightW := w - leftW - 1
	graphH := maxInt(6, bodyH*46/100)
	inspH := bodyH - graphH

	// Left pane contents (Nodes)
	leftLines := make([]string, bodyH)
	leftBorder := ansiDim
	if a.FocusPane == PaneNodes {
		leftBorder = ansiCyan + ansiBold
	}
	leftHdr := fmt.Sprintf(" Nodes (%d) [0-5 type, / find] ", len(a.Nodes))
	if a.LoadingList {
		leftHdr = " Loading nodes... "
	} else if a.TypeFilter == "" && a.QueryFilter == "" && a.Summary.Nodes > len(a.Nodes) {
		leftHdr = fmt.Sprintf(" Nodes (%d/%d) [/ find] ", len(a.Nodes), a.Summary.Nodes)
	}
	leftLines[0] = leftBorder + padRunes(leftHdr, leftW) + ansiReset
	listVisible := bodyH - 1
	if a.SelectedNodeIdx < a.NodeScroll {
		a.NodeScroll = a.SelectedNodeIdx
	}
	if a.SelectedNodeIdx >= a.NodeScroll+listVisible {
		a.NodeScroll = a.SelectedNodeIdx - listVisible + 1
	}
	if a.NodeScroll < 0 {
		a.NodeScroll = 0
	}
	for r := 0; r < listVisible; r++ {
		idx := a.NodeScroll + r
		if idx >= len(a.Nodes) {
			leftLines[r+1] = strings.Repeat(" ", leftW)
			continue
		}
		n := a.Nodes[idx]
		badge, bCol := typeBadge(n.NodeType)
		mFlag := ""
		if n.Manual == 1 {
			mFlag = "*"
		}
		rawLabel := fmt.Sprintf("%s%s (%d/%d e:%d t:%d)", n.Label, mFlag, n.InDegree, n.OutDegree, n.EventCount, n.TraceCount)
		labelRoom := maxInt(4, leftW-6)
		clipped := padRunes(rawLabel, labelRoom)
		if idx == a.SelectedNodeIdx {
			leftLines[r+1] = ansiBgSel + "[" + badge + "] " + clipped + ansiReset
		} else {
			leftLines[r+1] = bCol + "[" + badge + "]" + ansiReset + " " + sevColor(n.Severity) + clipped + ansiReset
		}
	}

	// Top-right pane contents (BloodHound Graph Neighborhood)
	graphLines := make([]string, graphH)
	graphBorder := ansiDim
	if a.FocusPane == PaneGraph {
		graphBorder = ansiCyan + ansiBold
	}
	gHdr := " Graph Neighborhood (Enter=pivot, b=back) "
	if a.LoadingNodeID != 0 && (a.Detail == nil || a.Detail.Node.ID != a.LoadingNodeID) {
		lbl := ""
		if a.SelectedNodeIdx >= 0 && a.SelectedNodeIdx < len(a.Nodes) && a.Nodes[a.SelectedNodeIdx].ID == a.LoadingNodeID {
			lbl = " " + a.Nodes[a.SelectedNodeIdx].Label
		}
		gHdr = fmt.Sprintf(" Loading node detail%s... ", lbl)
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
		gHdr = fmt.Sprintf(" Focus: [%s] %s  (in:%s out:%s | Enter=pivot b=back) ", b, a.Detail.Node.Label, inS, outS)
	}
	graphLines[0] = graphBorder + padRunes(gHdr, rightW) + ansiReset
	gVis := graphH - 1
	if len(a.GraphRows) == 0 {
		if a.Detail == nil {
			graphLines[1] = padRunes(" (no node selected)", rightW)
		} else {
			graphLines[1] = padRunes(" (isolated node — press 'e' to connect an edge)", rightW)
		}
		for r := 2; r < graphH; r++ {
			graphLines[r] = strings.Repeat(" ", rightW)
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
				graphLines[r+1] = strings.Repeat(" ", rightW)
				continue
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
				txt = fmt.Sprintf("  --[%s]--> [%s] %s%s%s", e.RelType, strings.ToUpper(e.DstType), e.DstLabel, trTag, mTag)
			} else {
				txt = fmt.Sprintf("  <--[%s]-- [%s] %s%s%s", e.RelType, strings.ToUpper(e.SrcType), e.SrcLabel, trTag, mTag)
			}
			if e.TS != "" {
				txt += "  @" + e.TS
			}
			if idx == a.GraphSelIdx {
				bg := ansiReverse
				if a.FocusPane == PaneGraph {
					bg = ansiBgSel
				}
				graphLines[r+1] = bg + padRunes(txt, rightW) + ansiReset
			} else {
				col := ansiGreen
				if !gr.Outward {
					col = ansiMagenta
				}
				graphLines[r+1] = col + padRunes(txt, rightW) + ansiReset
			}
		}
	}

	// Bottom-right pane contents (Inspector Tabs: Events | Traces | Paths | Info)
	inspLines := make([]string, inspH)
	inspBorder := ansiDim
	if a.FocusPane == PaneInspector {
		inspBorder = ansiCyan + ansiBold
	}
	tabs := []struct {
		id   InspectorTab
		name string
	}{
		{TabEvents, "E:Events"},
		{TabTraces, "T:Traces"},
		{TabPaths, "P:Paths"},
		{TabInfo, "I:Info"},
	}
	var tabBar strings.Builder
	tabBar.WriteString(" ")
	used := 1
	for _, tb := range tabs {
		seg := "[" + tb.name + "] "
		if tb.id == a.InspectorTab {
			tabBar.WriteString(ansiReverse + seg + ansiReset)
		} else {
			tabBar.WriteString(inspBorder + seg + ansiReset)
		}
		used += len([]rune(seg))
	}
	if used < rightW {
		tabBar.WriteString(inspBorder + strings.Repeat("─", rightW-used) + ansiReset)
	}
	inspLines[0] = tabBar.String()

	body := a.buildInspectorLines(rightW)
	iVis := inspH - 1
	maxScroll := maxInt(0, len(body)-iVis)
	if a.InspScroll > maxScroll {
		a.InspScroll = maxScroll
	}
	if a.InspScroll < 0 {
		a.InspScroll = 0
	}
	for r := 0; r < iVis; r++ {
		idx := a.InspScroll + r
		if idx >= len(body) {
			inspLines[r+1] = strings.Repeat(" ", rightW)
			continue
		}
		inspLines[r+1] = body[idx]
	}

	// Combine left + right columns row by row
	rightLines := append(graphLines, inspLines...)
	for r := 0; r < bodyH; r++ {
		sb.WriteString(leftLines[r])
		sb.WriteString(ansiDim + "│" + ansiReset)
		sb.WriteString(rightLines[r])
		sb.WriteString("\x1b[K\r\n")
	}

	// Bottom keybindings / status bar
	foot := a.StatusMsg
	if foot == "" {
		foot = " Tab/h/l:pane | j/k:move | g/G:top/bot | Enter:pivot b:back | a/e/v/t/p/n/d/x | /:find ?:help q:quit "
	}
	sb.WriteString(ansiBgHdr + padRunes(foot, w) + ansiReset)

	// Modal overlay if active
	if a.Modal != nil {
		renderModal(&sb, a.Modal, w, h)
	}

	return sb.String()
}

func renderModal(sb *strings.Builder, m *ModalState, w, h int) {
	boxW := minInt(w-6, 68)
	if boxW < 36 {
		boxW = 36
	}
	var content []string
	if m.Kind == ModalHelp {
		content = []string{
			"Navigation:",
			"  Tab/Shift+Tab  Cycle panes (Nodes <-> Graph <-> Inspector)",
			"  Left/Right h/l Switch active pane",
			"  Up/Down, j/k   Move selection or scroll inspector",
			"  PgUp/PgDn      Jump 10 rows (also Ctrl+U / Ctrl+D)",
			"  Home/End, g/G  Jump to top / bottom of active pane",
			"  Enter          Pivot to selected neighbor node in Graph pane",
			"  b              Navigate back in pivot history",
			"  0..5           Filter node type (0:All 1:Host 2:Cred 3:Artf 4:IP 5:Other)",
			"  /              Filter nodes by substring",
			"  E / T / P / I  Switch Inspector tab (Events/Traces/Paths/Info)",
			"",
			"Authoring & Actions:",
			"  a  Add Node    e  Add Edge    v  Add Event    t  Add to Trace",
			"  p  Find Paths  n  Edit Note   d  Delete Edge/Node",
			"  x  Export (csv/typst/md/json)  r  Reload DB   q  Quit",
		}
	} else if m.Kind == ModalConfirmDelete {
		content = []string{m.ConfirmMsg, "", "Press Enter/y to confirm, Esc/n to cancel."}
	} else {
		for i, f := range m.Fields {
			prefix := "  "
			valCol := ""
			if i == m.ActiveIdx {
				prefix = "> "
				valCol = ansiReverse
			}
			line := fmt.Sprintf("%s%-12s: %s", prefix, f.Label, f.Value)
			content = append(content, valCol+padRunes(line, boxW-4)+ansiReset)
		}
		if m.Hint != "" {
			content = append(content, "", ansiDim+clipRunes(m.Hint, boxW-4)+ansiReset)
		}
	}

	boxH := len(content) + 4
	top := maxInt(2, (h-boxH)/2)
	left := maxInt(2, (w-boxW)/2)

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	title := " " + clipRunes(m.Title, boxW-6) + " "
	borderTop := "┌" + title + strings.Repeat("─", maxInt(0, boxW-2-len([]rune(title)))) + "┐"
	writeAt(top, left, ansiBgBox+ansiCyan+ansiBold+borderTop+ansiReset)
	writeAt(top+1, left, ansiBgBox+"│"+strings.Repeat(" ", boxW-2)+"│"+ansiReset)
	for i, ln := range content {
		writeAt(top+2+i, left, ansiBgBox+"│ "+padAnsiOrPlain(ln, boxW-4)+" │"+ansiReset)
	}
	writeAt(top+2+len(content), left, ansiBgBox+"│"+strings.Repeat(" ", boxW-2)+"│"+ansiReset)
	borderBot := "└" + strings.Repeat("─", boxW-2) + "┘"
	writeAt(top+3+len(content), left, ansiBgBox+ansiCyan+borderBot+ansiReset)
}

func padAnsiOrPlain(s string, width int) string {
	if strings.Contains(s, "\x1b[") {
		return s
	}
	return padRunes(s, width)
}
