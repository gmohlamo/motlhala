package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func (a *AppState) refreshSummaryAndNodes(rpc *RPCClient, keepNodeID int) {
	sum, err := rpc.Summary()
	if err != nil {
		a.StatusMsg = "Error loading summary: " + err.Error()
		return
	}
	a.Summary = sum
	nodes, err := rpc.ListNodes(a.TypeFilter, a.QueryFilter)
	if err != nil {
		a.StatusMsg = "Error loading nodes: " + err.Error()
		return
	}
	a.Nodes = nodes
	if len(nodes) == 0 {
		a.SelectedNodeIdx = 0
		a.Detail = nil
		a.GraphRows = nil
		return
	}
	if keepNodeID > 0 {
		for i, n := range nodes {
			if n.ID == keepNodeID {
				a.SelectedNodeIdx = i
				a.loadSelectedDetail(rpc)
				return
			}
		}
	}
	if a.SelectedNodeIdx >= len(nodes) {
		a.SelectedNodeIdx = len(nodes) - 1
	}
	if a.SelectedNodeIdx < 0 {
		a.SelectedNodeIdx = 0
	}
	a.loadSelectedDetail(rpc)
}

func (a *AppState) loadSelectedDetail(rpc *RPCClient) {
	if len(a.Nodes) == 0 || a.SelectedNodeIdx < 0 || a.SelectedNodeIdx >= len(a.Nodes) {
		a.Detail = nil
		a.GraphRows = nil
		return
	}
	nid := a.Nodes[a.SelectedNodeIdx].ID
	det, err := rpc.NodeDetail(nid)
	if err != nil {
		a.StatusMsg = "Error loading node detail: " + err.Error()
		return
	}
	a.Detail = det
	a.GraphRows = buildGraphRows(det)
	a.GraphSelIdx = 0
	a.GraphScroll = 0
	a.InspScroll = 0
}

func (a *AppState) pivotToNodeID(rpc *RPCClient, targetID int, pushHistory bool) {
	if pushHistory && a.Detail != nil && a.Detail.Node.ID != targetID {
		a.History = append(a.History, a.Detail.Node.ID)
	}
	for i, n := range a.Nodes {
		if n.ID == targetID {
			a.SelectedNodeIdx = i
			a.loadSelectedDetail(rpc)
			return
		}
	}
	// If filtered out, clear filters so the pivot target is visible
	a.TypeFilter = ""
	a.QueryFilter = ""
	a.refreshSummaryAndNodes(rpc, targetID)
}

func (a *AppState) handleModalKey(rpc *RPCClient, ke KeyEvent) {
	m := a.Modal
	if m == nil {
		return
	}
	if m.Kind == ModalHelp {
		if ke.Kind == KeyEsc || ke.Kind == KeyEnter || ke.Rune == 'q' || ke.Rune == '?' {
			a.Modal = nil
		}
		return
	}
	if m.Kind == ModalConfirmDelete {
		if ke.Kind == KeyEsc || ke.Rune == 'n' || ke.Rune == 'N' {
			a.Modal = nil
			return
		}
		if ke.Kind == KeyEnter || ke.Rune == 'y' || ke.Rune == 'Y' {
			var err error
			if m.DeleteKind == "edge" {
				err = rpc.DeleteEdge(m.DeleteID)
			} else {
				err = rpc.DeleteNode(m.DeleteID)
			}
			a.Modal = nil
			if err != nil {
				a.StatusMsg = "Delete failed: " + err.Error()
			} else {
				a.StatusMsg = "Deleted " + m.DeleteKind
				keep := 0
				if m.DeleteKind == "edge" && a.Detail != nil {
					keep = a.Detail.Node.ID
				}
				a.refreshSummaryAndNodes(rpc, keep)
			}
		}
		return
	}

	switch ke.Kind {
	case KeyEsc:
		a.Modal = nil
		return
	case KeyTab, KeyDown:
		if len(m.Fields) > 0 {
			m.ActiveIdx = (m.ActiveIdx + 1) % len(m.Fields)
		}
		return
	case KeyUp:
		if len(m.Fields) > 0 {
			m.ActiveIdx = (m.ActiveIdx - 1 + len(m.Fields)) % len(m.Fields)
		}
		return
	case KeyBackspace:
		if len(m.Fields) > 0 {
			r := []rune(m.Fields[m.ActiveIdx].Value)
			if len(r) > 0 {
				m.Fields[m.ActiveIdx].Value = string(r[:len(r)-1])
			}
		}
		return
	case KeyEnter:
		a.submitModal(rpc)
		return
	case KeyRune:
		if len(m.Fields) > 0 && ke.Rune >= 32 {
			m.Fields[m.ActiveIdx].Value += string(ke.Rune)
		}
	}
}

func (a *AppState) submitModal(rpc *RPCClient) {
	m := a.Modal
	if m == nil {
		return
	}
	field := func(i int) string {
		if i < len(m.Fields) {
			return strings.TrimSpace(m.Fields[i].Value)
		}
		return ""
	}
	focusID := 0
	if a.Detail != nil {
		focusID = a.Detail.Node.ID
	}

	switch m.Kind {
	case ModalFilter:
		a.QueryFilter = field(0)
		a.Modal = nil
		a.refreshSummaryAndNodes(rpc, focusID)
		a.StatusMsg = "Filter applied"
	case ModalAddNode:
		nt, lbl, sev, note := field(0), field(1), field(2), field(3)
		if nt == "" {
			nt = "host"
		}
		if sev == "" {
			sev = "medium"
		}
		if lbl == "" {
			a.StatusMsg = "Label is required"
			return
		}
		n, err := rpc.AddNode(nt, lbl, sev, note)
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Add node error: " + err.Error()
			return
		}
		a.StatusMsg = fmt.Sprintf("Added [%s] %s", n.NodeType, n.Label)
		a.refreshSummaryAndNodes(rpc, n.ID)
	case ModalAddEdge:
		if a.Detail == nil {
			a.Modal = nil
			return
		}
		srcSpec := a.Detail.Node.NodeType + ":" + a.Detail.Node.Label
		rel, dst, evText, traceID, sev := field(0), field(1), field(2), field(3), field(4)
		if rel == "" || dst == "" {
			a.StatusMsg = "Relation and target (type:label) are required"
			return
		}
		if sev == "" {
			sev = "medium"
		}
		_, err := rpc.AddEdge(srcSpec, rel, dst, evText, traceID, sev, "")
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Add edge error: " + err.Error()
			return
		}
		a.StatusMsg = fmt.Sprintf("Added edge %s --[%s]--> %s", srcSpec, strings.ToUpper(rel), dst)
		a.refreshSummaryAndNodes(rpc, focusID)
	case ModalAddEvent:
		if a.Detail == nil {
			a.Modal = nil
			return
		}
		ts, text, traceID, stage := field(0), field(1), field(2), field(3)
		if text == "" {
			a.StatusMsg = "Event text is required"
			return
		}
		if stage == "" {
			stage = "manual"
		}
		spec := a.Detail.Node.NodeType + ":" + a.Detail.Node.Label
		err := rpc.AddEvent(text, ts, traceID, stage, []string{spec}, "medium")
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Add event error: " + err.Error()
			return
		}
		a.InspectorTab = TabEvents
		a.StatusMsg = "Event added to " + spec
		a.refreshSummaryAndNodes(rpc, focusID)
	case ModalAddTrace:
		if a.Detail == nil {
			a.Modal = nil
			return
		}
		tid, title, stage, summary := field(0), field(1), field(2), field(3)
		if stage == "" {
			stage = "manual"
		}
		if summary == "" {
			summary = a.Detail.Node.Label
		}
		err := rpc.AddToTrace(tid, title, stage, summary, a.Detail.Node.ID, a.Detail.Node.Severity)
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Add to trace error: " + err.Error()
			return
		}
		a.InspectorTab = TabTraces
		a.StatusMsg = "Added node to trace"
		a.refreshSummaryAndNodes(rpc, focusID)
	case ModalPathFind:
		if a.Detail == nil {
			a.Modal = nil
			return
		}
		dst := field(0)
		maxDepth := 6
		if d, err := strconv.Atoi(field(1)); err == nil && d > 0 {
			maxDepth = d
		}
		chrono := strings.HasPrefix(strings.ToLower(field(2)), "y")
		if dst == "" {
			a.StatusMsg = "Target node is required"
			return
		}
		src := a.Detail.Node.NodeKey
		paths, err := rpc.FindPaths(src, dst, maxDepth, chrono)
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Path error: " + err.Error()
			return
		}
		a.Paths = paths
		a.PathHeader = fmt.Sprintf("Paths from %s -> %s (%d found)", src, dst, len(paths))
		a.InspectorTab = TabPaths
		a.InspScroll = 0
		a.StatusMsg = a.PathHeader
	case ModalNote:
		if a.Detail == nil {
			a.Modal = nil
			return
		}
		err := rpc.UpdateNote(a.Detail.Node.ID, field(0))
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Note update error: " + err.Error()
			return
		}
		a.InspectorTab = TabInfo
		a.StatusMsg = "Note saved"
		a.refreshSummaryAndNodes(rpc, focusID)
	case ModalExport:
		format, outPath := strings.ToLower(field(0)), field(1)
		if format == "" {
			format = "csv"
		}
		if outPath == "" {
			outPath = "motlhala_case." + format
		}
		saved, err := rpc.ExportOutputs(format, outPath)
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Export error: " + err.Error()
			return
		}
		a.StatusMsg = "Exported -> " + saved
	}
}

func handleKey(a *AppState, rpc *RPCClient, ke KeyEvent) {
	if a.Modal != nil {
		a.handleModalKey(rpc, ke)
		return
	}
	if ke.Kind == KeyCtrlC {
		a.Quit = true
		return
	}
	a.StatusMsg = ""
	switch ke.Kind {
	case KeyTab:
		a.FocusPane = (a.FocusPane + 1) % 3
	case KeyUp:
		a.moveSelection(rpc, -1)
	case KeyDown:
		a.moveSelection(rpc, 1)
	case KeyPgUp:
		a.moveSelection(rpc, -10)
	case KeyPgDn:
		a.moveSelection(rpc, 10)
	case KeyEnter:
		if a.FocusPane == PaneGraph && len(a.GraphRows) > 0 && a.GraphSelIdx < len(a.GraphRows) {
			gr := a.GraphRows[a.GraphSelIdx]
			targetID := gr.Edge.DstNodeID
			if !gr.Outward {
				targetID = gr.Edge.SrcNodeID
			}
			a.pivotToNodeID(rpc, targetID, true)
		} else if a.FocusPane == PaneNodes {
			a.FocusPane = PaneGraph
		}
	case KeyRune:
		switch ke.Rune {
		case 'q':
			a.Quit = true
		case 'j':
			a.moveSelection(rpc, 1)
		case 'k':
			a.moveSelection(rpc, -1)
		case 'b':
			if len(a.History) > 0 {
				prev := a.History[len(a.History)-1]
				a.History = a.History[:len(a.History)-1]
				a.pivotToNodeID(rpc, prev, false)
			}
		case 'r':
			keep := 0
			if a.Detail != nil {
				keep = a.Detail.Node.ID
			}
			a.refreshSummaryAndNodes(rpc, keep)
			a.StatusMsg = "Reloaded database"
		case '0':
			a.TypeFilter = ""
			a.refreshSummaryAndNodes(rpc, 0)
		case '1':
			a.TypeFilter = "host"
			a.refreshSummaryAndNodes(rpc, 0)
		case '2':
			a.TypeFilter = "cred_user"
			a.refreshSummaryAndNodes(rpc, 0)
		case '3':
			a.TypeFilter = "artifact"
			a.refreshSummaryAndNodes(rpc, 0)
		case '4':
			a.TypeFilter = "ip_domain"
			a.refreshSummaryAndNodes(rpc, 0)
		case '5':
			a.TypeFilter = "other"
			a.refreshSummaryAndNodes(rpc, 0)
		case 'E':
			a.InspectorTab = TabEvents
			a.InspScroll = 0
		case 'T':
			a.InspectorTab = TabTraces
			a.InspScroll = 0
		case 'P':
			a.InspectorTab = TabPaths
			a.InspScroll = 0
		case 'I':
			a.InspectorTab = TabInfo
			a.InspScroll = 0
		case '/':
			a.Modal = &ModalState{
				Kind:   ModalFilter,
				Title:  "Filter Nodes",
				Fields: []FormField{{Label: "Query", Value: a.QueryFilter}},
				Hint:   "Matches label, type, or note. Empty clears filter.",
			}
		case 'a':
			a.Modal = &ModalState{
				Kind:  ModalAddNode,
				Title: "Add Node",
				Fields: []FormField{
					{Label: "Type", Value: "host"},
					{Label: "Label", Value: ""},
					{Label: "Severity", Value: "medium"},
					{Label: "Note", Value: ""},
				},
				ActiveIdx: 1,
				Hint:      "Tab/Up/Down moves fields. Enter saves. Esc cancels.",
			}
		case 'e':
			if a.Detail == nil {
				return
			}
			a.Modal = &ModalState{
				Kind:  ModalAddEdge,
				Title: "Add Edge from " + a.Detail.Node.Label,
				Fields: []FormField{
					{Label: "Rel Type", Value: "LATERAL_TO"},
					{Label: "Target", Value: "host:"},
					{Label: "Event", Value: ""},
					{Label: "Trace ID", Value: ""},
					{Label: "Severity", Value: "high"},
				},
				ActiveIdx: 1,
				Hint:      "Target format: type:label (e.g. host:db01, cred:svc_sql, artifact:ldap.py)",
			}
		case 'v':
			if a.Detail == nil {
				return
			}
			a.Modal = &ModalState{
				Kind:  ModalAddEvent,
				Title: "Add Event to " + a.Detail.Node.Label,
				Fields: []FormField{
					{Label: "Timestamp", Value: ""},
					{Label: "Event Text", Value: ""},
					{Label: "Trace ID", Value: ""},
					{Label: "Stage", Value: "manual"},
				},
				ActiveIdx: 1,
				Hint:      "Links event directly to focused node (and optional trace).",
			}
		case 't':
			if a.Detail == nil {
				return
			}
			a.Modal = &ModalState{
				Kind:  ModalAddTrace,
				Title: "Add Node to Trace",
				Fields: []FormField{
					{Label: "Trace ID", Value: ""},
					{Label: "Title", Value: ""},
					{Label: "Stage", Value: "pivot"},
					{Label: "Summary", Value: a.Detail.Node.Label},
				},
				Hint: "Leave Trace ID blank to auto-assign TRACE-###.",
			}
		case 'p':
			if a.Detail == nil {
				return
			}
			a.Modal = &ModalState{
				Kind:  ModalPathFind,
				Title: "Find Attack Paths from " + a.Detail.Node.Label,
				Fields: []FormField{
					{Label: "Target", Value: ""},
					{Label: "Max Depth", Value: "6"},
					{Label: "Chrono(y/n)", Value: "y"},
				},
				Hint: "Uses BFS directed shortest paths across the whole case DB.",
			}
		case 'n':
			if a.Detail == nil {
				return
			}
			a.Modal = &ModalState{
				Kind:   ModalNote,
				Title:  "Edit Note for " + a.Detail.Node.Label,
				Fields: []FormField{{Label: "Note", Value: a.Detail.Node.Notes}},
				Hint:   "Persisted across --rescan.",
			}
		case 'd':
			if a.FocusPane == PaneGraph && len(a.GraphRows) > 0 && a.GraphSelIdx < len(a.GraphRows) {
				e := a.GraphRows[a.GraphSelIdx].Edge
				a.Modal = &ModalState{
					Kind:       ModalConfirmDelete,
					Title:      "Confirm Delete Edge",
					ConfirmMsg: fmt.Sprintf("Delete edge %s --[%s]--> %s?", e.SrcLabel, e.RelType, e.DstLabel),
					DeleteKind: "edge",
					DeleteID:   e.ID,
				}
			} else if a.Detail != nil {
				n := a.Detail.Node
				a.Modal = &ModalState{
					Kind:       ModalConfirmDelete,
					Title:      "Confirm Delete Node",
					ConfirmMsg: fmt.Sprintf("Delete node [%s] %s and its incident edges?", n.NodeType, n.Label),
					DeleteKind: "node",
					DeleteID:   n.ID,
				}
			}
		case 'x':
			a.Modal = &ModalState{
				Kind:  ModalExport,
				Title: "Export Case Graph",
				Fields: []FormField{
					{Label: "Format", Value: "csv"},
					{Label: "Path", Value: "motlhala_case.csv"},
				},
				Hint: "Formats: csv, typst, md, json",
			}
		case '?':
			a.Modal = &ModalState{Kind: ModalHelp, Title: "Keybindings Help"}
		}
	}
}

func (a *AppState) moveSelection(rpc *RPCClient, delta int) {
	switch a.FocusPane {
	case PaneNodes:
		if len(a.Nodes) == 0 {
			return
		}
		a.SelectedNodeIdx = maxInt(0, minInt(len(a.Nodes)-1, a.SelectedNodeIdx+delta))
		a.loadSelectedDetail(rpc)
	case PaneGraph:
		if len(a.GraphRows) == 0 {
			return
		}
		a.GraphSelIdx = maxInt(0, minInt(len(a.GraphRows)-1, a.GraphSelIdx+delta))
	case PaneInspector:
		a.InspScroll += delta
	}
}

func main() {
	dbPath := flag.String("db", "", "Path to motlhala SQLite Case Graph database")
	pythonBin := flag.String("python", "python3", "Python executable for --_rpc backend")
	pythonPath := flag.String("pythonpath", "", "PYTHONPATH for importing motlhala")
	flag.Parse()

	if *dbPath == "" {
		fmt.Fprintln(os.Stderr, "Usage: motlhala-tui --db <case.db> [--python python3] [--pythonpath src]")
		os.Exit(2)
	}

	rpc, err := StartRPC(*pythonBin, *pythonPath, *dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start RPC backend: %v\n", err)
		os.Exit(1)
	}
	defer rpc.Close()

	term, err := EnterRawTerminal()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to enter raw terminal mode: %v\n", err)
		os.Exit(1)
	}
	defer term.Restore()

	app := &AppState{
		DBPath:       *dbPath,
		FocusPane:    PaneNodes,
		InspectorTab: TabEvents,
	}
	app.refreshSummaryAndNodes(rpc, 0)

	w, h := term.Size()
	_, _ = os.Stdout.WriteString(RenderScreen(app, w, h))

	for !app.Quit {
		dirty := false
		if term.PollResize() {
			w, h = term.Size()
			_, _ = os.Stdout.WriteString("\x1b[2J")
			dirty = true
		}
		if ke, ok := term.ReadKey(); ok {
			handleKey(app, rpc, ke)
			dirty = true
		}
		if dirty {
			_, _ = os.Stdout.WriteString(RenderScreen(app, w, h))
		}
	}
}
