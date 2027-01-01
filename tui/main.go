package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultNodeLimit = 2000

type rpcCmdKind int

const (
	cmdRefresh rpcCmdKind = iota
	cmdFindPaths
)

type rpcCmd struct {
	kind       rpcCmdKind
	seq        int
	nodeType   string
	query      string
	keepNodeID int
	limit      int

	src      string
	dst      string
	maxDepth int
	chrono   bool
}

type rpcResultKind int

const (
	resDetail rpcResultKind = iota
	resRefresh
	resPaths
)

type rpcResult struct {
	kind rpcResultKind

	// resDetail
	nodeID int
	detail *NodeDetail

	// resRefresh
	seq        int
	summary    GraphSummary
	nodes      []Node
	keepNodeID int

	// resPaths
	src   string
	dst   string
	paths []PathResult

	err error
}

type rpcQueues struct {
	detailReqCh chan int
	cmdReqCh    chan rpcCmd
}

func enqueueDetail(ch chan int, nid int) {
	if ch == nil {
		return
	}
	// Latest-wins: drop any stale queued node ID before enqueueing the new one.
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- nid:
	default:
	}
}

func enqueueCmd(ch chan rpcCmd, cmd rpcCmd) {
	if ch == nil {
		return
	}
	// For refresh commands, drop any older queued refresh so rapid filtering stays snappy.
	select {
	case ch <- cmd:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- cmd:
		default:
		}
	}
}

func (a *AppState) clearCache() {
	a.DetailCache = make(map[int]*NodeDetail)
	a.cachedInspLines = nil
	a.cachedInspDetail = nil
}

func (a *AppState) applyDetail(det *NodeDetail) {
	a.Detail = det
	a.GraphRows = buildGraphRows(det)
	a.GraphSelIdx = 0
	a.GraphScroll = 0
	a.InspScroll = 0
	a.LoadingNodeID = 0
	a.cachedInspLines = nil
	a.cachedInspDetail = nil
}

func (a *AppState) requestSelectedDetail(q *rpcQueues) {
	if len(a.Nodes) == 0 || a.SelectedNodeIdx < 0 || a.SelectedNodeIdx >= len(a.Nodes) {
		a.Detail = nil
		a.GraphRows = nil
		a.LoadingNodeID = 0
		a.cachedInspLines = nil
		a.cachedInspDetail = nil
		return
	}
	nid := a.Nodes[a.SelectedNodeIdx].ID
	if a.DetailCache != nil {
		if cached, ok := a.DetailCache[nid]; ok {
			a.applyDetail(cached)
			return
		}
	}
	a.LoadingNodeID = nid
	if q != nil {
		enqueueDetail(q.detailReqCh, nid)
	}
}

func (a *AppState) requestRefresh(q *rpcQueues, keepNodeID int) {
	a.clearCache()
	a.refreshSeq++
	a.LoadingList = true
	a.LoadingNodeID = 0
	limit := defaultNodeLimit
	if a.TypeFilter != "" || a.QueryFilter != "" {
		limit = defaultNodeLimit
	}
	if q != nil {
		enqueueCmd(q.cmdReqCh, rpcCmd{
			kind:       cmdRefresh,
			seq:        a.refreshSeq,
			nodeType:   a.TypeFilter,
			query:      a.QueryFilter,
			keepNodeID: keepNodeID,
			limit:      limit,
		})
	}
}

func (a *AppState) pivotToNodeID(targetID int, pushHistory bool, q *rpcQueues) {
	if pushHistory && a.Detail != nil && a.Detail.Node.ID != targetID {
		a.History = append(a.History, a.Detail.Node.ID)
	}
	for i, n := range a.Nodes {
		if n.ID == targetID {
			a.SelectedNodeIdx = i
			a.requestSelectedDetail(q)
			return
		}
	}
	// If filtered out, clear filters so the pivot target is visible
	a.TypeFilter = ""
	a.QueryFilter = ""
	a.requestRefresh(q, targetID)
}

func (a *AppState) handleModalKey(rpc *RPCClient, ke KeyEvent, q *rpcQueues) {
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
				a.requestRefresh(q, keep)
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
	case KeyUp, KeyShiftTab:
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
		a.submitModal(rpc, q)
		return
	case KeyRune:
		if len(m.Fields) > 0 && ke.Rune >= 32 {
			m.Fields[m.ActiveIdx].Value += string(ke.Rune)
		}
	}
}

func (a *AppState) submitModal(rpc *RPCClient, q *rpcQueues) {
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
		a.StatusMsg = "Filtering nodes..."
		a.requestRefresh(q, focusID)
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
		a.requestRefresh(q, n.ID)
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
		a.requestRefresh(q, focusID)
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
		a.requestRefresh(q, focusID)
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
		a.requestRefresh(q, focusID)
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
		a.Modal = nil
		a.LoadingPaths = true
		a.InspectorTab = TabPaths
		a.InspScroll = 0
		a.cachedInspLines = nil
		a.StatusMsg = fmt.Sprintf("Searching paths %s -> %s...", src, dst)
		if q != nil {
			enqueueCmd(q.cmdReqCh, rpcCmd{
				kind:     cmdFindPaths,
				src:      src,
				dst:      dst,
				maxDepth: maxDepth,
				chrono:   chrono,
			})
		}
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
		a.requestRefresh(q, focusID)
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

func handleKey(a *AppState, rpc *RPCClient, ke KeyEvent, q *rpcQueues) {
	if a.Modal != nil {
		a.handleModalKey(rpc, ke, q)
		return
	}
	if ke.Kind == KeyCtrlC {
		a.Quit = true
		return
	}
	a.StatusMsg = ""
	switch ke.Kind {
	case KeyTab, KeyRight:
		a.FocusPane = (a.FocusPane + 1) % 3
	case KeyShiftTab, KeyLeft:
		a.FocusPane = (a.FocusPane + 2) % 3
	case KeyUp:
		a.moveSelection(q, -1)
	case KeyDown:
		a.moveSelection(q, 1)
	case KeyPgUp, KeyCtrlU:
		a.moveSelection(q, -10)
	case KeyPgDn, KeyCtrlD:
		a.moveSelection(q, 10)
	case KeyHome:
		a.jumpToEdge(q, false)
	case KeyEnd:
		a.jumpToEdge(q, true)
	case KeyEnter:
		if a.FocusPane == PaneGraph && len(a.GraphRows) > 0 && a.GraphSelIdx < len(a.GraphRows) {
			gr := a.GraphRows[a.GraphSelIdx]
			targetID := gr.Edge.DstNodeID
			if !gr.Outward {
				targetID = gr.Edge.SrcNodeID
			}
			a.pivotToNodeID(targetID, true, q)
		} else if a.FocusPane == PaneNodes {
			a.FocusPane = PaneGraph
		}
	case KeyRune:
		switch ke.Rune {
		case 'q':
			a.Quit = true
		case 'j':
			a.moveSelection(q, 1)
		case 'k':
			a.moveSelection(q, -1)
		case 'h':
			a.FocusPane = (a.FocusPane + 2) % 3
		case 'l':
			a.FocusPane = (a.FocusPane + 1) % 3
		case 'g':
			a.jumpToEdge(q, false)
		case 'G':
			a.jumpToEdge(q, true)
		case 'b':
			if len(a.History) > 0 {
				prev := a.History[len(a.History)-1]
				a.History = a.History[:len(a.History)-1]
				a.pivotToNodeID(prev, false, q)
			}
		case 'r':
			keep := 0
			if a.Detail != nil {
				keep = a.Detail.Node.ID
			}
			a.StatusMsg = "Reloading database..."
			a.requestRefresh(q, keep)
		case '0':
			a.TypeFilter = ""
			a.requestRefresh(q, 0)
		case '1':
			a.TypeFilter = "host"
			a.requestRefresh(q, 0)
		case '2':
			a.TypeFilter = "cred_user"
			a.requestRefresh(q, 0)
		case '3':
			a.TypeFilter = "artifact"
			a.requestRefresh(q, 0)
		case '4':
			a.TypeFilter = "ip_domain"
			a.requestRefresh(q, 0)
		case '5':
			a.TypeFilter = "other"
			a.requestRefresh(q, 0)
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
				Hint:   "Matches label, type, or note across the full DB. Empty clears filter.",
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
				Hint: "Uses frontier BFS directed shortest paths across the case DB.",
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

func (a *AppState) moveSelection(q *rpcQueues, delta int) {
	switch a.FocusPane {
	case PaneNodes:
		if len(a.Nodes) == 0 {
			return
		}
		next := maxInt(0, minInt(len(a.Nodes)-1, a.SelectedNodeIdx+delta))
		if next != a.SelectedNodeIdx {
			a.SelectedNodeIdx = next
			a.requestSelectedDetail(q)
		}
	case PaneGraph:
		if len(a.GraphRows) == 0 {
			return
		}
		a.GraphSelIdx = maxInt(0, minInt(len(a.GraphRows)-1, a.GraphSelIdx+delta))
	case PaneInspector:
		a.InspScroll += delta
	}
}

func (a *AppState) jumpToEdge(q *rpcQueues, toEnd bool) {
	switch a.FocusPane {
	case PaneNodes:
		if len(a.Nodes) == 0 {
			return
		}
		next := 0
		if toEnd {
			next = len(a.Nodes) - 1
		}
		if next != a.SelectedNodeIdx {
			a.SelectedNodeIdx = next
			a.requestSelectedDetail(q)
		}
	case PaneGraph:
		if len(a.GraphRows) == 0 {
			return
		}
		if toEnd {
			a.GraphSelIdx = len(a.GraphRows) - 1
		} else {
			a.GraphSelIdx = 0
		}
	case PaneInspector:
		if toEnd {
			a.InspScroll = 1 << 20
		} else {
			a.InspScroll = 0
		}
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

	q := &rpcQueues{
		detailReqCh: make(chan int, 1),
		cmdReqCh:    make(chan rpcCmd, 8),
	}
	rpcResCh := make(chan rpcResult, 8)
	stopWorker := make(chan struct{})
	workerDone := make(chan struct{})

	runCmd := func(cmd rpcCmd) rpcResult {
		switch cmd.kind {
		case cmdRefresh:
			sum, err := rpc.Summary()
			if err != nil {
				return rpcResult{kind: resRefresh, seq: cmd.seq, err: err}
			}
			nodes, err := rpc.ListNodes(cmd.nodeType, cmd.query, cmd.limit)
			if err != nil {
				return rpcResult{kind: resRefresh, seq: cmd.seq, err: err}
			}
			return rpcResult{kind: resRefresh, seq: cmd.seq, summary: sum, nodes: nodes, keepNodeID: cmd.keepNodeID}
		case cmdFindPaths:
			paths, err := rpc.FindPaths(cmd.src, cmd.dst, cmd.maxDepth, cmd.chrono)
			return rpcResult{kind: resPaths, src: cmd.src, dst: cmd.dst, paths: paths, err: err}
		default:
			return rpcResult{}
		}
	}

	sendRes := func(res rpcResult) bool {
		select {
		case rpcResCh <- res:
			return true
		case <-stopWorker:
			return false
		}
	}

	go func() {
		defer close(workerDone)
		for {
			// Prioritize explicit refresh / path commands over speculative detail fetches.
			select {
			case <-stopWorker:
				return
			case cmd := <-q.cmdReqCh:
				if !sendRes(runCmd(cmd)) {
					return
				}
				continue
			default:
			}
			select {
			case <-stopWorker:
				return
			case cmd := <-q.cmdReqCh:
				if !sendRes(runCmd(cmd)) {
					return
				}
			case nid := <-q.detailReqCh:
				det, err := rpc.NodeDetail(nid)
				if !sendRes(rpcResult{kind: resDetail, nodeID: nid, detail: det, err: err}) {
					return
				}
			}
		}
	}()
	defer func() {
		close(stopWorker)
		select {
		case <-workerDone:
		case <-time.After(300 * time.Millisecond):
		}
	}()

	keyCh, stopKeys := term.StartKeyReader()
	defer stopKeys()
	resizeCh := term.ResizeCh()

	app := &AppState{
		DBPath:       *dbPath,
		FocusPane:    PaneNodes,
		InspectorTab: TabEvents,
		DetailCache:  make(map[int]*NodeDetail),
	}
	// Render immediately before startup refresh finishes so large DBs never look frozen.
	app.requestRefresh(q, 0)
	w, h := term.Size()
	_, _ = os.Stdout.WriteString(RenderScreen(app, w, h))

	for !app.Quit {
		dirty := false
		select {
		case <-resizeCh:
			for {
				select {
				case <-resizeCh:
				default:
					goto drainedResize
				}
			}
		drainedResize:
			w, h = term.Size()
			_, _ = os.Stdout.WriteString("\x1b[2J")
			dirty = true

		case ke, ok := <-keyCh:
			if !ok {
				app.Quit = true
				break
			}
			hadModal := app.Modal != nil
			handleKey(app, rpc, ke, q)
			// Coalesce up to 64 immediately queued keystrokes before rendering one frame.
			for n := 0; n < 64 && !app.Quit; n++ {
				if (app.Modal != nil) != hadModal {
					break
				}
				select {
				case nextKE, ok2 := <-keyCh:
					if !ok2 {
						app.Quit = true
						break
					}
					handleKey(app, rpc, nextKE, q)
				default:
					n = 64
				}
			}
			dirty = true

		case res := <-rpcResCh:
			switch res.kind {
			case resRefresh:
				if res.seq != app.refreshSeq {
					// Stale refresh from an earlier filter/reload; ignore.
					break
				}
				app.LoadingList = false
				if res.err != nil {
					app.StatusMsg = "Error loading graph: " + res.err.Error()
					dirty = true
					break
				}
				app.Summary = res.summary
				app.Nodes = res.nodes
				if len(res.nodes) == 0 {
					app.SelectedNodeIdx = 0
					app.Detail = nil
					app.GraphRows = nil
					app.LoadingNodeID = 0
					app.cachedInspLines = nil
					dirty = true
					break
				}
				found := false
				if res.keepNodeID > 0 {
					for i, n := range res.nodes {
						if n.ID == res.keepNodeID {
							app.SelectedNodeIdx = i
							found = true
							break
						}
					}
				}
				if !found {
					if app.SelectedNodeIdx >= len(res.nodes) {
						app.SelectedNodeIdx = len(res.nodes) - 1
					}
					if app.SelectedNodeIdx < 0 {
						app.SelectedNodeIdx = 0
					}
				}
				app.requestSelectedDetail(q)
				dirty = true

			case resDetail:
				if res.err != nil {
					if app.LoadingNodeID == res.nodeID {
						app.LoadingNodeID = 0
					}
					app.StatusMsg = "Error loading node detail: " + res.err.Error()
					dirty = true
					break
				}
				if res.detail != nil {
					if len(app.DetailCache) >= 256 {
						app.DetailCache = make(map[int]*NodeDetail)
					}
					app.DetailCache[res.nodeID] = res.detail
				}
				if len(app.Nodes) > 0 && app.SelectedNodeIdx >= 0 && app.SelectedNodeIdx < len(app.Nodes) &&
					app.Nodes[app.SelectedNodeIdx].ID == res.nodeID {
					app.applyDetail(res.detail)
					dirty = true
				}

			case resPaths:
				app.LoadingPaths = false
				app.cachedInspLines = nil
				if res.err != nil {
					app.StatusMsg = "Path error: " + res.err.Error()
					dirty = true
					break
				}
				app.Paths = res.paths
				app.PathHeader = fmt.Sprintf("Paths from %s -> %s (%d found)", res.src, res.dst, len(res.paths))
				app.InspectorTab = TabPaths
				app.InspScroll = 0
				app.StatusMsg = app.PathHeader
				dirty = true
			}
		}

		if dirty && !app.Quit {
			_, _ = os.Stdout.WriteString(RenderScreen(app, w, h))
		}
	}
}
