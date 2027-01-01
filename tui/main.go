package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultNodeLimit  = 2000
	defaultEventLimit = 500
)

var graphTypeCycle = []string{"", "host", "cred_user", "artifact", "ip_domain", "other"}

type rpcCmdKind int

const (
	cmdRefresh rpcCmdKind = iota
	cmdListEvents
	cmdFindPaths
	cmdMitreBreakdown
)

type rpcCmd struct {
	kind rpcCmdKind
	seq  int

	// cmdRefresh
	nodeType   string
	query      string
	hosts      []string
	keepNodeID int
	limit      int

	// cmdListEvents
	evQuery      string
	mitreFilter  string
	findingsOnly bool
	keepEventID  int

	// cmdFindPaths
	src      string
	dst      string
	maxDepth int
	chrono   bool
}

type rpcResultKind int

const (
	resDetail rpcResultKind = iota
	resRefresh
	resEvents
	resLeadup
	resPaths
	resMitreBreakdown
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
	hosts      []HostStat
	keepNodeID int

	// resEvents
	evList      EventListResult
	keepEventID int

	// resLeadup
	eventID int
	leadup  *EventLeadup

	// resPaths
	src   string
	dst   string
	paths []PathResult

	// resMitreBreakdown
	mitre MitreBreakdown

	err error
}

type rpcQueues struct {
	detailReqCh chan int
	leadupReqCh chan int
	cmdReqCh    chan rpcCmd
}

func enqueueLatestInt(ch chan int, val int) {
	if ch == nil {
		return
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- val:
	default:
	}
}

func enqueueCmd(ch chan rpcCmd, cmd rpcCmd) {
	if ch == nil {
		return
	}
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

func (a *AppState) applyLeadup(lu *EventLeadup) {
	a.Leadup = lu
	a.LoadingLeadupID = 0
	a.LeadupScroll = 0
	if lu != nil && len(lu.Steps) > 0 {
		// Default selection on the target event so Enter/Space acts on it naturally
		a.LeadupSelIdx = len(lu.Steps) - 1
		for i, st := range lu.Steps {
			if st.IsTarget {
				a.LeadupSelIdx = i
				break
			}
		}
	} else {
		a.LeadupSelIdx = 0
	}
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
		enqueueLatestInt(q.detailReqCh, nid)
	}
}

func (a *AppState) requestLeadupForEventID(eventID int, q *rpcQueues) {
	if eventID <= 0 {
		a.Leadup = nil
		a.LoadingLeadupID = 0
		return
	}
	if a.LeadupCache != nil {
		if cached, ok := a.LeadupCache[eventID]; ok {
			a.applyLeadup(cached)
			return
		}
	}
	a.LoadingLeadupID = eventID
	if q != nil {
		enqueueLatestInt(q.leadupReqCh, eventID)
	}
}

func (a *AppState) requestSelectedLeadup(q *rpcQueues) {
	if len(a.Events) == 0 || a.SelectedEventIdx < 0 || a.SelectedEventIdx >= len(a.Events) {
		a.Leadup = nil
		a.LoadingLeadupID = 0
		return
	}
	a.requestLeadupForEventID(a.Events[a.SelectedEventIdx].ID, q)
}

func (a *AppState) requestRefresh(q *rpcQueues, keepNodeID int) {
	a.clearCache()
	a.refreshSeq++
	a.LoadingList = true
	a.LoadingNodeID = 0
	if q != nil {
		enqueueCmd(q.cmdReqCh, rpcCmd{
			kind:       cmdRefresh,
			seq:        a.refreshSeq,
			nodeType:   a.TypeFilter,
			query:      a.QueryFilter,
			hosts:      append([]string(nil), a.FocusHosts...),
			keepNodeID: keepNodeID,
			limit:      defaultNodeLimit,
		})
	}
}

func (a *AppState) requestEventsRefresh(q *rpcQueues, keepEventID int) {
	a.LeadupCache = make(map[int]*EventLeadup)
	a.eventRefreshSeq++
	a.LoadingEvents = true
	if q != nil {
		enqueueCmd(q.cmdReqCh, rpcCmd{
			kind:         cmdListEvents,
			seq:          a.eventRefreshSeq,
			evQuery:      a.EventQuery,
			hosts:        append([]string(nil), a.FocusHosts...),
			mitreFilter:  a.MitreFilter,
			findingsOnly: a.FindingsOnly,
			keepEventID:  keepEventID,
			limit:        defaultEventLimit,
		})
	}
}

func (a *AppState) requestMitreRefresh(q *rpcQueues) {
	a.mitreSeq++
	a.LoadingMitre = true
	if q != nil {
		enqueueCmd(q.cmdReqCh, rpcCmd{
			kind:  cmdMitreBreakdown,
			seq:   a.mitreSeq,
			hosts: append([]string(nil), a.FocusHosts...),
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
	a.TypeFilter = ""
	a.QueryFilter = ""
	a.requestRefresh(q, targetID)
}

func (a *AppState) jumpToEventID(targetEventID int, pushHistory bool, q *rpcQueues) {
	if targetEventID <= 0 {
		return
	}
	if pushHistory && a.Leadup != nil && a.Leadup.Target.ID != targetEventID {
		a.EventHistory = append(a.EventHistory, a.Leadup.Target.ID)
	}
	for i, ev := range a.Events {
		if ev.ID == targetEventID {
			a.SelectedEventIdx = i
			break
		}
	}
	a.requestLeadupForEventID(targetEventID, q)
}

func (a *AppState) openExtractModal() {
	scope := "case"
	outPath := "motlhala_case.typ"
	hint := "Scope: leadup|pinned|node_traces|case  Fmt: typst|csv|md|json  B64: y/n"
	titleDefault := "Motlhala Case Extract"
	if len(a.PinnedEvents) > 0 {
		scope = "pinned"
		outPath = "motlhala_pinned.typ"
		titleDefault = fmt.Sprintf("Pinned Events (%d)", len(a.PinnedEvents))
	} else if a.ActiveView == ViewGraph && a.InspectorTab == TabTraces && a.Detail != nil && len(a.Detail.Traces) > 0 {
		scope = "node_traces"
		safeLbl := strings.ReplaceAll(strings.ReplaceAll(a.Detail.Node.Label, "/", "_"), " ", "_")
		outPath = fmt.Sprintf("traces_%s.typ", safeLbl)
		titleDefault = fmt.Sprintf("Traces for %s", a.Detail.Node.NodeKey)
	} else if a.ActiveView == ViewEvents && a.Leadup != nil {
		scope = "leadup"
		outPath = fmt.Sprintf("trace_event_%d.typ", a.Leadup.Target.ID)
		titleDefault = fmt.Sprintf("Event #%d Lead-Up Trace", a.Leadup.Target.ID)
	}
	b64Val := "n"
	if a.ShowDecoded {
		b64Val = "y"
	}
	a.Modal = &ModalState{
		Kind:  ModalExtract,
		Title: "Extract Copyable Report / CSV",
		Fields: []FormField{
			{Label: "Scope", Value: scope},
			{Label: "Format", Value: "typst"},
			{Label: "Path", Value: outPath},
			{Label: "Title", Value: titleDefault},
			{Label: "Decode B64", Value: b64Val},
		},
		ActiveIdx: 1,
		Hint:      hint,
	}
}

func (a *AppState) openIOCExtractModal() {
	outPath := "motlhala_iocs.csv"
	if a.MitreFilter != "" {
		safe := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(a.MitreFilter), " ", "_"), ".", "_")
		outPath = fmt.Sprintf("motlhala_iocs_%s.csv", safe)
	}
	uniqueVal := "n"
	findingsVal := "n"
	if a.FindingsOnly {
		findingsVal = "y"
	}
	b64Val := "n"
	if a.ShowDecoded {
		b64Val = "y"
	}
	a.Modal = &ModalState{
		Kind:  ModalIOCExtract,
		Title: "Extract Specific IOCs to CSV",
		Fields: []FormField{
			{Label: "IOC Types", Value: "fqdn,ip"},
			{Label: "Output CSV", Value: outPath},
			{Label: "Unique Only", Value: uniqueVal},
			{Label: "Findings Only", Value: findingsVal},
			{Label: "MITRE Filter", Value: a.MitreFilter},
			{Label: "Decode B64", Value: b64Val},
			{Label: "Hosts", Value: strings.Join(a.FocusHosts, ",")},
		},
		ActiveIdx: 0,
		Hint:      "Types: fqdn,ip,url,host,cred,artifact,network,all  Flags: y/n  Hosts: csv",
	}
}

func (a *AppState) openHostPickerModal() {
	if len(a.AvailableHosts) == 0 {
		a.StatusMsg = "No named hosts found in DB"
		return
	}
	draft := make(map[string]bool, len(a.FocusHosts))
	for _, h := range a.FocusHosts {
		draft[strings.ToLower(h)] = true
	}
	a.HostPickerDraft = draft
	a.HostPickerIdx = 0
	a.HostPickerScroll = 0
	a.Modal = &ModalState{
		Kind:  ModalHostPicker,
		Title: "Focus Hosts",
	}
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
	if m.Kind == ModalHostPicker {
		switch ke.Kind {
		case KeyEsc:
			a.Modal = nil
		case KeyUp:
			a.HostPickerIdx = maxInt(0, a.HostPickerIdx-1)
		case KeyDown:
			if len(a.AvailableHosts) > 0 {
				a.HostPickerIdx = minInt(len(a.AvailableHosts)-1, a.HostPickerIdx+1)
			}
		case KeyRune:
			switch ke.Rune {
			case 'k':
				a.HostPickerIdx = maxInt(0, a.HostPickerIdx-1)
			case 'j':
				if len(a.AvailableHosts) > 0 {
					a.HostPickerIdx = minInt(len(a.AvailableHosts)-1, a.HostPickerIdx+1)
				}
			case ' ':
				if a.HostPickerIdx >= 0 && a.HostPickerIdx < len(a.AvailableHosts) {
					key := strings.ToLower(a.AvailableHosts[a.HostPickerIdx].Host)
					if a.HostPickerDraft == nil {
						a.HostPickerDraft = make(map[string]bool)
					}
					if a.HostPickerDraft[key] {
						delete(a.HostPickerDraft, key)
					} else {
						a.HostPickerDraft[key] = true
					}
				}
			case 'a':
				a.HostPickerDraft = make(map[string]bool)
			}
		case KeyEnter:
			var picked []string
			for _, hs := range a.AvailableHosts {
				if a.HostPickerDraft[strings.ToLower(hs.Host)] {
					picked = append(picked, hs.Host)
				}
			}
			if len(picked) == 0 || len(picked) == len(a.AvailableHosts) {
				a.FocusHosts = nil
				a.StatusMsg = "Host focus: ALL HOSTS"
			} else {
				a.FocusHosts = picked
				a.StatusMsg = "Focused hosts: " + strings.Join(picked, ", ")
			}
			a.Modal = nil
			a.SelectedEventIdx = 0
			a.EventScroll = 0
			a.requestEventsRefresh(q, 0)
			a.requestRefresh(q, 0)
			a.requestMitreRefresh(q)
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
	case ModalEventFilter:
		a.EventQuery = field(0)
		a.Modal = nil
		a.StatusMsg = "Searching events..."
		a.requestEventsRefresh(q, 0)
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
	case ModalExtract:
		scope := strings.ToLower(field(0))
		format := strings.ToLower(field(1))
		outPath := field(2)
		title := field(3)
		includeDecoded := !strings.HasPrefix(strings.ToLower(field(4)), "n")
		if scope == "" {
			scope = "leadup"
		}
		if format == "" {
			format = "typst"
		}
		evID := 0
		if a.Leadup != nil {
			evID = a.Leadup.Target.ID
		} else if len(a.Events) > 0 && a.SelectedEventIdx < len(a.Events) {
			evID = a.Events[a.SelectedEventIdx].ID
		}
		nodeID := 0
		if a.Detail != nil {
			nodeID = a.Detail.Node.ID
		}
		var pinned []int
		if scope == "pinned" {
			for id, ok := range a.PinnedEvents {
				if ok {
					pinned = append(pinned, id)
				}
			}
			sort.Ints(pinned)
		}
		res, err := rpc.ExportExtract(scope, format, outPath, title, evID, pinned, nodeID, a.FocusHosts, includeDecoded)
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Extract error: " + err.Error()
			return
		}
		a.StatusMsg = fmt.Sprintf("Extracted %d item(s) -> %s", res.Count, res.Path)
	case ModalIOCExtract:
		iocTypes := field(0)
		outPath := field(1)
		unique := strings.HasPrefix(strings.ToLower(field(2)), "y")
		findingsOnly := strings.HasPrefix(strings.ToLower(field(3)), "y")
		mitreFilter := field(4)
		includeDecoded := !strings.HasPrefix(strings.ToLower(field(5)), "n")
		var hostsFilter []string
		for _, tok := range strings.Split(field(6), ",") {
			if c := strings.TrimSpace(tok); c != "" {
				hostsFilter = append(hostsFilter, c)
			}
		}
		if iocTypes == "" {
			iocTypes = "fqdn,ip"
		}
		if outPath == "" {
			outPath = "motlhala_iocs.csv"
		}
		res, err := rpc.ExportIOCs(iocTypes, outPath, unique, findingsOnly, mitreFilter, a.EventQuery, hostsFilter, includeDecoded)
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "IOC extract error: " + err.Error()
			return
		}
		a.StatusMsg = fmt.Sprintf("Extracted %d IOC row(s) [%s] -> %s", res.Count, strings.Join(res.IOCTypes, ","), res.Path)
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

func (a *AppState) cyclePane(dir int) {
	if a.ActiveView == ViewEvents {
		if a.FocusPane == PaneEventList {
			a.FocusPane = PaneLeadup
		} else {
			a.FocusPane = PaneEventList
		}
		return
	}
	if a.ActiveView == ViewMitre {
		if a.FocusPane == PaneMitreTactics {
			a.FocusPane = PaneMitreTechs
		} else {
			a.FocusPane = PaneMitreTactics
		}
		return
	}
	cur := 0
	if a.FocusPane == PaneGraph {
		cur = 1
	} else if a.FocusPane == PaneInspector {
		cur = 2
	}
	nxt := (cur + dir + 3) % 3
	a.FocusPane = PaneID(nxt)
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
		a.cyclePane(1)
	case KeyShiftTab, KeyLeft:
		a.cyclePane(-1)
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
		if a.ActiveView == ViewMitre {
			if a.FocusPane == PaneMitreTactics {
				if a.SelectedTacticIdx <= 0 || a.SelectedTacticIdx > len(a.Mitre.Tactics) {
					a.MitreFilter = ""
					a.StatusMsg = "Showing all Events (MITRE filter cleared)"
				} else {
					a.MitreFilter = a.Mitre.Tactics[a.SelectedTacticIdx-1].Tactic
					a.StatusMsg = "Filtered Events by ATT&CK tactic: " + a.MitreFilter
				}
				a.ActiveView = ViewEvents
				a.FocusPane = PaneEventList
				a.requestEventsRefresh(q, 0)
				return
			}
			techs := a.filteredMitreTechs()
			if len(techs) > 0 && a.SelectedTechIdx >= 0 && a.SelectedTechIdx < len(techs) {
				tech := techs[a.SelectedTechIdx]
				a.MitreFilter = tech.ID
				a.StatusMsg = fmt.Sprintf("Filtered Events by %s (%s)", tech.ID, tech.Name)
				a.ActiveView = ViewEvents
				a.FocusPane = PaneEventList
				a.requestEventsRefresh(q, 0)
			}
			return
		}
		if a.ActiveView == ViewEvents {
			if a.FocusPane == PaneEventList {
				a.FocusPane = PaneLeadup
				a.requestSelectedLeadup(q)
			} else if a.FocusPane == PaneLeadup && a.Leadup != nil && a.LeadupSelIdx >= 0 && a.LeadupSelIdx < len(a.Leadup.Steps) {
				st := a.Leadup.Steps[a.LeadupSelIdx]
				if !st.IsTarget {
					a.jumpToEventID(st.EventID, true, q)
				}
			}
			return
		}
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
		case '1':
			a.ActiveView = ViewEvents
			a.FocusPane = PaneEventList
			if len(a.Events) == 0 && !a.LoadingEvents {
				a.requestEventsRefresh(q, 0)
			}
		case '2':
			a.ActiveView = ViewGraph
			a.FocusPane = PaneNodes
			if len(a.Nodes) == 0 && !a.LoadingList {
				a.requestRefresh(q, 0)
			}
		case '3':
			if a.ActiveView == ViewMitre {
				a.cyclePane(1)
			} else {
				a.ActiveView = ViewMitre
				a.FocusPane = PaneMitreTactics
				if len(a.Mitre.Techniques) == 0 && !a.LoadingMitre {
					a.requestMitreRefresh(q)
				}
			}
		case 'M':
			if a.ActiveView == ViewEvents && a.MitreFilter != "" {
				a.MitreFilter = ""
				a.StatusMsg = "Cleared MITRE ATT&CK filter"
				a.requestEventsRefresh(q, 0)
			} else {
				a.ActiveView = ViewMitre
				a.FocusPane = PaneMitreTactics
				if len(a.Mitre.Techniques) == 0 && !a.LoadingMitre {
					a.requestMitreRefresh(q)
				}
			}
		case 'F':
			if a.ActiveView == ViewMitre {
				tac := ""
				if a.FocusPane == PaneMitreTechs {
					techs := a.filteredMitreTechs()
					if len(techs) > 0 && a.SelectedTechIdx >= 0 && a.SelectedTechIdx < len(techs) {
						tac = techs[a.SelectedTechIdx].Tactic
					}
				} else if a.SelectedTacticIdx > 0 && a.SelectedTacticIdx <= len(a.Mitre.Tactics) {
					tac = a.Mitre.Tactics[a.SelectedTacticIdx-1].Tactic
				}
				a.MitreFilter = tac
				if tac == "" {
					a.StatusMsg = "Showing all Events (MITRE filter cleared)"
				} else {
					a.StatusMsg = "Filtered Events by ATT&CK tactic: " + tac
				}
				a.ActiveView = ViewEvents
				a.FocusPane = PaneEventList
				a.requestEventsRefresh(q, 0)
			}
		case 'j':
			a.moveSelection(q, 1)
		case 'k':
			a.moveSelection(q, -1)
		case 'h':
			a.cyclePane(-1)
		case 'l':
			a.cyclePane(1)
		case 'g':
			a.jumpToEdge(q, false)
		case 'G':
			a.jumpToEdge(q, true)
		case ' ':
			if a.ActiveView == ViewEvents {
				evID := 0
				if a.FocusPane == PaneLeadup && a.Leadup != nil && a.LeadupSelIdx >= 0 && a.LeadupSelIdx < len(a.Leadup.Steps) {
					evID = a.Leadup.Steps[a.LeadupSelIdx].EventID
				} else if len(a.Events) > 0 && a.SelectedEventIdx >= 0 && a.SelectedEventIdx < len(a.Events) {
					evID = a.Events[a.SelectedEventIdx].ID
				}
				if evID > 0 {
					if a.PinnedEvents == nil {
						a.PinnedEvents = make(map[int]bool)
					}
					if a.PinnedEvents[evID] {
						delete(a.PinnedEvents, evID)
						a.StatusMsg = fmt.Sprintf("Unpinned event #%d (%d pinned)", evID, len(a.PinnedEvents))
					} else {
						a.PinnedEvents[evID] = true
						a.StatusMsg = fmt.Sprintf("Pinned event #%d (%d pinned) — press x to extract", evID, len(a.PinnedEvents))
					}
				}
			}
		case 'c':
			if a.ActiveView == ViewEvents {
				a.PinnedEvents = make(map[int]bool)
				a.StatusMsg = "Cleared pinned events"
			} else {
				curIdx := 0
				for i, tf := range graphTypeCycle {
					if tf == a.TypeFilter {
						curIdx = i
						break
					}
				}
				a.TypeFilter = graphTypeCycle[(curIdx+1)%len(graphTypeCycle)]
				lbl := a.TypeFilter
				if lbl == "" {
					lbl = "ALL"
				}
				a.StatusMsg = "Filter type: " + strings.ToUpper(lbl)
				a.requestRefresh(q, 0)
			}
		case 'f':
			if a.ActiveView == ViewEvents {
				a.FindingsOnly = !a.FindingsOnly
				if a.FindingsOnly {
					a.StatusMsg = "Showing findings only"
				} else {
					a.StatusMsg = "Showing all events"
				}
				a.requestEventsRefresh(q, 0)
			}
		case 'b':
			if a.ActiveView == ViewEvents {
				if len(a.EventHistory) > 0 {
					prev := a.EventHistory[len(a.EventHistory)-1]
					a.EventHistory = a.EventHistory[:len(a.EventHistory)-1]
					a.jumpToEventID(prev, false, q)
				}
			} else if len(a.History) > 0 {
				prev := a.History[len(a.History)-1]
				a.History = a.History[:len(a.History)-1]
				a.pivotToNodeID(prev, false, q)
			}
		case 'r':
			keepEv := 0
			if a.Leadup != nil {
				keepEv = a.Leadup.Target.ID
			}
			keepNode := 0
			if a.Detail != nil {
				keepNode = a.Detail.Node.ID
			}
			a.StatusMsg = "Reloading database..."
			a.requestEventsRefresh(q, keepEv)
			a.requestRefresh(q, keepNode)
			a.requestMitreRefresh(q)
		case 'x':
			a.openExtractModal()
		case 'i':
			a.openIOCExtractModal()
		case 'H':
			a.openHostPickerModal()
		case 'B':
			a.ShowDecoded = !a.ShowDecoded
			a.cachedInspLines = nil
			if a.ShowDecoded {
				a.StatusMsg = "Decoded Base64 display: ON"
			} else {
				a.StatusMsg = "Decoded Base64 display: OFF"
			}
		case '/':
			if a.ActiveView == ViewEvents {
				a.Modal = &ModalState{
					Kind:   ModalEventFilter,
					Title:  "Search Events (Full DB)",
					Fields: []FormField{{Label: "Query", Value: a.EventQuery}},
					Hint:   "Matches event text, host, source, rule, or note. Empty shows all.",
				}
			} else {
				a.Modal = &ModalState{
					Kind:   ModalFilter,
					Title:  "Filter Nodes",
					Fields: []FormField{{Label: "Query", Value: a.QueryFilter}},
					Hint:   "Matches label, type, or note across the full DB. Empty clears filter.",
				}
			}
		case '?':
			a.Modal = &ModalState{Kind: ModalHelp, Title: "Keybindings Help"}
		// Graph-specific keys
		case 'E':
			if a.ActiveView == ViewGraph {
				a.InspectorTab = TabEvents
				a.InspScroll = 0
			}
		case 'T':
			if a.ActiveView == ViewGraph {
				a.InspectorTab = TabTraces
				a.InspScroll = 0
			}
		case 'P':
			if a.ActiveView == ViewGraph {
				a.InspectorTab = TabPaths
				a.InspScroll = 0
			}
		case 'I':
			if a.ActiveView == ViewGraph {
				a.InspectorTab = TabInfo
				a.InspScroll = 0
			}
		case '0':
			if a.ActiveView == ViewGraph {
				a.TypeFilter = ""
				a.requestRefresh(q, 0)
			}
		case 'a':
			if a.ActiveView == ViewGraph {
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
			}
		case 'e':
			if a.ActiveView == ViewGraph && a.Detail != nil {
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
			}
		case 'v':
			if a.ActiveView == ViewGraph && a.Detail != nil {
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
			}
		case 't':
			if a.ActiveView == ViewGraph && a.Detail != nil {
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
			}
		case 'p':
			if a.ActiveView == ViewGraph && a.Detail != nil {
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
			}
		case 'n':
			if a.ActiveView == ViewGraph && a.Detail != nil {
				a.Modal = &ModalState{
					Kind:   ModalNote,
					Title:  "Edit Note for " + a.Detail.Node.Label,
					Fields: []FormField{{Label: "Note", Value: a.Detail.Node.Notes}},
					Hint:   "Persisted across --rescan.",
				}
			}
		case 'd':
			if a.ActiveView == ViewGraph {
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
			}
		}
	}
}

func (a *AppState) moveSelection(q *rpcQueues, delta int) {
	switch a.FocusPane {
	case PaneEventList:
		if len(a.Events) == 0 {
			return
		}
		next := maxInt(0, minInt(len(a.Events)-1, a.SelectedEventIdx+delta))
		if next != a.SelectedEventIdx {
			a.SelectedEventIdx = next
			a.requestSelectedLeadup(q)
		}
	case PaneLeadup:
		if a.Leadup == nil || len(a.Leadup.Steps) == 0 {
			return
		}
		a.LeadupSelIdx = maxInt(0, minInt(len(a.Leadup.Steps)-1, a.LeadupSelIdx+delta))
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
	case PaneMitreTactics:
		maxIdx := len(a.Mitre.Tactics)
		next := maxInt(0, minInt(maxIdx, a.SelectedTacticIdx+delta))
		if next != a.SelectedTacticIdx {
			a.SelectedTacticIdx = next
			a.SelectedTechIdx = 0
			a.TechScroll = 0
		}
	case PaneMitreTechs:
		techs := a.filteredMitreTechs()
		if len(techs) == 0 {
			return
		}
		a.SelectedTechIdx = maxInt(0, minInt(len(techs)-1, a.SelectedTechIdx+delta))
	}
}

func (a *AppState) jumpToEdge(q *rpcQueues, toEnd bool) {
	switch a.FocusPane {
	case PaneEventList:
		if len(a.Events) == 0 {
			return
		}
		next := 0
		if toEnd {
			next = len(a.Events) - 1
		}
		if next != a.SelectedEventIdx {
			a.SelectedEventIdx = next
			a.requestSelectedLeadup(q)
		}
	case PaneLeadup:
		if a.Leadup == nil || len(a.Leadup.Steps) == 0 {
			return
		}
		if toEnd {
			a.LeadupSelIdx = len(a.Leadup.Steps) - 1
		} else {
			a.LeadupSelIdx = 0
		}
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
	case PaneMitreTactics:
		next := 0
		if toEnd {
			next = len(a.Mitre.Tactics)
		}
		if next != a.SelectedTacticIdx {
			a.SelectedTacticIdx = next
			a.SelectedTechIdx = 0
			a.TechScroll = 0
		}
	case PaneMitreTechs:
		techs := a.filteredMitreTechs()
		if len(techs) == 0 {
			return
		}
		if toEnd {
			a.SelectedTechIdx = len(techs) - 1
		} else {
			a.SelectedTechIdx = 0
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
		leadupReqCh: make(chan int, 1),
		cmdReqCh:    make(chan rpcCmd, 8),
	}
	rpcResCh := make(chan rpcResult, 16)
	stopWorker := make(chan struct{})
	workerDone := make(chan struct{})

	runCmd := func(cmd rpcCmd) rpcResult {
		switch cmd.kind {
		case cmdRefresh:
			sum, err := rpc.Summary(cmd.hosts)
			if err != nil {
				return rpcResult{kind: resRefresh, seq: cmd.seq, err: err}
			}
			nodes, err := rpc.ListNodes(cmd.nodeType, cmd.query, cmd.hosts, cmd.limit)
			if err != nil {
				return rpcResult{kind: resRefresh, seq: cmd.seq, err: err}
			}
			hostsList, _ := rpc.ListHosts()
			return rpcResult{kind: resRefresh, seq: cmd.seq, summary: sum, nodes: nodes, hosts: hostsList, keepNodeID: cmd.keepNodeID}
		case cmdListEvents:
			evRes, err := rpc.ListEvents(cmd.evQuery, "", cmd.hosts, cmd.mitreFilter, cmd.findingsOnly, cmd.limit, 0)
			if err != nil {
				return rpcResult{kind: resEvents, seq: cmd.seq, err: err}
			}
			return rpcResult{kind: resEvents, seq: cmd.seq, evList: evRes, keepEventID: cmd.keepEventID}
		case cmdMitreBreakdown:
			mb, err := rpc.MitreBreakdown(cmd.hosts)
			return rpcResult{kind: resMitreBreakdown, seq: cmd.seq, mitre: mb, err: err}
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
			// Prioritize explicit commands (refresh, list_events, find_paths) over speculative fetches.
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
			case evID := <-q.leadupReqCh:
				lu, err := rpc.EventLeadup(evID)
				if !sendRes(rpcResult{kind: resLeadup, eventID: evID, leadup: lu, err: err}) {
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
		ActiveView:   ViewEvents,
		FocusPane:    PaneEventList,
		InspectorTab: TabEvents,
		ShowDecoded:  true,
		PinnedEvents: make(map[int]bool),
		LeadupCache:  make(map[int]*EventLeadup),
		DetailCache:  make(map[int]*NodeDetail),
	}
	// Render immediately, then load Events + Summary/Graph + MITRE ATT&CK in parallel asynchronously.
	app.requestEventsRefresh(q, 0)
	app.requestRefresh(q, 0)
	app.requestMitreRefresh(q)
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
			case resEvents:
				if res.seq != app.eventRefreshSeq {
					break
				}
				app.LoadingEvents = false
				if res.err != nil {
					app.StatusMsg = "Error loading events: " + res.err.Error()
					dirty = true
					break
				}
				app.Events = res.evList.Events
				app.TotalEventsMatched = res.evList.Total
				if len(app.Events) == 0 {
					app.SelectedEventIdx = 0
					app.Leadup = nil
					app.LoadingLeadupID = 0
					dirty = true
					break
				}
				found := false
				if res.keepEventID > 0 {
					for i, ev := range app.Events {
						if ev.ID == res.keepEventID {
							app.SelectedEventIdx = i
							found = true
							break
						}
					}
				}
				if !found {
					if app.SelectedEventIdx >= len(app.Events) {
						app.SelectedEventIdx = len(app.Events) - 1
					}
					if app.SelectedEventIdx < 0 {
						app.SelectedEventIdx = 0
					}
				}
				app.requestSelectedLeadup(q)
				dirty = true

			case resLeadup:
				if res.err != nil {
					if app.LoadingLeadupID == res.eventID {
						app.LoadingLeadupID = 0
					}
					app.StatusMsg = "Error loading lead-up trace: " + res.err.Error()
					dirty = true
					break
				}
				if res.leadup != nil {
					if len(app.LeadupCache) >= 128 {
						app.LeadupCache = make(map[int]*EventLeadup)
					}
					app.LeadupCache[res.eventID] = res.leadup
				}
				if app.LoadingLeadupID == res.eventID ||
					(len(app.Events) > 0 && app.SelectedEventIdx >= 0 && app.SelectedEventIdx < len(app.Events) && app.Events[app.SelectedEventIdx].ID == res.eventID) {
					app.applyLeadup(res.leadup)
					dirty = true
				}

			case resRefresh:
				if res.seq != app.refreshSeq {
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
				if res.hosts != nil {
					app.AvailableHosts = res.hosts
				}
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
				if app.ActiveView == ViewGraph {
					app.requestSelectedDetail(q)
				}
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

			case resMitreBreakdown:
				if res.seq != app.mitreSeq {
					break
				}
				app.LoadingMitre = false
				if res.err != nil {
					app.StatusMsg = "Error loading MITRE ATT&CK breakdown: " + res.err.Error()
					dirty = true
					break
				}
				app.Mitre = res.mitre
				if app.SelectedTacticIdx > len(app.Mitre.Tactics) {
					app.SelectedTacticIdx = 0
				}
				techs := app.filteredMitreTechs()
				if len(techs) == 0 {
					app.SelectedTechIdx = 0
				} else if app.SelectedTechIdx >= len(techs) {
					app.SelectedTechIdx = len(techs) - 1
				}
				dirty = true
			}
		}

		if dirty && !app.Quit {
			_, _ = os.Stdout.WriteString(RenderScreen(app, w, h))
		}
	}
}
