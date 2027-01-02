package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
	cmdNetEnum
	cmdDBQueries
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
	includeNoise bool
	verifiedOnly bool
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
	resNetEnum
	resDBQueries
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

	// resNetEnum
	netEnum NetEnumBreakdown

	// resDBQueries
	dbQueries DBQueryBreakdown

	err error
}

type leadupReq struct {
	eventID      int
	includeNoise bool
}

type rpcQueues struct {
	detailReqCh chan int
	leadupReqCh chan leadupReq
	cmdReqCh    chan rpcCmd
}

func enqueueLatestLeadup(ch chan leadupReq, req leadupReq) {
	if ch == nil {
		return
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- req:
	default:
	}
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
		enqueueLatestLeadup(q.leadupReqCh, leadupReq{eventID: eventID, includeNoise: a.ShowNoise})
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
			includeNoise: a.ShowNoise,
			verifiedOnly: a.VerifiedOnly,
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

func (a *AppState) requestNetEnumRefresh(q *rpcQueues) {
	a.netEnumSeq++
	a.LoadingNetEnum = true
	if q != nil {
		enqueueCmd(q.cmdReqCh, rpcCmd{
			kind:         cmdNetEnum,
			seq:          a.netEnumSeq,
			hosts:        append([]string(nil), a.FocusHosts...),
			includeNoise: a.ShowNoise,
			verifiedOnly: a.VerifiedOnly,
		})
	}
}

func (a *AppState) requestDBQueriesRefresh(q *rpcQueues) {
	a.dbQueriesSeq++
	a.LoadingDBQueries = true
	if q != nil {
		enqueueCmd(q.cmdReqCh, rpcCmd{
			kind:         cmdDBQueries,
			seq:          a.dbQueriesSeq,
			hosts:        append([]string(nil), a.FocusHosts...),
			includeNoise: a.ShowNoise,
			verifiedOnly: a.VerifiedOnly,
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

func editTextWithCursor(val string, cursor int, ke KeyEvent) (string, int, bool) {
	r := []rune(val)
	cur := clampCursor(val, cursor)
	switch ke.Kind {
	case KeyLeft:
		if cur > 0 {
			cur--
		}
		return val, cur, true
	case KeyRight:
		if cur < len(r) {
			cur++
		}
		return val, cur, true
	case KeyHome, KeyCtrlA:
		return val, 0, true
	case KeyEnd, KeyCtrlE:
		return val, len(r), true
	case KeyBackspace:
		if cur > 0 {
			r = append(r[:cur-1], r[cur:]...)
			return string(r), cur - 1, true
		}
		return val, cur, true
	case KeyDelete:
		if cur < len(r) {
			r = append(r[:cur], r[cur+1:]...)
			return string(r), cur, true
		}
		return val, cur, true
	case KeyCtrlU:
		if cur > 0 {
			r = r[cur:]
			return string(r), 0, true
		}
		return val, cur, true
	case KeyCtrlK:
		if cur < len(r) {
			r = r[:cur]
			return string(r), cur, true
		}
		return val, cur, true
	case KeyRune:
		if ke.Rune >= 32 {
			r = append(r[:cur], append([]rune{ke.Rune}, r[cur:]...)...)
			return string(r), cur + 1, true
		}
	}
	return val, cur, false
}

var knownExtractExts = []string{".pdf", ".typ", ".markdown", ".md", ".csv", ".json"}

func replaceExtractExt(path, newExt string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "motlhala_extract" + newExt
	}
	low := strings.ToLower(trimmed)
	for _, ext := range knownExtractExts {
		if strings.HasSuffix(low, ext) {
			return trimmed[:len(trimmed)-len(ext)] + newExt
		}
	}
	return trimmed + newExt
}

func (a *AppState) defaultExtractStemAndTitle(scope string) (string, string) {
	switch scope {
	case "pinned":
		return "motlhala_pinned", fmt.Sprintf("Pinned Events (%d)", len(a.PinnedEvents))
	case "node_traces":
		if a.Detail != nil {
			safeLbl := strings.ReplaceAll(strings.ReplaceAll(a.Detail.Node.Label, "/", "_"), " ", "_")
			return fmt.Sprintf("traces_%s", safeLbl), fmt.Sprintf("Traces for %s", a.Detail.Node.NodeKey)
		}
		return "motlhala_traces", "Node Traces Extract"
	case "leadup":
		if a.Leadup != nil {
			return fmt.Sprintf("trace_event_%d", a.Leadup.Target.ID), fmt.Sprintf("Event #%d Lead-Up Trace", a.Leadup.Target.ID)
		}
		if len(a.Events) > 0 && a.SelectedEventIdx < len(a.Events) {
			ev := a.Events[a.SelectedEventIdx]
			return fmt.Sprintf("trace_event_%d", ev.ID), fmt.Sprintf("Event #%d Lead-Up Trace", ev.ID)
		}
		return "motlhala_leadup", "Event Lead-Up Trace"
	case "endpoints":
		if len(a.FocusHosts) == 1 {
			safeH := strings.ReplaceAll(strings.ReplaceAll(a.FocusHosts[0], "/", "_"), " ", "_")
			return "endpoints_" + safeH, "Contacted Endpoints — " + a.FocusHosts[0]
		}
		return "motlhala_endpoints", "Contacted Endpoints Scope"
	case "credentials":
		if len(a.FocusHosts) == 1 {
			safeH := strings.ReplaceAll(strings.ReplaceAll(a.FocusHosts[0], "/", "_"), " ", "_")
			return "creds_" + safeH, "Credentials — " + a.FocusHosts[0]
		}
		return "motlhala_credentials", "Credentials Scope"
	default:
		return "motlhala_case", "Motlhala Case Extract"
	}
}

func (a *AppState) openCSVColumnsModal(schema string, returnTo ModalKind) {
	defs := defaultCSVColumnsForSchema(schema)
	var items []csvColItem
	if saved := a.CSVColSelections[schema]; len(saved) > 0 {
		items = make([]csvColItem, len(saved))
		copy(items, saved)
	} else {
		items = make([]csvColItem, len(defs))
		for i, name := range defs {
			items[i] = csvColItem{Name: name, Enabled: true}
		}
	}
	a.CSVColPickerSchema = schema
	a.CSVColPickerReturn = returnTo
	a.CSVColPickerItems = items
	a.CSVColPickerIdx = 0
	a.CSVColPickerScroll = 0
	a.Modal = &ModalState{
		Kind:  ModalCSVColumns,
		Title: "CSV Columns — Select & Order",
	}
}

func (a *AppState) reopenExtractModal() {
	a.Modal = &ModalState{
		Kind:  ModalExtract,
		Title: "Extract Findings & Report",
	}
}

func (a *AppState) reopenIOCExtractModal() {
	a.Modal = &ModalState{
		Kind:  ModalIOCExtract,
		Title: "Extract Evidence / IOCs to CSV",
	}
}

func (a *AppState) returnFromCSVColumnsModal() {
	switch a.CSVColPickerReturn {
	case ModalIOCExtract:
		a.reopenIOCExtractModal()
	default:
		a.reopenExtractModal()
	}
}

func (a *AppState) openExtractModal() {
	scopeIdx := 3 // "case"
	formatIdx := 0 // "pdf"
	if len(a.PinnedEvents) > 0 {
		scopeIdx = 1 // "pinned"
	} else if a.ActiveView == ViewNetEnum {
		scopeIdx = 4 // "endpoints"
		formatIdx = 3 // "csv"
	} else if a.ActiveView == ViewGraph && a.InspectorTab == TabTraces && a.Detail != nil && len(a.Detail.Traces) > 0 {
		scopeIdx = 2 // "node_traces"
	} else if a.ActiveView == ViewEvents && (a.Leadup != nil || len(a.Events) > 0) {
		scopeIdx = 0 // "leadup"
	}
	stem, titleDefault := a.defaultExtractStemAndTitle(extractScopeOptions[scopeIdx].key)
	outPath := stem + extractFormatOptions[formatIdx].ext

	a.ExtractRowIdx = 1
	a.ExtractScopeIdx = scopeIdx
	a.ExtractFormatIdx = formatIdx
	a.ExtractPath = outPath
	a.ExtractPathCursor = len([]rune(outPath))
	a.ExtractPathCustom = false
	a.ExtractTitle = titleDefault
	a.ExtractTitleCursor = len([]rune(titleDefault))
	a.ExtractTitleCustom = false
	a.ExtractIncludeCards = true
	a.ExtractIncludeTable = true
	a.ExtractIncludeDecoded = a.ShowDecoded
	a.ExtractIncludeMitre = true
	a.ExtractIncludeNotes = true
	a.ExtractVerifiedOnly = a.VerifiedOnly

	a.Modal = &ModalState{
		Kind:  ModalExtract,
		Title: "Extract Findings & Report",
	}
}

func (a *AppState) openIOCExtractModal() {
	outPath := "motlhala_iocs.csv"
	if a.MitreFilter != "" {
		safe := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(a.MitreFilter), " ", "_"), ".", "_")
		outPath = fmt.Sprintf("motlhala_iocs_%s.csv", safe)
	}
	a.IOCPickerIdx = 0
	a.IOCPickerChecks = map[string]bool{
		"net_ip_fqdn": true,
	}
	a.IOCPickerPath = outPath
	a.IOCPickerUnique = false
	a.IOCPickerFindingsOnly = a.FindingsOnly
	a.IOCPickerVerifiedOnly = a.VerifiedOnly
	a.IOCPickerDecodeB64 = a.ShowDecoded
	a.IOCPickerEditingPath = false
	a.Modal = &ModalState{
		Kind:  ModalIOCExtract,
		Title: "Extract Evidence / IOCs to CSV",
	}
}

func (a *AppState) openEventDetailModal(rpc *RPCClient, eventID int) {
	if eventID <= 0 {
		return
	}
	var det *EventDetail
	if rpc != nil {
		var err error
		det, err = rpc.EventDetail(eventID)
		if err != nil {
			a.StatusMsg = "Error loading event detail: " + err.Error()
			return
		}
	}
	// Fallback from in-memory Leadup/Events slice (e.g. unit tests or offline preview)
	if det == nil {
		if a.Leadup != nil {
			for _, st := range a.Leadup.Steps {
				if st.EventID == eventID {
					det = &EventDetail{
						Event: EventListItem{
							ID:              st.EventID,
							TS:              st.TS,
							Host:            st.Host,
							User:            st.User,
							Source:          st.Source,
							File:            st.File,
							LineNo:          st.LineNo,
							Text:            st.Text,
							DecodedText:     st.DecodedText,
							Notes:           st.Notes,
							Severity:        st.Severity,
							RuleName:        st.RuleName,
							Category:        st.Category,
							MitreTechniques: st.MitreTechniques,
							MitreTactics:    st.MitreTactics,
							MitreURLs:       st.MitreURLs,
							MitreAttack:     st.MitreAttack,
						},
					}
					if st.RuleName != "" || len(st.MitreAttack) > 0 {
						det.Findings = []EventFindingDetail{{
							RuleName:    st.RuleName,
							Category:    st.Category,
							Severity:    st.Severity,
							MitreAttack: st.MitreAttack,
						}}
					}
					break
				}
			}
		}
		if det == nil {
			for _, ev := range a.Events {
				if ev.ID == eventID {
					det = &EventDetail{Event: ev}
					break
				}
			}
		}
	}
	if det == nil {
		a.StatusMsg = fmt.Sprintf("Event #%d not found", eventID)
		return
	}
	a.EventDetail = det
	a.EventDetailScroll = 0
	a.Modal = &ModalState{
		Kind:  ModalEventDetail,
		Title: fmt.Sprintf("Event #%d Detail", det.Event.ID),
	}
}

func (a *AppState) focusedEventID() int {
	if a.ActiveView != ViewEvents {
		return 0
	}
	if a.FocusPane == PaneLeadup && a.Leadup != nil && a.LeadupSelIdx >= 0 && a.LeadupSelIdx < len(a.Leadup.Steps) {
		return a.Leadup.Steps[a.LeadupSelIdx].EventID
	}
	if len(a.Events) > 0 && a.SelectedEventIdx >= 0 && a.SelectedEventIdx < len(a.Events) {
		return a.Events[a.SelectedEventIdx].ID
	}
	return 0
}

func formatEventDetailClipboardSummary(det *EventDetail) string {
	if det == nil {
		return ""
	}
	ev := det.Event
	var b strings.Builder
	fmt.Fprintf(&b, "Event #%d\n", ev.ID)
	fmt.Fprintf(&b, "Host: %s | User: %s | Time: %s | Source: %s\n", emptyDash(ev.Host), emptyDash(ev.User), emptyDash(ev.TS), emptyDash(ev.Source))
	st := ev.TriageStatus
	if st == "" {
		st = "active"
	}
	attr := "AUTOMATED"
	if ev.Verified {
		if ev.VerifiedAt != "" {
			attr = "VERIFIED (" + ev.VerifiedAt + ")"
		} else {
			attr = "VERIFIED"
		}
	}
	fmt.Fprintf(&b, "File: %s:%d | Status: %s | Attribution: %s\n", emptyDash(ev.File), ev.LineNo, strings.ToUpper(st), attr)
	if ev.MitreOverride != "" {
		fmt.Fprintf(&b, "MITRE Override: %s\n", ev.MitreOverride)
	}
	if len(ev.MitreAttack) > 0 {
		var refs []string
		for _, mr := range ev.MitreAttack {
			refs = append(refs, fmt.Sprintf("%s %s (%s)", mr.ID, mr.Name, mr.URL))
		}
		fmt.Fprintf(&b, "MITRE ATT&CK: %s\n", strings.Join(refs, "; "))
	}
	fmt.Fprintf(&b, "\nEvent Text:\n%s\n", ev.Text)
	if ev.DecodedText != "" {
		fmt.Fprintf(&b, "\nDecoded Base64:\n%s\n", ev.DecodedText)
	}
	if ev.Notes != "" {
		fmt.Fprintf(&b, "\nNotes:\n%s\n", ev.Notes)
	}
	return b.String()
}

func buildEventCopyItems(det *EventDetail) []copyItem {
	if det == nil {
		return nil
	}
	ev := det.Event
	items := []copyItem{
		{Label: "Event Text", Preview: sanitizeOneLine(ev.Text), Text: ev.Text},
	}
	if ev.DecodedText != "" {
		items = append(items, copyItem{Label: "Decoded Base64 Payload", Preview: sanitizeOneLine(ev.DecodedText), Text: ev.DecodedText})
	}
	var mitreLines []string
	seenM := make(map[string]bool)
	addRefs := func(refs []MitreRef) {
		for _, mr := range refs {
			if mr.ID == "" || seenM[mr.ID] {
				continue
			}
			seenM[mr.ID] = true
			line := mr.ID
			if mr.Name != "" {
				line += " " + mr.Name
			}
			if mr.Tactic != "" {
				line += " (" + mr.Tactic + ")"
			}
			if mr.URL != "" {
				line += " - " + mr.URL
			}
			mitreLines = append(mitreLines, line)
		}
	}
	addRefs(ev.MitreAttack)
	for _, f := range det.Findings {
		addRefs(f.MitreAttack)
	}
	if len(mitreLines) > 0 {
		mText := strings.Join(mitreLines, "\n")
		items = append(items, copyItem{Label: "MITRE ATT&CK References", Preview: sanitizeOneLine(mitreLines[0]), Text: mText})
	}
	if ev.Notes != "" {
		items = append(items, copyItem{Label: "Analyst Notes", Preview: sanitizeOneLine(ev.Notes), Text: ev.Notes})
	}
	sum := formatEventDetailClipboardSummary(det)
	items = append(items, copyItem{Label: "Full Event Summary", Preview: fmt.Sprintf("Event #%d (%s)", ev.ID, emptyDash(ev.Host)), Text: sum})
	return items
}

func (a *AppState) yankTextToClipboard(label, text string) {
	if text == "" {
		a.StatusMsg = "Nothing to copy for " + label
		return
	}
	method, err := clipboardCopyFn(text)
	if err != nil {
		a.StatusMsg = "Clipboard copy error: " + err.Error()
		return
	}
	a.StatusMsg = fmt.Sprintf("Copied %s (%d B) via %s", label, len(text), method)
}

func (a *AppState) openCopyPickerModal(det *EventDetail, returnTo ModalKind) {
	items := buildEventCopyItems(det)
	if len(items) == 0 {
		a.StatusMsg = "No event content available to copy"
		return
	}
	a.CopyPickerItems = items
	a.CopyPickerIdx = 0
	a.CopyPickerReturn = returnTo
	a.Modal = &ModalState{
		Kind:  ModalCopyPicker,
		Title: "Copy Event Content to Clipboard",
	}
}

func (a *AppState) reopenEditEventModal() {
	title := fmt.Sprintf("Edit Event #%d Attributes", a.EditEventID)
	if len(a.EditEventIDs) > 1 {
		title = fmt.Sprintf("Bulk Edit %d Event(s)", len(a.EditEventIDs))
	}
	a.Modal = &ModalState{
		Kind:  ModalEditEvent,
		Title: title,
	}
}

func (a *AppState) openBulkEditEventModal(eventIDs []int) {
	if len(eventIDs) == 0 {
		return
	}
	a.EditEventID = 0
	a.EditEventIDs = append([]int(nil), eventIDs...)
	a.EditEventHost = ""
	a.EditEventSource = ""
	a.EditEventLoc = ""
	a.EditEventRowIdx = 0
	a.EditEventStatusIdx = 0 // Keep
	a.EditEventSevIdx = 0    // Keep
	a.EditEventVerified = false
	a.EditEventVerifiedMode = 0 // Keep
	a.EditEventMitre = ""
	a.EditEventMitreAction = 0 // Keep
	a.EditEventNotes = ""
	a.EditEventNotesCursor = 0
	a.EditEventReturnDetail = false
	a.VisualSelectActive = false
	a.reopenEditEventModal()
}

func (a *AppState) commitVisualRangeToPins() int {
	if !a.VisualSelectActive {
		return 0
	}
	ids := a.selectedEventIDsForAction()
	if a.PinnedEvents == nil {
		a.PinnedEvents = make(map[int]bool)
	}
	for _, id := range ids {
		if id > 0 {
			a.PinnedEvents[id] = true
		}
	}
	a.VisualSelectActive = false
	return len(ids)
}

func collectMitreIDs(ev EventListItem, findings []EventFindingDetail) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id != "" && id != "NONE" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, mr := range ev.MitreAttack {
		add(mr.ID)
	}
	if len(out) == 0 && ev.MitreTechniques != "" {
		for _, tok := range strings.FieldsFunc(ev.MitreTechniques, func(r rune) bool {
			return r == ',' || r == ';' || r == ' '
		}) {
			if strings.HasPrefix(strings.ToUpper(tok), "T1") {
				add(tok)
			}
		}
	}
	if len(out) == 0 && len(findings) > 0 {
		for _, f := range findings {
			for _, mr := range f.MitreAttack {
				add(mr.ID)
			}
		}
	}
	return out
}

func (a *AppState) openEditEventModal(rpc *RPCClient, eventID int, returnDetail bool) {
	if eventID <= 0 {
		return
	}
	var ev EventListItem
	var detFindings []EventFindingDetail
	found := false
	if rpc != nil {
		if det, err := rpc.EventDetail(eventID); err == nil && det != nil {
			ev = det.Event
			detFindings = det.Findings
			found = true
		}
	}
	if !found && a.EventDetail != nil && a.EventDetail.Event.ID == eventID {
		ev = a.EventDetail.Event
		detFindings = a.EventDetail.Findings
		found = true
	}
	if !found {
		for _, item := range a.Events {
			if item.ID == eventID {
				ev = item
				found = true
				break
			}
		}
	}
	if !found {
		a.StatusMsg = fmt.Sprintf("Event #%d not found", eventID)
		return
	}
	statusIdx := 0
	for i, opt := range editStatusOptions {
		if strings.EqualFold(opt.key, ev.TriageStatus) {
			statusIdx = i
			break
		}
	}
	sevIdx := 0
	for i, opt := range editSeverityOptions {
		if strings.EqualFold(opt.key, ev.SeverityOverride) {
			sevIdx = i
			break
		}
	}
	loc := ""
	if ev.File != "" {
		loc = fmt.Sprintf("%s:%d", filepath.Base(ev.File), ev.LineNo)
	}
	var defIDs []string
	if strings.TrimSpace(ev.MitreOverride) == "" {
		defIDs = collectMitreIDs(ev, detFindings)
	} else {
		seen := make(map[string]bool)
		for _, f := range detFindings {
			for _, mr := range f.MitreAttack {
				id := strings.ToUpper(strings.TrimSpace(mr.ID))
				if id != "" && !seen[id] {
					seen[id] = true
					defIDs = append(defIDs, id)
				}
			}
		}
	}
	a.EditEventID = eventID
	a.EditEventIDs = nil
	a.EditEventHost = ev.Host
	a.EditEventSource = ev.Source
	a.EditEventLoc = loc
	a.EditEventRowIdx = 0
	a.EditEventStatusIdx = statusIdx
	a.EditEventSevIdx = sevIdx
	a.EditEventVerified = ev.Verified
	a.EditEventMitre = ev.MitreOverride
	a.EditEventDefaultMitre = strings.Join(defIDs, ", ")
	a.EditEventNotes = ev.Notes
	a.EditEventNotesCursor = len([]rune(ev.Notes))
	a.EditEventReturnDetail = returnDetail
	a.reopenEditEventModal()
}

func (a *AppState) openMitrePickerModal(rpc *RPCClient, eventID int, returnDetail bool) {
	if eventID <= 0 {
		return
	}
	if len(a.MitreCatalog) == 0 && rpc != nil {
		cat, err := rpc.MitreCatalog()
		if err != nil {
			a.StatusMsg = "Error loading MITRE catalog: " + err.Error()
			return
		}
		a.MitreCatalog = cat
	}
	var ev EventListItem
	var detFindings []EventFindingDetail
	found := false
	if a.EventDetail != nil && a.EventDetail.Event.ID == eventID {
		ev = a.EventDetail.Event
		detFindings = a.EventDetail.Findings
		found = true
	} else if rpc != nil {
		if det, err := rpc.EventDetail(eventID); err == nil && det != nil {
			ev = det.Event
			detFindings = det.Findings
			found = true
		}
	}
	if !found {
		for _, item := range a.Events {
			if item.ID == eventID {
				ev = item
				found = true
				break
			}
		}
	}
	if !found && a.Leadup != nil {
		for _, st := range a.Leadup.Steps {
			if st.EventID == eventID {
				ev = EventListItem{
					ID:              st.EventID,
					MitreOverride:   st.MitreOverride,
					MitreTechniques: st.MitreTechniques,
					MitreAttack:     st.MitreAttack,
				}
				found = true
				break
			}
		}
	}
	checks := make(map[string]bool)
	origAuto := make(map[string]bool)
	existing := strings.TrimSpace(ev.MitreOverride)
	curLabel := "none"
	dirty := false
	if strings.EqualFold(existing, "NONE") {
		curLabel = "NONE (cleared)"
		dirty = true
	} else if existing != "" {
		var ids []string
		for _, tok := range strings.Split(existing, ",") {
			if c := strings.ToUpper(strings.TrimSpace(tok)); c != "" {
				checks[c] = true
				ids = append(ids, c)
			}
		}
		if len(ids) > 0 {
			curLabel = "manual: " + strings.Join(ids, ", ")
		}
	} else {
		autoIDs := collectMitreIDs(ev, detFindings)
		for _, id := range autoIDs {
			checks[id] = true
			origAuto[id] = true
		}
		if len(autoIDs) > 0 {
			curLabel = "auto: " + strings.Join(autoIDs, ", ")
		}
	}
	a.MitrePickerEventID = eventID
	a.MitrePickerEventIDs = nil
	a.MitrePickerQuery = ""
	a.MitrePickerIdx = 0
	a.MitrePickerScroll = 0
	a.MitrePickerChecks = checks
	a.MitrePickerOrigAuto = origAuto
	a.MitrePickerCurrentLabel = curLabel
	a.MitrePickerHadInitial = len(checks) > 0
	a.MitrePickerDirty = dirty
	a.MitrePickerReturnDetail = returnDetail
	a.MitrePickerReturnEdit = false
	a.Modal = &ModalState{
		Kind:  ModalMitrePicker,
		Title: fmt.Sprintf("Change Marker — Event #%d", eventID),
	}
}

func (a *AppState) openBulkMitrePickerModal(rpc *RPCClient, eventIDs []int) {
	if len(eventIDs) == 0 {
		return
	}
	if len(a.MitreCatalog) == 0 && rpc != nil {
		cat, err := rpc.MitreCatalog()
		if err != nil {
			a.StatusMsg = "Error loading MITRE catalog: " + err.Error()
			return
		}
		a.MitreCatalog = cat
	}
	checks := make(map[string]bool)
	origAuto := make(map[string]bool)
	var appliedOrder []string
	seenApplied := make(map[string]bool)
	addApplied := func(id string, isAuto bool) {
		up := strings.ToUpper(strings.TrimSpace(id))
		if up == "" || up == "NONE" {
			return
		}
		checks[up] = true
		if isAuto {
			origAuto[up] = true
		}
		if !seenApplied[up] {
			seenApplied[up] = true
			appliedOrder = append(appliedOrder, up)
		}
	}
	evByID := make(map[int]EventListItem, len(a.Events))
	for _, it := range a.Events {
		evByID[it.ID] = it
	}
	if a.Leadup != nil {
		for _, st := range a.Leadup.Steps {
			if _, ok := evByID[st.EventID]; !ok {
				evByID[st.EventID] = EventListItem{
					ID:              st.EventID,
					MitreOverride:   st.MitreOverride,
					MitreTechniques: st.MitreTechniques,
					MitreAttack:     st.MitreAttack,
				}
			}
		}
	}
	fetched := 0
	for _, eid := range eventIDs {
		ev, ok := evByID[eid]
		if !ok && rpc != nil && fetched < 25 {
			fetched++
			if det, err := rpc.EventDetail(eid); err == nil && det != nil {
				ev = det.Event
				ok = true
			}
		}
		if !ok {
			continue
		}
		ov := strings.TrimSpace(ev.MitreOverride)
		if strings.EqualFold(ov, "NONE") {
			continue
		}
		if ov != "" {
			for _, tok := range strings.Split(ov, ",") {
				addApplied(tok, false)
			}
		} else {
			for _, id := range collectMitreIDs(ev, nil) {
				addApplied(id, true)
			}
		}
	}
	curLabel := "none"
	if len(appliedOrder) > 0 {
		curLabel = "applied: " + strings.Join(appliedOrder, ", ")
	}
	a.VisualSelectActive = false
	a.MitrePickerEventID = 0
	a.MitrePickerEventIDs = append([]int(nil), eventIDs...)
	a.MitrePickerQuery = ""
	a.MitrePickerIdx = 0
	a.MitrePickerScroll = 0
	a.MitrePickerChecks = checks
	a.MitrePickerOrigAuto = origAuto
	a.MitrePickerCurrentLabel = curLabel
	a.MitrePickerHadInitial = len(checks) > 0
	a.MitrePickerDirty = false
	a.MitrePickerReturnDetail = false
	a.MitrePickerReturnEdit = false
	a.Modal = &ModalState{
		Kind:  ModalMitrePicker,
		Title: fmt.Sprintf("Change Marker — %d selected events", len(eventIDs)),
	}
}

func (a *AppState) toggleNoiseForSelection(rpc *RPCClient, q *rpcQueues) {
	if rpc == nil {
		return
	}
	ids := a.selectedEventIDsForAction()
	if len(ids) == 0 {
		return
	}
	if len(ids) > 1 {
		cnt, err := rpc.SetEventsTriage(ids, "noise")
		if err != nil {
			a.StatusMsg = "Noise update error: " + err.Error()
			return
		}
		a.VisualSelectActive = false
		a.PinnedEvents = make(map[int]bool)
		a.StatusMsg = fmt.Sprintf("Marked %d selected event(s) as noise (excluded from exports; press V to view)", cnt)
		a.requestEventsRefresh(q, 0)
		a.requestRefresh(q, 0)
		a.requestMitreRefresh(q)
		a.requestNetEnumRefresh(q)
		a.requestDBQueriesRefresh(q)
		return
	}
	evID := ids[0]
	curStatus := "active"
	if a.ActiveView == ViewEvents && a.FocusPane == PaneLeadup && a.Leadup != nil && a.LeadupSelIdx >= 0 && a.LeadupSelIdx < len(a.Leadup.Steps) {
		if st := a.Leadup.Steps[a.LeadupSelIdx].TriageStatus; st != "" {
			curStatus = st
		}
	} else if a.ActiveView == ViewEvents && len(a.Events) > 0 && a.SelectedEventIdx >= 0 && a.SelectedEventIdx < len(a.Events) {
		if st := a.Events[a.SelectedEventIdx].TriageStatus; st != "" {
			curStatus = st
		}
	}
	nextStatus := "noise"
	if curStatus == "noise" {
		nextStatus = "active"
	}
	if _, err := rpc.SetEventsTriage([]int{evID}, nextStatus); err != nil {
		a.StatusMsg = "Noise update error: " + err.Error()
		return
	}
	a.PinnedEvents = make(map[int]bool)
	if nextStatus == "noise" {
		a.StatusMsg = fmt.Sprintf("Event #%d marked as noise (excluded from exports; press V to view)", evID)
	} else {
		a.StatusMsg = fmt.Sprintf("Event #%d restored to active", evID)
	}
	a.requestEventsRefresh(q, 0)
	a.requestRefresh(q, 0)
	a.requestMitreRefresh(q)
	a.requestNetEnumRefresh(q)
	a.requestDBQueriesRefresh(q)
}

func (a *AppState) toggleVerifiedForSelection(rpc *RPCClient, q *rpcQueues) {
	if rpc == nil {
		return
	}
	ids := a.selectedEventIDsForAction()
	if len(ids) == 0 {
		return
	}
	if len(ids) > 1 {
		cnt, err := rpc.SetEventsVerified(ids, true)
		if err != nil {
			a.StatusMsg = "Verify update error: " + err.Error()
			return
		}
		a.VisualSelectActive = false
		a.PinnedEvents = make(map[int]bool)
		a.StatusMsg = fmt.Sprintf("Marked %d selected event(s) as analyst-verified", cnt)
		a.requestEventsRefresh(q, 0)
		a.requestRefresh(q, 0)
		a.requestMitreRefresh(q)
		a.requestNetEnumRefresh(q)
		a.requestDBQueriesRefresh(q)
		return
	}
	evID := ids[0]
	curVer := false
	if a.ActiveView == ViewEvents && a.FocusPane == PaneLeadup && a.Leadup != nil && a.LeadupSelIdx >= 0 && a.LeadupSelIdx < len(a.Leadup.Steps) {
		curVer = a.Leadup.Steps[a.LeadupSelIdx].Verified
	} else if a.ActiveView == ViewNetEnum && a.FocusPane == PaneNetItems && !a.NetTargetMode {
		items := a.filteredNetEnumItems()
		if a.NetItemIdx >= 0 && a.NetItemIdx < len(items) {
			curVer = items[a.NetItemIdx].Verified
		}
	} else if a.ActiveView == ViewDBQueries && a.FocusPane == PaneDBItems && !a.DBTargetMode {
		items := a.filteredDBQueryItems()
		if a.DBItemIdx >= 0 && a.DBItemIdx < len(items) {
			curVer = items[a.DBItemIdx].Verified
		}
	} else if len(a.Events) > 0 && a.SelectedEventIdx >= 0 && a.SelectedEventIdx < len(a.Events) {
		curVer = a.Events[a.SelectedEventIdx].Verified
	}
	nextVer := !curVer
	if _, err := rpc.SetEventsVerified([]int{evID}, nextVer); err != nil {
		a.StatusMsg = "Verify update error: " + err.Error()
		return
	}
	a.PinnedEvents = make(map[int]bool)
	if nextVer {
		a.StatusMsg = fmt.Sprintf("Event #%d marked as analyst-verified", evID)
	} else {
		a.StatusMsg = fmt.Sprintf("Event #%d marked as unverified (automated)", evID)
	}
	a.requestEventsRefresh(q, evID)
	a.requestRefresh(q, 0)
	a.requestMitreRefresh(q)
	a.requestNetEnumRefresh(q)
	a.requestDBQueriesRefresh(q)
}

func (a *AppState) openRebuildModal(rpc *RPCClient) {
	var files []RebuiltFileItem
	if rpc != nil {
		var err error
		files, err = rpc.ListRebuiltFiles(a.FocusHosts)
		if err != nil {
			a.StatusMsg = "File rebuild scan error: " + err.Error()
			return
		}
	}
	checks := make(map[string]bool, len(files))
	for _, rf := range files {
		checks[rf.Key] = true
	}
	a.RebuiltFiles = files
	a.RebuildChecks = checks
	a.RebuildIdx = 0
	a.RebuildScroll = 0
	a.RebuildPreviewScroll = 0
	if a.RebuildOutDir == "" {
		a.RebuildOutDir = "rebuilt_files"
	}
	a.RebuildEditingDir = false
	a.Modal = &ModalState{
		Kind:  ModalRebuildFiles,
		Title: "Rebuild & Export Files",
	}
}

func nextHostOSCycle(curOS, curSource string) string {
	if !strings.EqualFold(curSource, "manual") {
		return "linux"
	}
	switch strings.ToLower(strings.TrimSpace(curOS)) {
	case "linux":
		return "windows"
	case "windows":
		return "macos"
	case "macos":
		return "other"
	default:
		return ""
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
	if m.Kind == ModalEventDetail {
		switch ke.Kind {
		case KeyEsc, KeyEnter:
			a.Modal = nil
		case KeyUp:
			a.EventDetailScroll = maxInt(0, a.EventDetailScroll-1)
		case KeyDown:
			a.EventDetailScroll++
		case KeyPgUp, KeyCtrlU:
			a.EventDetailScroll = maxInt(0, a.EventDetailScroll-10)
		case KeyPgDn, KeyCtrlD:
			a.EventDetailScroll += 10
		case KeyHome:
			a.EventDetailScroll = 0
		case KeyEnd:
			a.EventDetailScroll = 1 << 20
		case KeyRune:
			switch ke.Rune {
			case 'q', 'o':
				a.Modal = nil
			case 'k':
				a.EventDetailScroll = maxInt(0, a.EventDetailScroll-1)
			case 'j':
				a.EventDetailScroll++
			case 'g':
				a.EventDetailScroll = 0
			case 'G':
				a.EventDetailScroll = 1 << 20
			case ' ':
				if a.EventDetail != nil {
					eid := a.EventDetail.Event.ID
					if a.PinnedEvents == nil {
						a.PinnedEvents = make(map[int]bool)
					}
					if a.PinnedEvents[eid] {
						delete(a.PinnedEvents, eid)
					} else {
						a.PinnedEvents[eid] = true
					}
				}
			case 'x':
				a.Modal = nil
				a.openExtractModal()
			case 'i':
				a.Modal = nil
				a.openIOCExtractModal()
			case 'y':
				if a.EventDetail != nil {
					a.openCopyPickerModal(a.EventDetail, ModalEventDetail)
				}
			case 'Y':
				if a.EventDetail != nil {
					a.yankTextToClipboard("Event Text", a.EventDetail.Event.Text)
				}
			case 'N':
				if rpc != nil && a.EventDetail != nil {
					eid := a.EventDetail.Event.ID
					nextStatus := "noise"
					if a.EventDetail.Event.TriageStatus == "noise" {
						nextStatus = "active"
					}
					if _, err := rpc.SetEventsTriage([]int{eid}, nextStatus); err != nil {
						a.StatusMsg = "Noise update error: " + err.Error()
					} else {
						a.EventDetail.Event.TriageStatus = nextStatus
						if nextStatus == "noise" {
							a.StatusMsg = fmt.Sprintf("Event #%d marked as noise (excluded from exports)", eid)
							if !a.ShowNoise {
								a.Modal = nil
							}
						} else {
							a.StatusMsg = fmt.Sprintf("Event #%d restored to active", eid)
						}
						a.requestEventsRefresh(q, 0)
						a.requestRefresh(q, 0)
						a.requestMitreRefresh(q)
					}
				}
			case 'e':
				if a.EventDetail != nil {
					eid := a.EventDetail.Event.ID
					a.openEditEventModal(rpc, eid, true)
				}
			case 'm':
				if a.EventDetail != nil {
					a.openMitrePickerModal(rpc, a.EventDetail.Event.ID, true)
				}
			case 'v':
				if rpc != nil && a.EventDetail != nil {
					eid := a.EventDetail.Event.ID
					nextVer := !a.EventDetail.Event.Verified
					if _, err := rpc.SetEventsVerified([]int{eid}, nextVer); err != nil {
						a.StatusMsg = "Verify update error: " + err.Error()
					} else {
						a.EventDetail.Event.Verified = nextVer
						if nextVer {
							a.StatusMsg = fmt.Sprintf("Event #%d marked as analyst-verified", eid)
						} else {
							a.EventDetail.Event.VerifiedAt = ""
							a.StatusMsg = fmt.Sprintf("Event #%d marked as unverified (automated)", eid)
						}
						a.requestEventsRefresh(q, eid)
						a.requestRefresh(q, 0)
						a.requestMitreRefresh(q)
					}
				}
			}
		}
		return
	}
	if m.Kind == ModalCopyPicker {
		returnBack := func() {
			if a.CopyPickerReturn == ModalEventDetail && a.EventDetail != nil {
				a.Modal = &ModalState{Kind: ModalEventDetail, Title: fmt.Sprintf("Event #%d Detail", a.EventDetail.Event.ID)}
			} else {
				a.Modal = nil
			}
		}
		switch ke.Kind {
		case KeyEsc:
			returnBack()
		case KeyUp:
			a.CopyPickerIdx = maxInt(0, a.CopyPickerIdx-1)
		case KeyDown:
			if len(a.CopyPickerItems) > 0 {
				a.CopyPickerIdx = minInt(len(a.CopyPickerItems)-1, a.CopyPickerIdx+1)
			}
		case KeyEnter:
			if a.CopyPickerIdx >= 0 && a.CopyPickerIdx < len(a.CopyPickerItems) {
				it := a.CopyPickerItems[a.CopyPickerIdx]
				a.yankTextToClipboard(it.Label, it.Text)
			}
			returnBack()
		case KeyRune:
			switch {
			case ke.Rune == 'q':
				returnBack()
			case ke.Rune == 'k':
				a.CopyPickerIdx = maxInt(0, a.CopyPickerIdx-1)
			case ke.Rune == 'j':
				if len(a.CopyPickerItems) > 0 {
					a.CopyPickerIdx = minInt(len(a.CopyPickerItems)-1, a.CopyPickerIdx+1)
				}
			case ke.Rune >= '1' && ke.Rune <= '9':
				idx := int(ke.Rune - '1')
				if idx < len(a.CopyPickerItems) {
					it := a.CopyPickerItems[idx]
					a.yankTextToClipboard(it.Label, it.Text)
					returnBack()
				}
			}
		}
		return
	}
	if m.Kind == ModalEditEvent {
		isBulk := len(a.EditEventIDs) > 1
		const totalEditRows = 5
		closeEdit := func() {
			if a.EditEventReturnDetail && a.EventDetail != nil {
				a.Modal = &ModalState{Kind: ModalEventDetail, Title: fmt.Sprintf("Event #%d Detail", a.EventDetail.Event.ID)}
			} else {
				a.Modal = nil
			}
		}
		openEditMitre := func() {
			if isBulk {
				a.openBulkMitrePickerModal(rpc, a.EditEventIDs)
			} else {
				a.openMitrePickerModal(rpc, a.EditEventID, a.EditEventReturnDetail)
			}
			a.MitrePickerReturnEdit = true
			ov := strings.TrimSpace(a.EditEventMitre)
			if strings.EqualFold(ov, "NONE") {
				a.MitrePickerChecks = make(map[string]bool)
				a.MitrePickerCurrentLabel = "NONE (cleared)"
				a.MitrePickerDirty = true
			} else if ov != "" {
				checks := make(map[string]bool)
				for _, tok := range strings.Split(ov, ",") {
					if c := strings.ToUpper(strings.TrimSpace(tok)); c != "" {
						checks[c] = true
					}
				}
				a.MitrePickerChecks = checks
				a.MitrePickerHadInitial = len(checks) > 0
			} else if !isBulk && strings.TrimSpace(a.EditEventDefaultMitre) != "" {
				checks := make(map[string]bool)
				origAuto := make(map[string]bool)
				for _, tok := range strings.Split(a.EditEventDefaultMitre, ",") {
					if c := strings.ToUpper(strings.TrimSpace(tok)); c != "" {
						checks[c] = true
						origAuto[c] = true
					}
				}
				a.MitrePickerChecks = checks
				a.MitrePickerOrigAuto = origAuto
				a.MitrePickerCurrentLabel = "auto: " + a.EditEventDefaultMitre
				a.MitrePickerHadInitial = len(checks) > 0
				a.MitrePickerDirty = false
			}
		}
		if ke.Kind == KeyEsc {
			closeEdit()
			return
		}
		if ke.Kind == KeyEnter {
			a.submitModal(rpc, q)
			return
		}
		if ke.Kind == KeyTab || ke.Kind == KeyDown {
			a.EditEventRowIdx = (a.EditEventRowIdx + 1) % totalEditRows
			return
		}
		if ke.Kind == KeyShiftTab || ke.Kind == KeyUp {
			a.EditEventRowIdx = (a.EditEventRowIdx - 1 + totalEditRows) % totalEditRows
			return
		}
		switch a.EditEventRowIdx {
		case 0: // Status chips
			delta := 0
			switch ke.Kind {
			case KeyLeft:
				delta = -1
			case KeyRight:
				delta = 1
			case KeyRune:
				switch ke.Rune {
				case 'h':
					delta = -1
				case 'l', ' ':
					delta = 1
				case 'j':
					a.EditEventRowIdx = (a.EditEventRowIdx + 1) % totalEditRows
				case 'k':
					a.EditEventRowIdx = (a.EditEventRowIdx - 1 + totalEditRows) % totalEditRows
				}
			}
			if delta != 0 {
				opts := editStatusOptions
				if isBulk {
					opts = bulkEditStatusOptions
				}
				n := len(opts)
				a.EditEventStatusIdx = (a.EditEventStatusIdx + delta + n) % n
				if opts[a.EditEventStatusIdx].key == "confirmed" {
					if isBulk {
						a.EditEventVerifiedMode = 1
					} else {
						a.EditEventVerified = true
					}
				}
			}
		case 1: // Severity chips
			delta := 0
			switch ke.Kind {
			case KeyLeft:
				delta = -1
			case KeyRight:
				delta = 1
			case KeyRune:
				switch ke.Rune {
				case 'h':
					delta = -1
				case 'l', ' ':
					delta = 1
				case 'j':
					a.EditEventRowIdx = (a.EditEventRowIdx + 1) % totalEditRows
				case 'k':
					a.EditEventRowIdx = (a.EditEventRowIdx - 1 + totalEditRows) % totalEditRows
				}
			}
			if delta != 0 {
				opts := editSeverityOptions
				if isBulk {
					opts = bulkEditSeverityOptions
				}
				n := len(opts)
				a.EditEventSevIdx = (a.EditEventSevIdx + delta + n) % n
				k := opts[a.EditEventSevIdx].key
				if k != "" && k != "__keep__" {
					if isBulk {
						a.EditEventVerifiedMode = 1
					} else {
						a.EditEventVerified = true
					}
				}
			}
		case 2: // Verified toggle
			if ke.Kind == KeyLeft || ke.Kind == KeyRight || (ke.Kind == KeyRune && ke.Rune == ' ') {
				if isBulk {
					delta := 1
					if ke.Kind == KeyLeft {
						delta = -1
					}
					n := len(bulkEditVerifiedOptions)
					a.EditEventVerifiedMode = (a.EditEventVerifiedMode + delta + n) % n
				} else {
					a.EditEventVerified = !a.EditEventVerified
				}
			} else if ke.Kind == KeyRune {
				switch ke.Rune {
				case 'j':
					a.EditEventRowIdx = (a.EditEventRowIdx + 1) % totalEditRows
				case 'k':
					a.EditEventRowIdx = (a.EditEventRowIdx - 1 + totalEditRows) % totalEditRows
				}
			}
		case 3: // MITRE Marker row
			if ke.Kind == KeyCtrlX {
				a.EditEventMitre = ""
				a.EditEventMitreAction = 2 // Reset to auto
				a.StatusMsg = "Staged marker reset to auto (press Enter to save)"
			} else if ke.Kind == KeyRune {
				switch ke.Rune {
				case ' ', 'm':
					openEditMitre()
				case 'j':
					a.EditEventRowIdx = (a.EditEventRowIdx + 1) % totalEditRows
				case 'k':
					a.EditEventRowIdx = (a.EditEventRowIdx - 1 + totalEditRows) % totalEditRows
				}
			}
		case 4: // Cursor-editable Notes
			newVal, newCur, changed := editTextWithCursor(a.EditEventNotes, a.EditEventNotesCursor, ke)
			if changed {
				a.EditEventNotes = newVal
				a.EditEventNotesCursor = newCur
			}
		}
		return
	}
	if m.Kind == ModalMitrePicker {
		items := a.filteredMitreCatalog()
		switch ke.Kind {
		case KeyEsc:
			if a.MitrePickerReturnEdit {
				a.MitrePickerReturnEdit = false
				a.reopenEditEventModal()
			} else if a.MitrePickerReturnDetail && a.EventDetail != nil {
				a.Modal = &ModalState{Kind: ModalEventDetail, Title: fmt.Sprintf("Event #%d Detail", a.EventDetail.Event.ID)}
			} else {
				a.Modal = nil
			}
		case KeyUp:
			a.MitrePickerIdx = maxInt(0, a.MitrePickerIdx-1)
		case KeyDown:
			if len(items) > 0 {
				a.MitrePickerIdx = minInt(len(items)-1, a.MitrePickerIdx+1)
			}
		case KeyPgUp, KeyCtrlU:
			a.MitrePickerIdx = maxInt(0, a.MitrePickerIdx-10)
		case KeyPgDn, KeyCtrlD:
			if len(items) > 0 {
				a.MitrePickerIdx = minInt(len(items)-1, a.MitrePickerIdx+10)
			}
		case KeyHome:
			a.MitrePickerIdx = 0
		case KeyEnd:
			if len(items) > 0 {
				a.MitrePickerIdx = len(items) - 1
			}
		case KeyBackspace:
			r := []rune(a.MitrePickerQuery)
			if len(r) > 0 {
				a.MitrePickerQuery = string(r[:len(r)-1])
				a.MitrePickerIdx = 0
				a.MitrePickerScroll = 0
			}
		case KeyTab:
			if len(items) > 0 && a.MitrePickerIdx >= 0 && a.MitrePickerIdx < len(items) {
				id := items[a.MitrePickerIdx].ID
				if a.MitrePickerChecks == nil {
					a.MitrePickerChecks = make(map[string]bool)
				}
				if a.MitrePickerChecks[id] {
					delete(a.MitrePickerChecks, id)
				} else {
					a.MitrePickerChecks[id] = true
				}
				a.MitrePickerDirty = true
			}
		case KeyCtrlK:
			a.MitrePickerChecks = make(map[string]bool)
			a.MitrePickerDirty = true
			a.StatusMsg = "Cleared all selected markings — Enter removes all, or pick replacements"
		case KeyCtrlX:
			if a.MitrePickerReturnEdit {
				a.EditEventMitre = ""
				a.EditEventMitreAction = 2
				a.MitrePickerReturnEdit = false
				a.StatusMsg = "Staged marker reset to auto (press Enter to save)"
				a.reopenEditEventModal()
				return
			}
			if rpc == nil {
				a.Modal = nil
				return
			}
			if len(a.MitrePickerEventIDs) > 1 {
				empty := ""
				if _, err := rpc.UpdateEventsBulk(a.MitrePickerEventIDs, nil, nil, &empty, nil, nil); err != nil {
					a.StatusMsg = "Reset markers error: " + err.Error()
					return
				}
				a.StatusMsg = fmt.Sprintf("Reset %d event(s) to auto-detected markers", len(a.MitrePickerEventIDs))
				a.PinnedEvents = make(map[int]bool)
				a.MitrePickerEventIDs = nil
				a.Modal = nil
				a.requestEventsRefresh(q, 0)
				a.requestRefresh(q, 0)
				a.requestMitreRefresh(q)
				a.requestNetEnumRefresh(q)
				a.requestDBQueriesRefresh(q)
				return
			}
			det, err := rpc.UpdateEventMitre(a.MitrePickerEventID, "")
			if err != nil {
				a.StatusMsg = "Reset marker error: " + err.Error()
				return
			}
			if det != nil {
				a.EventDetail = det
			}
			a.StatusMsg = fmt.Sprintf("Reset Event #%d marker to auto-detected rules", a.MitrePickerEventID)
			a.requestEventsRefresh(q, a.MitrePickerEventID)
			a.requestRefresh(q, 0)
			a.requestMitreRefresh(q)
			a.requestNetEnumRefresh(q)
			a.requestDBQueriesRefresh(q)
			if a.MitrePickerReturnDetail && a.EventDetail != nil {
				a.Modal = &ModalState{Kind: ModalEventDetail, Title: fmt.Sprintf("Event #%d Detail", a.EventDetail.Event.ID)}
			} else {
				a.Modal = nil
			}
		case KeyEnter:
			var picked []string
			for _, it := range a.MitreCatalog {
				if a.MitrePickerChecks[it.ID] {
					picked = append(picked, it.ID)
				}
			}
			ovStr := ""
			if len(picked) == 0 {
				if a.MitrePickerDirty && (a.MitrePickerHadInitial || len(a.MitrePickerEventIDs) > 0 || a.MitrePickerReturnEdit) {
					ovStr = "NONE"
				} else if len(items) > 0 && a.MitrePickerIdx >= 0 && a.MitrePickerIdx < len(items) {
					ovStr = items[a.MitrePickerIdx].ID
				}
			} else {
				ovStr = strings.Join(picked, ",")
			}
			if ovStr == "" {
				a.StatusMsg = "No matching MITRE ATT&CK technique selected"
				return
			}
			if a.MitrePickerReturnEdit {
				a.EditEventMitre = ovStr
				a.EditEventMitreAction = 1
				if len(a.EditEventIDs) > 1 {
					a.EditEventVerifiedMode = 1
				} else {
					a.EditEventVerified = true
				}
				a.MitrePickerReturnEdit = false
				if ovStr == "NONE" {
					a.StatusMsg = "Staged clearing all markings (press Enter to save)"
				} else {
					a.StatusMsg = fmt.Sprintf("Staged marker -> %s (press Enter to save)", ovStr)
				}
				a.reopenEditEventModal()
				return
			}
			if rpc == nil {
				a.StatusMsg = "Selected marker: " + ovStr
				a.Modal = nil
				return
			}
			if len(a.MitrePickerEventIDs) > 1 {
				if _, err := rpc.UpdateEventsBulk(a.MitrePickerEventIDs, nil, nil, &ovStr, nil, nil); err != nil {
					a.StatusMsg = "Bulk marker error: " + err.Error()
					return
				}
				if ovStr == "NONE" {
					a.StatusMsg = fmt.Sprintf("Cleared all markings on %d event(s)", len(a.MitrePickerEventIDs))
				} else {
					a.StatusMsg = fmt.Sprintf("Updated %d event(s) marker -> %s", len(a.MitrePickerEventIDs), ovStr)
				}
				a.PinnedEvents = make(map[int]bool)
				a.MitrePickerEventIDs = nil
				a.Modal = nil
				a.requestEventsRefresh(q, 0)
				a.requestRefresh(q, 0)
				a.requestMitreRefresh(q)
				a.requestNetEnumRefresh(q)
				a.requestDBQueriesRefresh(q)
				return
			}
			det, err := rpc.UpdateEventMitre(a.MitrePickerEventID, ovStr)
			if err != nil {
				a.StatusMsg = "Marker update error: " + err.Error()
				return
			}
			if det != nil {
				a.EventDetail = det
			}
			if ovStr == "NONE" {
				a.StatusMsg = fmt.Sprintf("Cleared all markings on Event #%d (verified)", a.MitrePickerEventID)
			} else {
				a.StatusMsg = fmt.Sprintf("Updated Event #%d marker -> %s", a.MitrePickerEventID, ovStr)
			}
			a.requestEventsRefresh(q, a.MitrePickerEventID)
			a.requestRefresh(q, 0)
			a.requestMitreRefresh(q)
			a.requestNetEnumRefresh(q)
			a.requestDBQueriesRefresh(q)
			if a.MitrePickerReturnDetail && a.EventDetail != nil {
				a.Modal = &ModalState{Kind: ModalEventDetail, Title: fmt.Sprintf("Event #%d Detail", a.EventDetail.Event.ID)}
			} else {
				a.Modal = nil
			}
		case KeyRune:
			if ke.Rune >= 32 {
				a.MitrePickerQuery += string(ke.Rune)
				a.MitrePickerIdx = 0
				a.MitrePickerScroll = 0
			}
		}
		return
	}
	if m.Kind == ModalCSVColumns {
		n := len(a.CSVColPickerItems)
		moveItem := func(delta int) {
			if n < 2 {
				return
			}
			cur := a.CSVColPickerIdx
			nxt := cur + delta
			if nxt < 0 || nxt >= n {
				return
			}
			a.CSVColPickerItems[cur], a.CSVColPickerItems[nxt] = a.CSVColPickerItems[nxt], a.CSVColPickerItems[cur]
			a.CSVColPickerIdx = nxt
		}
		switch ke.Kind {
		case KeyEsc:
			a.returnFromCSVColumnsModal()
		case KeyUp:
			a.CSVColPickerIdx = maxInt(0, a.CSVColPickerIdx-1)
		case KeyDown:
			if n > 0 {
				a.CSVColPickerIdx = minInt(n-1, a.CSVColPickerIdx+1)
			}
		case KeyPgUp:
			moveItem(-1)
		case KeyPgDn:
			moveItem(1)
		case KeyEnter:
			enabled := 0
			for _, it := range a.CSVColPickerItems {
				if it.Enabled {
					enabled++
				}
			}
			if enabled == 0 {
				a.StatusMsg = "Select at least one CSV column (Space)"
				return
			}
			if a.CSVColSelections == nil {
				a.CSVColSelections = make(map[string][]csvColItem)
			}
			saved := make([]csvColItem, len(a.CSVColPickerItems))
			copy(saved, a.CSVColPickerItems)
			a.CSVColSelections[a.CSVColPickerSchema] = saved
			a.StatusMsg = fmt.Sprintf("CSV columns saved (%d/%d) for %s", enabled, len(saved), a.CSVColPickerSchema)
			a.returnFromCSVColumnsModal()
		case KeyRune:
			switch ke.Rune {
			case 'k':
				a.CSVColPickerIdx = maxInt(0, a.CSVColPickerIdx-1)
			case 'j':
				if n > 0 {
					a.CSVColPickerIdx = minInt(n-1, a.CSVColPickerIdx+1)
				}
			case 'K', '[':
				moveItem(-1)
			case 'J', ']':
				moveItem(1)
			case ' ':
				if a.CSVColPickerIdx >= 0 && a.CSVColPickerIdx < n {
					a.CSVColPickerItems[a.CSVColPickerIdx].Enabled = !a.CSVColPickerItems[a.CSVColPickerIdx].Enabled
				}
			case 'a':
				for i := range a.CSVColPickerItems {
					a.CSVColPickerItems[i].Enabled = true
				}
			case 'n':
				for i := range a.CSVColPickerItems {
					a.CSVColPickerItems[i].Enabled = false
				}
			case 'R', 'r':
				defs := defaultCSVColumnsForSchema(a.CSVColPickerSchema)
				a.CSVColPickerItems = make([]csvColItem, len(defs))
				for i, name := range defs {
					a.CSVColPickerItems[i] = csvColItem{Name: name, Enabled: true}
				}
				a.CSVColPickerIdx = 0
				a.CSVColPickerScroll = 0
			}
		}
		return
	}
	if m.Kind == ModalExtract {
		isCSV := extractFormatOptions[minInt(maxInt(0, a.ExtractFormatIdx), len(extractFormatOptions)-1)].key == "csv"
		totalExtractRows := 10
		if isCSV {
			totalExtractRows = 11
		}
		if a.ExtractRowIdx >= totalExtractRows {
			a.ExtractRowIdx = totalExtractRows - 1
		}
		cycleOpt := func(idx, delta, n int) int {
			return (idx + delta + n) % n
		}
		if ke.Kind == KeyEsc {
			a.Modal = nil
			return
		}
		if ke.Kind == KeyEnter {
			if a.ExtractRowIdx == 10 && isCSV {
				a.openCSVColumnsModal(a.activeCSVSchemaForExtract(), ModalExtract)
				return
			}
			a.submitModal(rpc, q)
			return
		}
		if ke.Kind == KeyTab || ke.Kind == KeyDown {
			a.ExtractRowIdx = (a.ExtractRowIdx + 1) % totalExtractRows
			return
		}
		if ke.Kind == KeyShiftTab || ke.Kind == KeyUp {
			a.ExtractRowIdx = (a.ExtractRowIdx - 1 + totalExtractRows) % totalExtractRows
			return
		}
		if isCSV && a.ExtractRowIdx != 2 && a.ExtractRowIdx != 3 && ke.Kind == KeyRune && ke.Rune == 'c' {
			a.openCSVColumnsModal(a.activeCSVSchemaForExtract(), ModalExtract)
			return
		}
		switch a.ExtractRowIdx {
		case 0: // Scope chips
			delta := 0
			switch ke.Kind {
			case KeyLeft:
				delta = -1
			case KeyRight:
				delta = 1
			case KeyRune:
				switch ke.Rune {
				case 'h':
					delta = -1
				case 'l', ' ':
					delta = 1
				case 'j':
					a.ExtractRowIdx = (a.ExtractRowIdx + 1) % totalExtractRows
				case 'k':
					a.ExtractRowIdx = (a.ExtractRowIdx - 1 + totalExtractRows) % totalExtractRows
				}
			}
			if delta != 0 {
				a.ExtractScopeIdx = cycleOpt(a.ExtractScopeIdx, delta, len(extractScopeOptions))
				stem, defTitle := a.defaultExtractStemAndTitle(extractScopeOptions[a.ExtractScopeIdx].key)
				if !a.ExtractPathCustom {
					a.ExtractPath = stem + extractFormatOptions[a.ExtractFormatIdx].ext
					a.ExtractPathCursor = len([]rune(a.ExtractPath))
				}
				if !a.ExtractTitleCustom {
					a.ExtractTitle = defTitle
					a.ExtractTitleCursor = len([]rune(a.ExtractTitle))
				}
			}
		case 1: // Format chips
			delta := 0
			switch ke.Kind {
			case KeyLeft:
				delta = -1
			case KeyRight:
				delta = 1
			case KeyRune:
				switch ke.Rune {
				case 'h':
					delta = -1
				case 'l', ' ':
					delta = 1
				case 'j':
					a.ExtractRowIdx = (a.ExtractRowIdx + 1) % totalExtractRows
				case 'k':
					a.ExtractRowIdx = (a.ExtractRowIdx - 1 + totalExtractRows) % totalExtractRows
				}
			}
			if delta != 0 {
				a.ExtractFormatIdx = cycleOpt(a.ExtractFormatIdx, delta, len(extractFormatOptions))
				newExt := extractFormatOptions[a.ExtractFormatIdx].ext
				a.ExtractPath = replaceExtractExt(a.ExtractPath, newExt)
				a.ExtractPathCursor = len([]rune(a.ExtractPath))
			}
		case 2: // Path text input with cursor
			newVal, newCur, changed := editTextWithCursor(a.ExtractPath, a.ExtractPathCursor, ke)
			if changed {
				if newVal != a.ExtractPath {
					a.ExtractPathCustom = true
				}
				a.ExtractPath = newVal
				a.ExtractPathCursor = newCur
			}
		case 3: // Title text input with cursor
			newVal, newCur, changed := editTextWithCursor(a.ExtractTitle, a.ExtractTitleCursor, ke)
			if changed {
				if newVal != a.ExtractTitle {
					a.ExtractTitleCustom = true
				}
				a.ExtractTitle = newVal
				a.ExtractTitleCursor = newCur
			}
		case 10: // CSV Columns picker row
			if ke.Kind == KeyLeft || ke.Kind == KeyRight || (ke.Kind == KeyRune && ke.Rune == ' ') {
				a.openCSVColumnsModal(a.activeCSVSchemaForExtract(), ModalExtract)
			} else if ke.Kind == KeyRune {
				switch ke.Rune {
				case 'j':
					a.ExtractRowIdx = (a.ExtractRowIdx + 1) % totalExtractRows
				case 'k':
					a.ExtractRowIdx = (a.ExtractRowIdx - 1 + totalExtractRows) % totalExtractRows
				}
			}
		default: // Checkbox rows 4..9
			toggle := ke.Kind == KeyLeft || ke.Kind == KeyRight || (ke.Kind == KeyRune && ke.Rune == ' ')
			if toggle {
				switch a.ExtractRowIdx {
				case 4:
					a.ExtractIncludeCards = !a.ExtractIncludeCards
				case 5:
					a.ExtractIncludeTable = !a.ExtractIncludeTable
				case 6:
					a.ExtractIncludeDecoded = !a.ExtractIncludeDecoded
				case 7:
					a.ExtractIncludeMitre = !a.ExtractIncludeMitre
				case 8:
					a.ExtractIncludeNotes = !a.ExtractIncludeNotes
				case 9:
					a.ExtractVerifiedOnly = !a.ExtractVerifiedOnly
				}
			} else if ke.Kind == KeyRune {
				switch ke.Rune {
				case 'j':
					a.ExtractRowIdx = (a.ExtractRowIdx + 1) % totalExtractRows
				case 'k':
					a.ExtractRowIdx = (a.ExtractRowIdx - 1 + totalExtractRows) % totalExtractRows
				}
			}
		}
		return
	}
	if m.Kind == ModalIOCExtract {
		if a.IOCPickerEditingPath {
			switch ke.Kind {
			case KeyEsc, KeyEnter:
				a.IOCPickerEditingPath = false
			default:
				newVal, newCur, changed := editTextWithCursor(a.IOCPickerPath, a.IOCPickerPathCursor, ke)
				if changed {
					a.IOCPickerPath = newVal
					a.IOCPickerPathCursor = newCur
				}
			}
			return
		}
		switch ke.Kind {
		case KeyEsc:
			a.Modal = nil
		case KeyUp:
			a.IOCPickerIdx = maxInt(0, a.IOCPickerIdx-1)
		case KeyDown:
			a.IOCPickerIdx = minInt(len(iocPickerOptions)-1, a.IOCPickerIdx+1)
		case KeyRune:
			switch ke.Rune {
			case 'k':
				a.IOCPickerIdx = maxInt(0, a.IOCPickerIdx-1)
			case 'j':
				a.IOCPickerIdx = minInt(len(iocPickerOptions)-1, a.IOCPickerIdx+1)
			case ' ':
				if a.IOCPickerIdx >= 0 && a.IOCPickerIdx < len(iocPickerOptions) {
					k := iocPickerOptions[a.IOCPickerIdx].key
					if a.IOCPickerChecks == nil {
						a.IOCPickerChecks = make(map[string]bool)
					}
					a.IOCPickerChecks[k] = !a.IOCPickerChecks[k]
				}
			case 'a':
				allOn := true
				for _, opt := range iocPickerOptions {
					if !a.IOCPickerChecks[opt.key] {
						allOn = false
						break
					}
				}
				a.IOCPickerChecks = make(map[string]bool)
				if !allOn {
					for _, opt := range iocPickerOptions {
						a.IOCPickerChecks[opt.key] = true
					}
				}
			case 'u':
				a.IOCPickerUnique = !a.IOCPickerUnique
			case 'f':
				a.IOCPickerFindingsOnly = !a.IOCPickerFindingsOnly
			case 'v':
				a.IOCPickerVerifiedOnly = !a.IOCPickerVerifiedOnly
			case 'b':
				a.IOCPickerDecodeB64 = !a.IOCPickerDecodeB64
			case 'e':
				a.IOCPickerEditingPath = true
				a.IOCPickerPathCursor = len([]rune(a.IOCPickerPath))
			case 'c':
				a.openCSVColumnsModal(a.activeCSVSchemaForIOC(), ModalIOCExtract)
			}
		case KeyEnter:
			var picked []string
			for _, opt := range iocPickerOptions {
				if a.IOCPickerChecks[opt.key] {
					picked = append(picked, opt.types)
				}
			}
			if len(picked) == 0 {
				a.StatusMsg = "Select at least one IOC type (Space)"
				return
			}
			outPath := strings.TrimSpace(a.IOCPickerPath)
			if outPath == "" {
				outPath = "motlhala_iocs.csv"
			}
			var csvCols []string
			if cols, isCustom := a.selectedCSVColumns(a.activeCSVSchemaForIOC()); isCustom {
				csvCols = cols
			}
			res, err := rpc.ExportIOCs(strings.Join(picked, ","), outPath, a.IOCPickerUnique, a.IOCPickerFindingsOnly, a.IOCPickerVerifiedOnly, a.MitreFilter, a.EventQuery, a.FocusHosts, a.IOCPickerDecodeB64, csvCols)
			a.Modal = nil
			if err != nil {
				a.StatusMsg = "IOC extract error: " + err.Error()
				return
			}
			a.StatusMsg = fmt.Sprintf("Extracted %d IOC row(s) [%s] -> %s", res.Count, strings.Join(res.IOCTypes, ","), res.Path)
		}
		return
	}
	if m.Kind == ModalRebuildFiles {
		if a.RebuildEditingDir {
			switch ke.Kind {
			case KeyEsc, KeyEnter:
				a.RebuildEditingDir = false
			default:
				newVal, newCur, changed := editTextWithCursor(a.RebuildOutDir, a.RebuildDirCursor, ke)
				if changed {
					a.RebuildOutDir = newVal
					a.RebuildDirCursor = newCur
				}
			}
			return
		}
		switch ke.Kind {
		case KeyEsc:
			a.Modal = nil
		case KeyUp:
			if a.RebuildIdx > 0 {
				a.RebuildIdx--
				a.RebuildPreviewScroll = 0
			}
		case KeyDown:
			if a.RebuildIdx < len(a.RebuiltFiles)-1 {
				a.RebuildIdx++
				a.RebuildPreviewScroll = 0
			}
		case KeyPgUp, KeyCtrlU:
			a.RebuildPreviewScroll = maxInt(0, a.RebuildPreviewScroll-6)
		case KeyPgDn, KeyCtrlD:
			a.RebuildPreviewScroll += 6
		case KeyRune:
			switch ke.Rune {
			case 'k':
				if a.RebuildIdx > 0 {
					a.RebuildIdx--
					a.RebuildPreviewScroll = 0
				}
			case 'j':
				if a.RebuildIdx < len(a.RebuiltFiles)-1 {
					a.RebuildIdx++
					a.RebuildPreviewScroll = 0
				}
			case ' ':
				if a.RebuildIdx >= 0 && a.RebuildIdx < len(a.RebuiltFiles) {
					k := a.RebuiltFiles[a.RebuildIdx].Key
					if a.RebuildChecks == nil {
						a.RebuildChecks = make(map[string]bool)
					}
					a.RebuildChecks[k] = !a.RebuildChecks[k]
				}
			case 'a':
				allOn := true
				for _, rf := range a.RebuiltFiles {
					if !a.RebuildChecks[rf.Key] {
						allOn = false
						break
					}
				}
				a.RebuildChecks = make(map[string]bool)
				if !allOn {
					for _, rf := range a.RebuiltFiles {
						a.RebuildChecks[rf.Key] = true
					}
				}
			case 'e':
				a.RebuildEditingDir = true
				a.RebuildDirCursor = len([]rune(a.RebuildOutDir))
			}
		case KeyEnter:
			if len(a.RebuiltFiles) == 0 {
				a.Modal = nil
				return
			}
			var keys []string
			for _, rf := range a.RebuiltFiles {
				if a.RebuildChecks[rf.Key] {
					keys = append(keys, rf.Key)
				}
			}
			if len(keys) == 0 {
				a.StatusMsg = "Select at least one file (Space)"
				return
			}
			outDir := strings.TrimSpace(a.RebuildOutDir)
			if outDir == "" {
				outDir = "rebuilt_files"
			}
			res, err := rpc.ExportRebuiltFiles(outDir, a.FocusHosts, keys)
			a.Modal = nil
			if err != nil {
				a.StatusMsg = "File export error: " + err.Error()
				return
			}
			a.StatusMsg = fmt.Sprintf("Rebuilt %d file(s) -> %s (manifest.csv)", res.Count, res.OutDir)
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
			case 'o':
				if a.HostPickerIdx >= 0 && a.HostPickerIdx < len(a.AvailableHosts) {
					hs := &a.AvailableHosts[a.HostPickerIdx]
					nextOS := nextHostOSCycle(hs.OSType, hs.OSSource)
					if rpc != nil {
						hosts, err := rpc.SetHostOS(hs.Host, nextOS, a.ShowNoise)
						if err != nil {
							a.StatusMsg = "Set host OS error: " + err.Error()
						} else {
							hostName := hs.Host
							a.AvailableHosts = hosts
							if a.HostPickerIdx >= len(a.AvailableHosts) && len(a.AvailableHosts) > 0 {
								a.HostPickerIdx = len(a.AvailableHosts) - 1
							}
							if nextOS == "" {
								a.StatusMsg = fmt.Sprintf("Host %s OS -> auto-detect", hostName)
							} else {
								a.StatusMsg = fmt.Sprintf("Host %s OS -> %s (manual)", hostName, strings.ToUpper(nextOS))
							}
							a.requestNetEnumRefresh(q)
						}
					} else {
						hs.OSType = nextOS
						if nextOS == "" {
							hs.OSSource = ""
							a.StatusMsg = fmt.Sprintf("Host %s OS -> auto-detect", hs.Host)
						} else {
							hs.OSSource = "manual"
							a.StatusMsg = fmt.Sprintf("Host %s OS -> %s (manual)", hs.Host, strings.ToUpper(nextOS))
						}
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
			a.requestNetEnumRefresh(q)
			a.requestDBQueriesRefresh(q)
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
			if m.DeleteKind == "events" {
				cnt, dErr := rpc.DeleteEvents(m.DeleteEventIDs)
				err = dErr
				a.Modal = nil
				if err != nil {
					a.StatusMsg = "Delete events failed: " + err.Error()
				} else {
					a.VisualSelectActive = false
					a.PinnedEvents = make(map[int]bool)
					a.StatusMsg = fmt.Sprintf("Deleted %d event(s) permanently", cnt)
					a.requestEventsRefresh(q, 0)
					a.requestRefresh(q, 0)
					a.requestMitreRefresh(q)
					a.requestNetEnumRefresh(q)
					a.requestDBQueriesRefresh(q)
				}
				return
			}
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
	case KeyEnter:
		a.submitModal(rpc, q)
		return
	default:
		if len(m.Fields) > 0 {
			f := &m.Fields[m.ActiveIdx]
			if !f.CursorSet {
				f.Cursor = len([]rune(f.Value))
				f.CursorSet = true
			}
			newVal, newCur, changed := editTextWithCursor(f.Value, f.Cursor, ke)
			if changed {
				f.Value = newVal
				f.Cursor = newCur
			}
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
		scope := extractScopeOptions[minInt(maxInt(0, a.ExtractScopeIdx), len(extractScopeOptions)-1)].key
		fmtOpt := extractFormatOptions[minInt(maxInt(0, a.ExtractFormatIdx), len(extractFormatOptions)-1)]
		format := fmtOpt.key
		outPath := strings.TrimSpace(a.ExtractPath)
		if outPath == "" {
			stem, _ := a.defaultExtractStemAndTitle(scope)
			outPath = stem + fmtOpt.ext
		}
		title := strings.TrimSpace(a.ExtractTitle)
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
		var csvCols []string
		if format == "csv" {
			if cols, isCustom := a.selectedCSVColumns(a.activeCSVSchemaForExtract()); isCustom {
				csvCols = cols
			}
		}
		res, err := rpc.ExportExtract(ExtractOptions{
			Scope:          scope,
			Format:         format,
			Path:           outPath,
			Title:          title,
			EventID:        evID,
			EventIDs:       pinned,
			NodeID:         nodeID,
			Hosts:          a.FocusHosts,
			IncludeDecoded: a.ExtractIncludeDecoded,
			IncludeCards:   a.ExtractIncludeCards,
			IncludeTable:   a.ExtractIncludeTable,
			IncludeMitre:   a.ExtractIncludeMitre,
			IncludeNotes:   a.ExtractIncludeNotes,
			VerifiedOnly:   a.ExtractVerifiedOnly,
			CSVColumns:     csvCols,
		})
		a.Modal = nil
		if err != nil {
			a.StatusMsg = "Extract error: " + err.Error()
			return
		}
		a.StatusMsg = fmt.Sprintf("Extracted %d item(s) [%s] -> %s", res.Count, strings.ToUpper(fmtOpt.label), res.Path)
	case ModalEditEvent:
		if len(a.EditEventIDs) > 1 {
			var stPtr, sevPtr, mitrePtr, notePtr *string
			var verPtr *bool
			stKey := bulkEditStatusOptions[minInt(maxInt(0, a.EditEventStatusIdx), len(bulkEditStatusOptions)-1)].key
			if stKey != "__keep__" {
				stPtr = &stKey
			}
			sevKey := bulkEditSeverityOptions[minInt(maxInt(0, a.EditEventSevIdx), len(bulkEditSeverityOptions)-1)].key
			if sevKey != "__keep__" {
				sevPtr = &sevKey
			}
			switch a.EditEventVerifiedMode {
			case 1:
				v := true
				verPtr = &v
			case 2:
				v := false
				verPtr = &v
			}
			switch a.EditEventMitreAction {
			case 1:
				m := a.EditEventMitre
				mitrePtr = &m
			case 2:
				m := ""
				mitrePtr = &m
			}
			if a.EditEventNotes != "" {
				n := a.EditEventNotes
				notePtr = &n
			}
			cnt, err := rpc.UpdateEventsBulk(a.EditEventIDs, stPtr, sevPtr, mitrePtr, verPtr, notePtr)
			if err != nil {
				a.StatusMsg = "Bulk edit error: " + err.Error()
				return
			}
			a.PinnedEvents = make(map[int]bool)
			a.EditEventIDs = nil
			a.Modal = nil
			a.StatusMsg = fmt.Sprintf("Bulk updated %d event(s)", cnt)
			a.requestEventsRefresh(q, 0)
			a.requestRefresh(q, 0)
			a.requestMitreRefresh(q)
			a.requestNetEnumRefresh(q)
			a.requestDBQueriesRefresh(q)
			return
		}
		statusVal := editStatusOptions[minInt(maxInt(0, a.EditEventStatusIdx), len(editStatusOptions)-1)].key
		sevOv := editSeverityOptions[minInt(maxInt(0, a.EditEventSevIdx), len(editSeverityOptions)-1)].key
		det, err := rpc.UpdateEvent(a.EditEventID, statusVal, sevOv, a.EditEventMitre, a.EditEventVerified, a.EditEventNotes)
		if err != nil {
			a.StatusMsg = "Edit event error: " + err.Error()
			return
		}
		if det != nil {
			a.EventDetail = det
			a.StatusMsg = fmt.Sprintf("Updated Event #%d [status=%s]", det.Event.ID, det.Event.TriageStatus)
		} else {
			a.StatusMsg = fmt.Sprintf("Updated Event #%d", a.EditEventID)
		}
		if a.EditEventReturnDetail && a.EventDetail != nil {
			a.Modal = &ModalState{Kind: ModalEventDetail, Title: fmt.Sprintf("Event #%d Detail", a.EventDetail.Event.ID)}
		} else {
			a.Modal = nil
		}
		a.requestEventsRefresh(q, a.EditEventID)
		a.requestRefresh(q, 0)
		a.requestMitreRefresh(q)
		a.requestNetEnumRefresh(q)
		a.requestDBQueriesRefresh(q)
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
	if a.ActiveView == ViewNetEnum {
		if a.FocusPane == PaneNetCats {
			a.FocusPane = PaneNetItems
		} else {
			a.FocusPane = PaneNetCats
		}
		return
	}
	if a.ActiveView == ViewDBQueries {
		if a.FocusPane == PaneDBCats {
			a.FocusPane = PaneDBItems
		} else {
			a.FocusPane = PaneDBCats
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
	if ke.Kind == KeyEsc && a.VisualSelectActive {
		a.VisualSelectActive = false
		a.StatusMsg = "Cancelled visual range selection"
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
		if a.ActiveView == ViewNetEnum {
			if a.FocusPane == PaneNetCats {
				a.FocusPane = PaneNetItems
				return
			}
			if a.NetTargetMode {
				if len(a.NetEnum.Targets) > 0 && a.NetTargetIdx >= 0 && a.NetTargetIdx < len(a.NetEnum.Targets) {
					tg := a.NetEnum.Targets[a.NetTargetIdx]
					qStr := tg.Target
					if idx := strings.Index(qStr, "-"); idx > 0 && strings.Count(qStr[:idx], ".") == 3 {
						if dot := strings.LastIndex(qStr[:idx], "."); dot > 0 {
							qStr = qStr[:dot+1]
						}
					}
					a.EventQuery = qStr
					a.ActiveView = ViewEvents
					a.FocusPane = PaneEventList
					a.StatusMsg = "Filtered Events by target: " + qStr
					a.requestEventsRefresh(q, 0)
				}
				return
			}
			items := a.filteredNetEnumItems()
			if len(items) > 0 && a.NetItemIdx >= 0 && a.NetItemIdx < len(items) {
				a.openEventDetailModal(rpc, items[a.NetItemIdx].EventID)
			}
			return
		}
		if a.ActiveView == ViewDBQueries {
			if a.FocusPane == PaneDBCats {
				a.FocusPane = PaneDBItems
				return
			}
			if a.DBTargetMode {
				if len(a.DBQueries.Targets) > 0 && a.DBTargetIdx >= 0 && a.DBTargetIdx < len(a.DBQueries.Targets) {
					tg := a.DBQueries.Targets[a.DBTargetIdx]
					a.EventQuery = tg.Target
					a.ActiveView = ViewEvents
					a.FocusPane = PaneEventList
					a.StatusMsg = "Filtered Events by DB target: " + tg.Target
					a.requestEventsRefresh(q, 0)
				}
				return
			}
			items := a.filteredDBQueryItems()
			if len(items) > 0 && a.DBItemIdx >= 0 && a.DBItemIdx < len(items) {
				a.openEventDetailModal(rpc, items[a.DBItemIdx].EventID)
			}
			return
		}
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
				if st.IsTarget {
					a.openEventDetailModal(rpc, st.EventID)
				} else {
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
		case '4':
			if a.ActiveView == ViewNetEnum {
				a.cyclePane(1)
			} else {
				a.ActiveView = ViewNetEnum
				a.FocusPane = PaneNetCats
				if len(a.NetEnum.Items) == 0 && !a.LoadingNetEnum {
					a.requestNetEnumRefresh(q)
				}
			}
		case '5':
			if a.ActiveView == ViewDBQueries {
				a.cyclePane(1)
			} else {
				a.ActiveView = ViewDBQueries
				a.FocusPane = PaneDBCats
				if len(a.DBQueries.Items) == 0 && !a.LoadingDBQueries {
					a.requestDBQueriesRefresh(q)
				}
			}
		case 'K':
			if a.ActiveView == ViewDBQueries {
				a.DBConcatOnly = !a.DBConcatOnly
				a.DBItemIdx = 0
				a.DBItemScroll = 0
				if a.DBConcatOnly {
					a.StatusMsg = "DB Queries: showing concatenated/reconstructed queries only"
				} else {
					a.StatusMsg = "DB Queries: showing all SQL & DB client activity"
				}
			} else if a.ActiveView == ViewNetEnum {
				a.NetLinuxADOnly = !a.NetLinuxADOnly
				a.NetItemIdx = 0
				a.NetItemScroll = 0
				if a.NetLinuxADOnly {
					a.StatusMsg = "Conn & Enum: showing Linux→AD/Kerberos alerts only"
				} else {
					a.StatusMsg = "Conn & Enum: showing all activity"
				}
			}
		case 'y':
			if a.ActiveView == ViewDBQueries && !a.DBTargetMode {
				items := a.filteredDBQueryItems()
				if len(items) > 0 && a.DBItemIdx >= 0 && a.DBItemIdx < len(items) {
					sel := items[a.DBItemIdx]
					a.yankTextToClipboard("Reconstructed SQL", sel.ReconstructedQuery)
				}
			}
		case 'L':
			if a.ActiveView == ViewNetEnum {
				a.NetLoopsOnly = !a.NetLoopsOnly
				a.NetItemIdx = 0
				a.NetItemScroll = 0
				if a.NetLoopsOnly {
					a.StatusMsg = "Conn & Enum: showing programmatic loops only"
				} else {
					a.StatusMsg = "Conn & Enum: showing all activity"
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
			if a.VisualSelectActive {
				cnt := a.commitVisualRangeToPins()
				a.StatusMsg = fmt.Sprintf("Selected %d event(s) — d:delete e:edit m:marker N:noise v:verify x:extract", cnt)
				return
			}
			if a.ActiveView == ViewNetEnum && a.FocusPane == PaneNetItems && !a.NetTargetMode {
				items := a.filteredNetEnumItems()
				if len(items) > 0 && a.NetItemIdx >= 0 && a.NetItemIdx < len(items) {
					evID := items[a.NetItemIdx].EventID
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
			} else if a.ActiveView == ViewDBQueries && a.FocusPane == PaneDBItems && !a.DBTargetMode {
				items := a.filteredDBQueryItems()
				if len(items) > 0 && a.DBItemIdx >= 0 && a.DBItemIdx < len(items) {
					evID := items[a.DBItemIdx].EventID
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
			} else if a.ActiveView == ViewEvents {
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
		case 's':
			if (a.ActiveView == ViewEvents && (a.FocusPane == PaneEventList || a.FocusPane == PaneLeadup)) ||
				(a.ActiveView == ViewNetEnum && a.FocusPane == PaneNetItems && !a.NetTargetMode) ||
				(a.ActiveView == ViewDBQueries && a.FocusPane == PaneDBItems && !a.DBTargetMode) {
				if !a.VisualSelectActive {
					anchor := a.SelectedEventIdx
					if a.FocusPane == PaneLeadup {
						anchor = a.LeadupSelIdx
					} else if a.FocusPane == PaneNetItems {
						anchor = a.NetItemIdx
					} else if a.FocusPane == PaneDBItems {
						anchor = a.DBItemIdx
					}
					a.VisualSelectActive = true
					a.VisualAnchorIdx = anchor
					a.VisualPane = a.FocusPane
					a.StatusMsg = "VISUAL SELECT — Up/Down to highlight range, s/Space:pin, d/e/m/N/v/x:apply, Esc:cancel"
				} else {
					cnt := a.commitVisualRangeToPins()
					a.StatusMsg = fmt.Sprintf("Committed %d highlighted event(s) to selection", cnt)
				}
			}
		case 'A':
			if a.ActiveView == ViewEvents || (a.ActiveView == ViewNetEnum && !a.NetTargetMode) || (a.ActiveView == ViewDBQueries && !a.DBTargetMode) {
				a.VisualSelectActive = false
				var rowIDs []int
				if a.ActiveView == ViewNetEnum {
					for _, it := range a.filteredNetEnumItems() {
						if it.EventID > 0 {
							rowIDs = append(rowIDs, it.EventID)
						}
					}
				} else if a.ActiveView == ViewDBQueries {
					for _, it := range a.filteredDBQueryItems() {
						if it.EventID > 0 {
							rowIDs = append(rowIDs, it.EventID)
						}
					}
				} else if a.FocusPane == PaneLeadup && a.Leadup != nil {
					for _, st := range a.Leadup.Steps {
						if st.EventID > 0 {
							rowIDs = append(rowIDs, st.EventID)
						}
					}
				} else {
					for _, ev := range a.Events {
						if ev.ID > 0 {
							rowIDs = append(rowIDs, ev.ID)
						}
					}
				}
				allPinned := len(rowIDs) > 0
				for _, id := range rowIDs {
					if !a.PinnedEvents[id] {
						allPinned = false
						break
					}
				}
				if allPinned {
					a.PinnedEvents = make(map[int]bool)
					a.StatusMsg = "Cleared all selected events"
				} else {
					a.PinnedEvents = make(map[int]bool, len(rowIDs))
					for _, id := range rowIDs {
						a.PinnedEvents[id] = true
					}
					a.StatusMsg = fmt.Sprintf("Selected all %d listed event(s)", len(a.PinnedEvents))
				}
			}
		case 'c':
			if a.ActiveView == ViewEvents || a.ActiveView == ViewNetEnum || a.ActiveView == ViewDBQueries {
				a.PinnedEvents = make(map[int]bool)
				a.VisualSelectActive = false
				a.StatusMsg = "Cleared pinned events & selection"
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
			a.requestNetEnumRefresh(q)
			a.requestDBQueriesRefresh(q)
		case 'x':
			if a.VisualSelectActive {
				a.commitVisualRangeToPins()
			}
			a.openExtractModal()
		case 'i':
			a.openIOCExtractModal()
		case 'H':
			a.openHostPickerModal()
		case 'R':
			a.openRebuildModal(rpc)
		case 'N':
			if a.ActiveView == ViewEvents || a.ActiveView == ViewNetEnum || a.ActiveView == ViewDBQueries {
				a.toggleNoiseForSelection(rpc, q)
			}
		case 'V':
			if a.ActiveView == ViewEvents || a.ActiveView == ViewNetEnum || a.ActiveView == ViewDBQueries {
				a.ShowNoise = !a.ShowNoise
				if a.ShowNoise {
					a.StatusMsg = "Showing noise events"
				} else {
					a.StatusMsg = "Hiding noise events"
				}
				a.requestEventsRefresh(q, 0)
				a.requestSelectedLeadup(q)
				a.requestNetEnumRefresh(q)
				a.requestDBQueriesRefresh(q)
			}
		case 'U':
			if a.ActiveView == ViewEvents || a.ActiveView == ViewNetEnum || a.ActiveView == ViewDBQueries {
				a.VerifiedOnly = !a.VerifiedOnly
				if a.VerifiedOnly {
					a.StatusMsg = "Showing verified events only"
				} else {
					a.StatusMsg = "Showing verified and automated events"
				}
				a.requestEventsRefresh(q, 0)
				a.requestNetEnumRefresh(q)
				a.requestDBQueriesRefresh(q)
			}
		case 'o':
			if a.ActiveView == ViewDBQueries {
				if a.DBTargetMode {
					if len(a.DBQueries.Targets) > 0 && a.DBTargetIdx >= 0 && a.DBTargetIdx < len(a.DBQueries.Targets) {
						eids := a.DBQueries.Targets[a.DBTargetIdx].EventIDs
						if len(eids) > 0 {
							a.openEventDetailModal(rpc, eids[0])
						}
					}
				} else {
					items := a.filteredDBQueryItems()
					if len(items) > 0 && a.DBItemIdx >= 0 && a.DBItemIdx < len(items) {
						a.openEventDetailModal(rpc, items[a.DBItemIdx].EventID)
					}
				}
			} else if a.ActiveView == ViewNetEnum {
				if a.NetTargetMode {
					if len(a.NetEnum.Targets) > 0 && a.NetTargetIdx >= 0 && a.NetTargetIdx < len(a.NetEnum.Targets) {
						eids := a.NetEnum.Targets[a.NetTargetIdx].EventIDs
						if len(eids) > 0 {
							a.openEventDetailModal(rpc, eids[0])
						}
					}
				} else {
					items := a.filteredNetEnumItems()
					if len(items) > 0 && a.NetItemIdx >= 0 && a.NetItemIdx < len(items) {
						a.openEventDetailModal(rpc, items[a.NetItemIdx].EventID)
					}
				}
			} else if a.ActiveView == ViewEvents {
				evID := 0
				if a.FocusPane == PaneLeadup && a.Leadup != nil && a.LeadupSelIdx >= 0 && a.LeadupSelIdx < len(a.Leadup.Steps) {
					evID = a.Leadup.Steps[a.LeadupSelIdx].EventID
				} else if len(a.Events) > 0 && a.SelectedEventIdx >= 0 && a.SelectedEventIdx < len(a.Events) {
					evID = a.Events[a.SelectedEventIdx].ID
				}
				if evID > 0 {
					a.openEventDetailModal(rpc, evID)
				}
			}
		case 'm':
			if a.ActiveView == ViewEvents || (a.ActiveView == ViewNetEnum && !a.NetTargetMode) || (a.ActiveView == ViewDBQueries && !a.DBTargetMode) {
				ids := a.selectedEventIDsForAction()
				if len(ids) > 1 {
					a.openBulkMitrePickerModal(rpc, ids)
				} else if len(ids) == 1 {
					a.openMitrePickerModal(rpc, ids[0], false)
				}
			}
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
			if a.ActiveView == ViewEvents || (a.ActiveView == ViewNetEnum && !a.NetTargetMode) || (a.ActiveView == ViewDBQueries && !a.DBTargetMode) {
				ids := a.selectedEventIDsForAction()
				if len(ids) > 1 {
					a.openBulkEditEventModal(ids)
				} else if len(ids) == 1 {
					a.openEditEventModal(rpc, ids[0], false)
				}
			} else if a.ActiveView == ViewGraph && a.Detail != nil {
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
			if a.ActiveView == ViewEvents || (a.ActiveView == ViewNetEnum && !a.NetTargetMode) || (a.ActiveView == ViewDBQueries && !a.DBTargetMode) {
				a.toggleVerifiedForSelection(rpc, q)
			} else if a.ActiveView == ViewGraph && a.Detail != nil {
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
			if a.ActiveView == ViewNetEnum {
				a.NetTargetMode = !a.NetTargetMode
				if a.NetTargetMode {
					a.FocusPane = PaneNetItems
					a.StatusMsg = "Conn & Enum: Unique Targets Rollup"
				} else {
					a.StatusMsg = "Conn & Enum: Activity & Programmatic Loops"
				}
			} else if a.ActiveView == ViewDBQueries {
				a.DBTargetMode = !a.DBTargetMode
				if a.DBTargetMode {
					a.FocusPane = PaneDBItems
					a.StatusMsg = "DB Queries: Tables & DB Targets Rollup"
				} else {
					a.StatusMsg = "DB Queries: Extracted & Concatenated Queries"
				}
			} else if a.ActiveView == ViewGraph && a.Detail != nil {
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
			if a.ActiveView == ViewEvents || (a.ActiveView == ViewNetEnum && !a.NetTargetMode) || (a.ActiveView == ViewDBQueries && !a.DBTargetMode) {
				ids := a.selectedEventIDsForAction()
				if len(ids) > 0 {
					msg := fmt.Sprintf("Delete event #%d permanently from DB?", ids[0])
					title := "Confirm Delete Event"
					if len(ids) > 1 {
						msg = fmt.Sprintf("Delete %d selected event(s) permanently from DB?", len(ids))
						title = fmt.Sprintf("Confirm Delete %d Events", len(ids))
					}
					a.Modal = &ModalState{
						Kind:           ModalConfirmDelete,
						Title:          title,
						ConfirmMsg:     msg,
						DeleteKind:     "events",
						DeleteEventIDs: ids,
					}
				}
			} else if a.ActiveView == ViewGraph {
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
	case PaneNetCats:
		maxIdx := len(a.NetEnum.Categories)
		next := maxInt(0, minInt(maxIdx, a.NetCatIdx+delta))
		if next != a.NetCatIdx {
			a.NetCatIdx = next
			a.NetItemIdx = 0
			a.NetItemScroll = 0
		}
	case PaneNetItems:
		if a.NetTargetMode {
			if len(a.NetEnum.Targets) == 0 {
				return
			}
			a.NetTargetIdx = maxInt(0, minInt(len(a.NetEnum.Targets)-1, a.NetTargetIdx+delta))
		} else {
			items := a.filteredNetEnumItems()
			if len(items) == 0 {
				return
			}
			a.NetItemIdx = maxInt(0, minInt(len(items)-1, a.NetItemIdx+delta))
		}
	case PaneDBCats:
		maxIdx := len(a.DBQueries.Categories)
		next := maxInt(0, minInt(maxIdx, a.DBCatIdx+delta))
		if next != a.DBCatIdx {
			a.DBCatIdx = next
			a.DBItemIdx = 0
			a.DBItemScroll = 0
		}
	case PaneDBItems:
		if a.DBTargetMode {
			if len(a.DBQueries.Targets) == 0 {
				return
			}
			a.DBTargetIdx = maxInt(0, minInt(len(a.DBQueries.Targets)-1, a.DBTargetIdx+delta))
		} else {
			items := a.filteredDBQueryItems()
			if len(items) == 0 {
				return
			}
			a.DBItemIdx = maxInt(0, minInt(len(items)-1, a.DBItemIdx+delta))
		}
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
	case PaneNetCats:
		next := 0
		if toEnd {
			next = len(a.NetEnum.Categories)
		}
		if next != a.NetCatIdx {
			a.NetCatIdx = next
			a.NetItemIdx = 0
			a.NetItemScroll = 0
		}
	case PaneNetItems:
		if a.NetTargetMode {
			if len(a.NetEnum.Targets) == 0 {
				return
			}
			if toEnd {
				a.NetTargetIdx = len(a.NetEnum.Targets) - 1
			} else {
				a.NetTargetIdx = 0
			}
		} else {
			items := a.filteredNetEnumItems()
			if len(items) == 0 {
				return
			}
			if toEnd {
				a.NetItemIdx = len(items) - 1
			} else {
				a.NetItemIdx = 0
			}
		}
	case PaneDBCats:
		next := 0
		if toEnd {
			next = len(a.DBQueries.Categories)
		}
		if next != a.DBCatIdx {
			a.DBCatIdx = next
			a.DBItemIdx = 0
			a.DBItemScroll = 0
		}
	case PaneDBItems:
		if a.DBTargetMode {
			if len(a.DBQueries.Targets) == 0 {
				return
			}
			if toEnd {
				a.DBTargetIdx = len(a.DBQueries.Targets) - 1
			} else {
				a.DBTargetIdx = 0
			}
		} else {
			items := a.filteredDBQueryItems()
			if len(items) == 0 {
				return
			}
			if toEnd {
				a.DBItemIdx = len(items) - 1
			} else {
				a.DBItemIdx = 0
			}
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
		leadupReqCh: make(chan leadupReq, 1),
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
			evRes, err := rpc.ListEvents(cmd.evQuery, "", cmd.hosts, cmd.mitreFilter, cmd.findingsOnly, cmd.includeNoise, cmd.verifiedOnly, cmd.limit, 0)
			if err != nil {
				return rpcResult{kind: resEvents, seq: cmd.seq, err: err}
			}
			return rpcResult{kind: resEvents, seq: cmd.seq, evList: evRes, keepEventID: cmd.keepEventID}
		case cmdMitreBreakdown:
			mb, err := rpc.MitreBreakdown(cmd.hosts)
			return rpcResult{kind: resMitreBreakdown, seq: cmd.seq, mitre: mb, err: err}
		case cmdNetEnum:
			ne, err := rpc.ConnectionsEnum(cmd.hosts, cmd.includeNoise, cmd.verifiedOnly)
			return rpcResult{kind: resNetEnum, seq: cmd.seq, netEnum: ne, err: err}
		case cmdDBQueries:
			dq, err := rpc.DBQueries(cmd.hosts, cmd.includeNoise, cmd.verifiedOnly)
			return rpcResult{kind: resDBQueries, seq: cmd.seq, dbQueries: dq, err: err}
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
			case lreq := <-q.leadupReqCh:
				lu, err := rpc.EventLeadup(lreq.eventID, lreq.includeNoise)
				if !sendRes(rpcResult{kind: resLeadup, eventID: lreq.eventID, leadup: lu, err: err}) {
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
	// Render immediately, then load Events + Summary/Graph + MITRE ATT&CK + Conn & Enum in parallel asynchronously.
	app.requestEventsRefresh(q, 0)
	app.requestRefresh(q, 0)
	app.requestMitreRefresh(q)
	app.requestNetEnumRefresh(q)
	app.requestDBQueriesRefresh(q)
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

			case resNetEnum:
				if res.seq != app.netEnumSeq {
					break
				}
				app.LoadingNetEnum = false
				if res.err != nil {
					app.StatusMsg = "Error loading connections & enumeration: " + res.err.Error()
					dirty = true
					break
				}
				app.NetEnum = res.netEnum
				if app.NetCatIdx > len(app.NetEnum.Categories) {
					app.NetCatIdx = 0
				}
				items := app.filteredNetEnumItems()
				if len(items) == 0 {
					app.NetItemIdx = 0
				} else if app.NetItemIdx >= len(items) {
					app.NetItemIdx = len(items) - 1
				}
				if len(app.NetEnum.Targets) == 0 {
					app.NetTargetIdx = 0
				} else if app.NetTargetIdx >= len(app.NetEnum.Targets) {
					app.NetTargetIdx = len(app.NetEnum.Targets) - 1
				}
				dirty = true

			case resDBQueries:
				if res.seq != app.dbQueriesSeq {
					break
				}
				app.LoadingDBQueries = false
				if res.err != nil {
					app.StatusMsg = "Error loading DB queries: " + res.err.Error()
					dirty = true
					break
				}
				app.DBQueries = res.dbQueries
				if app.DBCatIdx > len(app.DBQueries.Categories) {
					app.DBCatIdx = 0
				}
				items := app.filteredDBQueryItems()
				if len(items) == 0 {
					app.DBItemIdx = 0
				} else if app.DBItemIdx >= len(items) {
					app.DBItemIdx = len(items) - 1
				}
				if len(app.DBQueries.Targets) == 0 {
					app.DBTargetIdx = 0
				} else if app.DBTargetIdx >= len(app.DBQueries.Targets) {
					app.DBTargetIdx = len(app.DBQueries.Targets) - 1
				}
				dirty = true
			}
		}

		if dirty && !app.Quit {
			_, _ = os.Stdout.WriteString(RenderScreen(app, w, h))
		}
	}
}
