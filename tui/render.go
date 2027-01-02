package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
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
	ansiBgPin    = "\x1b[48;5;23m\x1b[38;5;254m"
	ansiBgVisual = "\x1b[48;5;29m\x1b[97m"
	ansiBgTarget = "\x1b[48;5;52m\x1b[97m"
	ansiBgBox    = "\x1b[48;5;234m\x1b[38;5;252m"
	ansiBgFoot   = "\x1b[48;5;235m\x1b[38;5;250m"
)

type ViewMode int

const (
	ViewEvents ViewMode = iota
	ViewGraph
	ViewMitre
	ViewNetEnum
	ViewDBQueries
)

type PaneID int

const (
	PaneNodes PaneID = iota
	PaneGraph
	PaneInspector
	PaneEventList
	PaneLeadup
	PaneMitreTactics
	PaneMitreTechs
	PaneNetCats
	PaneNetItems
	PaneDBCats
	PaneDBItems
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
	ModalCSVColumns
	ModalIOCExtract
	ModalHostPicker
	ModalEventDetail
	ModalCopyPicker
	ModalEditEvent
	ModalMitrePicker
	ModalRebuildFiles
	ModalConfirmDelete
	ModalHelp
)

type FormField struct {
	Label     string
	Value     string
	Cursor    int
	CursorSet bool
}

type ModalState struct {
	Kind       ModalKind
	Title      string
	Fields     []FormField
	ActiveIdx  int
	Hint       string
	ConfirmMsg     string
	DeleteKind     string // "edge", "node", or "events"
	DeleteID       int
	DeleteEventIDs []int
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
	MitreFilter        string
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

	// MITRE ATT&CK breakdown view state
	Mitre             MitreBreakdown
	LoadingMitre      bool
	mitreSeq          int
	SelectedTacticIdx int
	TacticScroll      int
	SelectedTechIdx   int
	TechScroll        int

	// Connections, Loops & Enumeration view state ([4] Conn & Enum)
	NetEnum         NetEnumBreakdown
	LoadingNetEnum  bool
	netEnumSeq      int
	NetCatIdx       int
	NetCatScroll    int
	NetItemIdx      int
	NetItemScroll   int
	NetTargetIdx    int
	NetTargetScroll int
	NetTargetMode   bool
	NetLoopsOnly    bool
	NetLinuxADOnly  bool

	// [5] DB Queries view state
	DBQueries        DBQueryBreakdown
	LoadingDBQueries bool
	dbQueriesSeq     int
	DBCatIdx         int
	DBCatScroll      int
	DBItemIdx        int
	DBItemScroll     int
	DBConcatOnly     bool
	DBTargetMode     bool
	DBTargetIdx      int
	DBTargetScroll   int

	// Multi-host focus filter state (empty = all hosts)
	AvailableHosts   []HostStat
	FocusHosts       []string
	HostPickerIdx    int
	HostPickerScroll int
	HostPickerDraft  map[string]bool

	// Full event detail & noise triage modal state
	EventDetail             *EventDetail
	EventDetailScroll       int
	ShowNoise               bool
	VerifiedOnly            bool
	EditEventID             int
	EditEventIDs            []int
	EditEventHost           string
	EditEventSource         string
	EditEventLoc            string
	EditEventRowIdx         int
	EditEventStatusIdx      int
	EditEventSevIdx         int
	EditEventVerified       bool
	EditEventVerifiedMode   int // bulk: 0=Keep, 1=Verified, 2=Automated
	EditEventMitre          string
	EditEventDefaultMitre   string
	EditEventMitreAction    int // bulk: 0=Keep, 1=Set, 2=ResetAuto
	EditEventNotes          string
	EditEventNotesCursor    int
	EditEventReturnDetail   bool
	VisualSelectActive      bool
	VisualAnchorIdx         int
	VisualPane              PaneID
	CopyPickerItems         []copyItem
	CopyPickerIdx           int
	CopyPickerReturn        ModalKind
	MitreCatalog            []MitreCatalogItem
	MitrePickerEventID      int
	MitrePickerEventIDs     []int
	MitrePickerQuery        string
	MitrePickerIdx          int
	MitrePickerOrigAuto     map[string]bool
	MitrePickerCurrentLabel string
	MitrePickerHadInitial   bool
	MitrePickerDirty        bool
	MitrePickerScroll       int
	MitrePickerChecks       map[string]bool
	MitrePickerReturnDetail bool
	MitrePickerReturnEdit   bool

	// Interactive IOC checkbox picker state
	IOCPickerIdx          int
	IOCPickerChecks       map[string]bool
	IOCPickerPath         string
	IOCPickerPathCursor   int
	IOCPickerUnique       bool
	IOCPickerFindingsOnly bool
	IOCPickerVerifiedOnly bool
	IOCPickerDecodeB64    bool
	IOCPickerEditingPath  bool

	// File reconstruction modal state
	RebuiltFiles         []RebuiltFileItem
	RebuildIdx           int
	RebuildScroll        int
	RebuildChecks        map[string]bool
	RebuildOutDir        string
	RebuildDirCursor     int
	RebuildEditingDir    bool
	RebuildPreviewScroll int

	// Structured Extract modal state
	ExtractRowIdx         int
	ExtractScopeIdx       int
	ExtractFormatIdx      int
	ExtractPath           string
	ExtractPathCursor     int
	ExtractPathCustom     bool
	ExtractTitle          string
	ExtractTitleCursor    int
	ExtractTitleCustom    bool
	ExtractIncludeCards   bool
	ExtractIncludeTable   bool
	ExtractIncludeDecoded bool
	ExtractIncludeMitre   bool
	ExtractIncludeNotes   bool
	ExtractVerifiedOnly   bool

	// Select & order CSV column picker state
	CSVColSelections   map[string][]csvColItem
	CSVColPickerSchema string
	CSVColPickerReturn ModalKind
	CSVColPickerItems  []csvColItem
	CSVColPickerIdx    int
	CSVColPickerScroll int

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

// runeDisplayWidth returns the approximate terminal column width of r (0, 1, or 2)
// using stdlib unicode tables so wide CJK/emoji runes never break box alignment.
func runeDisplayWidth(r rune) int {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	// East Asian Wide / Fullwidth & common emoji blocks
	if (r >= 0x1100 && r <= 0x115f) ||
		(r >= 0x2e80 && r <= 0x303e) ||
		(r >= 0x3040 && r <= 0xa4cf) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe10 && r <= 0xfe6f) ||
		(r >= 0xff00 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x1f300 && r <= 0x1faff) ||
		(r >= 0x20000 && r <= 0x2fffd) {
		return 2
	}
	return 1
}

// sanitizeOneLine strips embedded ANSI CSI/OSC escape sequences and replaces
// C0/C1 control characters with spaces so untrusted log text cannot corrupt the TUI.
func sanitizeOneLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] == 0x1b {
			if i+1 < len(s) && s[i+1] == '[' {
				i += 2
				for i < len(s) && !(s[i] >= 0x40 && s[i] <= 0x7e) {
					i++
				}
				if i < len(s) {
					i++
				}
				continue
			}
			if i+1 < len(s) && s[i+1] == ']' {
				i += 2
				for i < len(s) {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
				continue
			}
			i++
			continue
		}
		r := rune(s[i])
		w := 1
		if s[i] >= 0x80 {
			for _, dec := range s[i:] {
				r = dec
				w = len(string(dec))
				break
			}
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		i += w
	}
	return b.String()
}

func clipRunes(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	s = sanitizeOneLine(s)
	total := 0
	for _, r := range s {
		total += runeDisplayWidth(r)
	}
	if total <= maxW {
		return s
	}
	if maxW <= 3 {
		var out strings.Builder
		used := 0
		for _, r := range s {
			rw := runeDisplayWidth(r)
			if used+rw > maxW {
				break
			}
			out.WriteRune(r)
			used += rw
		}
		return out.String()
	}
	limit := maxW - 3
	var out strings.Builder
	used := 0
	for _, r := range s {
		rw := runeDisplayWidth(r)
		if used+rw > limit {
			break
		}
		out.WriteRune(r)
		used += rw
	}
	out.WriteString("...")
	return out.String()
}

func padRunes(s string, width int) string {
	if width <= 0 {
		return ""
	}
	c := clipRunes(s, width)
	n := 0
	for _, r := range c {
		n += runeDisplayWidth(r)
	}
	if n >= width {
		return c
	}
	return c + strings.Repeat(" ", width-n)
}

// visibleRuneLen counts printed terminal columns ignoring ANSI CSI escape sequences.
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
		n += runeDisplayWidth(r)
	}
	return n
}

// clipVisible truncates a string with ANSI codes to at most maxW printed columns.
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
		rw := runeDisplayWidth(r)
		if vis+rw > maxW {
			break
		}
		out.WriteRune(r)
		vis += rw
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

func wrapMultiline(s string, maxW, maxTotalLines int) []string {
	if maxW <= 0 || maxTotalLines <= 0 {
		return nil
	}
	rawLines := strings.Split(s, "\n")
	var out []string
	for li, raw := range rawLines {
		raw = strings.TrimSuffix(raw, "\r")
		clean := sanitizeOneLine(raw)
		r := []rune(clean)
		if len(r) == 0 {
			if len(out) >= maxTotalLines {
				break
			}
			out = append(out, "")
			continue
		}
		for i := 0; i < len(r); i += maxW {
			end := i + maxW
			if end > len(r) {
				end = len(r)
			}
			if len(out) == maxTotalLines-1 && (end < len(r) || li < len(rawLines)-1) {
				if maxW > 3 {
					lim := minInt(end, i+maxW-3)
					out = append(out, string(r[i:lim])+"...")
				} else {
					out = append(out, string(r[i:end]))
				}
				return out
			}
			out = append(out, string(r[i:end]))
			if len(out) >= maxTotalLines {
				return out
			}
		}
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
				attTag := ""
				if st.MitreTechniques != "" {
					firstID := strings.TrimSpace(strings.Split(st.MitreTechniques, ",")[0])
					attTag = " [" + firstID + "]"
				}
				line := fmt.Sprintf("  %d. [%s] %s — %s%s", st.StepIndex, st.Stage, ts, st.Summary, attTag)
				out = append(out, clipRunes(line, width))
				if st.EventText != "" && st.EventText != st.Summary {
					out = append(out, ansiMuted+"     "+clipRunes(st.EventText, maxInt(10, width-5))+ansiReset)
				}
				if len(st.MitreAttack) > 0 {
					mr := st.MitreAttack[0]
					extra := ""
					if len(st.MitreAttack) > 1 {
						extra = fmt.Sprintf(" (+%d)", len(st.MitreAttack)-1)
					}
					tac := ""
					if mr.Tactic != "" {
						tac = " (" + mr.Tactic + ")"
					}
					attLine := fmt.Sprintf("%s %s%s%s", mr.ID, mr.Name, tac, extra)
					out = append(out, ansiMagenta+"     [ATT&CK] "+clipRunes(attLine, maxInt(10, width-14))+ansiReset)
					if mr.URL != "" {
						out = append(out, ansiMuted+"     "+clipRunes(mr.URL, maxInt(10, width-5))+ansiReset)
					}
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

func (a *AppState) visualRangeBounds(pane PaneID) (int, int, bool) {
	if !a.VisualSelectActive || a.VisualPane != pane {
		return 0, 0, false
	}
	var cur, n int
	switch pane {
	case PaneEventList:
		cur, n = a.SelectedEventIdx, len(a.Events)
	case PaneLeadup:
		if a.Leadup != nil {
			cur, n = a.LeadupSelIdx, len(a.Leadup.Steps)
		}
	case PaneNetItems:
		if !a.NetTargetMode {
			cur, n = a.NetItemIdx, len(a.filteredNetEnumItems())
		}
	case PaneDBItems:
		if !a.DBTargetMode {
			cur, n = a.DBItemIdx, len(a.filteredDBQueryItems())
		}
	default:
		return 0, 0, false
	}
	if n == 0 {
		return 0, 0, false
	}
	lo, hi := a.VisualAnchorIdx, cur
	if lo > hi {
		lo, hi = hi, lo
	}
	lo = maxInt(0, minInt(n-1, lo))
	hi = maxInt(0, minInt(n-1, hi))
	return lo, hi, true
}

func (a *AppState) isRowInVisualRange(pane PaneID, idx int) bool {
	lo, hi, ok := a.visualRangeBounds(pane)
	return ok && idx >= lo && idx <= hi
}

func (a *AppState) selectedEventIDsForAction() []int {
	seen := make(map[int]bool)
	for id, on := range a.PinnedEvents {
		if on && id > 0 {
			seen[id] = true
		}
	}
	if a.VisualSelectActive {
		if lo, hi, ok := a.visualRangeBounds(a.VisualPane); ok {
			switch a.VisualPane {
			case PaneEventList:
				for i := lo; i <= hi && i < len(a.Events); i++ {
					if a.Events[i].ID > 0 {
						seen[a.Events[i].ID] = true
					}
				}
			case PaneLeadup:
				if a.Leadup != nil {
					for i := lo; i <= hi && i < len(a.Leadup.Steps); i++ {
						if a.Leadup.Steps[i].EventID > 0 {
							seen[a.Leadup.Steps[i].EventID] = true
						}
					}
				}
			case PaneNetItems:
				items := a.filteredNetEnumItems()
				for i := lo; i <= hi && i < len(items); i++ {
					if items[i].EventID > 0 {
						seen[items[i].EventID] = true
					}
				}
			case PaneDBItems:
				items := a.filteredDBQueryItems()
				for i := lo; i <= hi && i < len(items); i++ {
					if items[i].EventID > 0 {
						seen[items[i].EventID] = true
					}
				}
			}
		}
	}
	if len(seen) > 0 {
		out := make([]int, 0, len(seen))
		for id := range seen {
			out = append(out, id)
		}
		// Simple insertion sort to avoid adding sort import to render.go
		for i := 1; i < len(out); i++ {
			v := out[i]
			j := i - 1
			for j >= 0 && out[j] > v {
				out[j+1] = out[j]
				j--
			}
			out[j+1] = v
		}
		return out
	}
	if a.ActiveView == ViewNetEnum && a.FocusPane == PaneNetItems && !a.NetTargetMode {
		items := a.filteredNetEnumItems()
		if a.NetItemIdx >= 0 && a.NetItemIdx < len(items) && items[a.NetItemIdx].EventID > 0 {
			return []int{items[a.NetItemIdx].EventID}
		}
	}
	if a.ActiveView == ViewDBQueries && a.FocusPane == PaneDBItems && !a.DBTargetMode {
		items := a.filteredDBQueryItems()
		if a.DBItemIdx >= 0 && a.DBItemIdx < len(items) && items[a.DBItemIdx].EventID > 0 {
			return []int{items[a.DBItemIdx].EventID}
		}
	}
	if a.ActiveView == ViewEvents {
		if a.FocusPane == PaneLeadup && a.Leadup != nil && a.LeadupSelIdx >= 0 && a.LeadupSelIdx < len(a.Leadup.Steps) && a.Leadup.Steps[a.LeadupSelIdx].EventID > 0 {
			return []int{a.Leadup.Steps[a.LeadupSelIdx].EventID}
		}
		if a.SelectedEventIdx >= 0 && a.SelectedEventIdx < len(a.Events) && a.Events[a.SelectedEventIdx].ID > 0 {
			return []int{a.Events[a.SelectedEventIdx].ID}
		}
	}
	return nil
}

func renderTopHeader(a *AppState, w int) string {
	dbName := filepath.Base(a.DBPath)
	p1 := " [1] Events & Trace "
	p2 := " [2] Graph Explorer "
	p3 := " [3] MITRE ATT&CK "
	p4 := " [4] Conn & Enum "
	p5 := " [5] DB Queries "
	if w < 102 {
		p1 = " [1]Events "
		p2 = " [2]Graph "
		p3 = " [3]ATT&CK "
		p4 = " [4]Net "
		p5 = " [5]DB "
	} else if w < 126 {
		p2 = " [2] Graph "
		p4 = " [4] Net "
		p5 = " [5] DB "
	} else if w < 144 {
		p2 = " [2] Graph "
	}
	pill := func(lbl string, active bool) string {
		if active {
			return ansiBgPillOn + lbl + ansiBgHdr
		}
		return ansiMuted + lbl + ansiBgHdr
	}
	pills := pill(p1, a.ActiveView == ViewEvents) + " " + pill(p2, a.ActiveView == ViewGraph) + " " + pill(p3, a.ActiveView == ViewMitre) + " " + pill(p4, a.ActiveView == ViewNetEnum) + " " + pill(p5, a.ActiveView == ViewDBQueries)
	brand := " ◆ MOTLHALA CASE GRAPH "
	sep := "│ "
	gap := "  "
	if w < 90 {
		brand = " ◆ MOTLHALA "
		gap = " "
	}
	left := ansiBgHdr + ansiBold + ansiAccent + brand + ansiReset + ansiBgHdr + ansiMuted + sep + ansiWhite + dbName + ansiBgHdr + gap + pills
	right := ""
	if a.Summary.TimeStart != "" && w >= 142 {
		right = ansiMuted + shortTS(a.Summary.TimeStart) + " → " + shortTS(a.Summary.TimeEnd) + " "
	}
	space := w - visibleRuneLen(left) - visibleRuneLen(right)
	if space < 0 {
		return padVisible(left, w) + ansiReset
	}
	return left + strings.Repeat(" ", space) + right + ansiReset
}

func hostFocusBadge(a *AppState) string {
	if len(a.FocusHosts) == 0 {
		return ""
	}
	if len(a.FocusHosts) == 1 {
		return "HOST:" + a.FocusHosts[0]
	}
	joined := strings.Join(a.FocusHosts, ",")
	if len(joined) <= 22 {
		return "HOSTS:" + joined
	}
	if a.Summary.TotalHosts > 0 {
		return fmt.Sprintf("HOSTS:%d/%d", len(a.FocusHosts), a.Summary.TotalHosts)
	}
	return fmt.Sprintf("HOSTS:%d", len(a.FocusHosts))
}

func renderKPIRow(a *AppState, w int) []string {
	hostsLbl := fmt.Sprintf("%d hosts", a.Summary.HostsCount)
	if len(a.FocusHosts) > 0 && a.Summary.TotalHosts > 0 {
		hostsLbl = fmt.Sprintf("%d/%d hosts", a.Summary.HostsCount, a.Summary.TotalHosts)
	}
	if w < 84 {
		cW := w / 2
		rW := w - cW
		c1 := renderBox("Events", "", []string{
			fmt.Sprintf(" %s%s%s total  %s|%s  %s", ansiBold+ansiCyan, formatCount(a.Summary.Events), ansiReset, ansiBorder, ansiReset, hostsLbl),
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
		fmt.Sprintf(" %s%s%s  %s|%s  %s%s%s", ansiBold+ansiCyan, formatCount(a.Summary.Events), ansiReset, ansiBorder, ansiReset, ansiMuted, hostsLbl, ansiReset),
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
	if hb := hostFocusBadge(a); hb != "" {
		tags = append(tags, hb)
	}
	if a.FindingsOnly {
		tags = append(tags, "FINDINGS")
	}
	if a.VerifiedOnly {
		tags = append(tags, "VERIFIED")
	} else if a.Summary.VerifiedCount > 0 {
		tags = append(tags, fmt.Sprintf("VER:%d", a.Summary.VerifiedCount))
	}
	if a.ShowNoise {
		tags = append(tags, fmt.Sprintf("+NOISE(%d)", a.Summary.NoiseCount))
	} else if a.Summary.NoiseCount > 0 {
		tags = append(tags, fmt.Sprintf("NOISE:hidden(%d)", a.Summary.NoiseCount))
	}
	if a.MitreFilter != "" {
		tags = append(tags, "ATT&CK:"+a.MitreFilter)
	}
	if a.EventQuery != "" {
		tags = append(tags, "/"+a.EventQuery)
	}
	if lo, hi, ok := a.visualRangeBounds(PaneEventList); ok {
		tags = append(tags, fmt.Sprintf("VISUAL:%d", hi-lo+1))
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
			if ev.MitreTechniques != "" {
				firstID := strings.TrimSpace(strings.Split(ev.MitreTechniques, ",")[0])
				if firstID != "" {
					ruleOrSrc = "[" + firstID + "] " + ruleOrSrc
				}
			}
			isNoise := ev.TriageStatus == "noise"
			switch ev.TriageStatus {
			case "noise":
				ruleOrSrc = "[NOISE] " + ruleOrSrc
			case "confirmed":
				ruleOrSrc = "[CONF] " + ruleOrSrc
			case "suspicious":
				ruleOrSrc = "[SUSP] " + ruleOrSrc
			}
			if ev.Verified {
				ruleOrSrc = "[VER] " + ruleOrSrc
			}
			hostS := padRunes(emptyDash(ev.Host), 12)
			tsS := padRunes(shortTS(ev.TS), 19)
			rsS := padRunes(ruleOrSrc, 18)
			txtS := clipRunes(ev.Text, cmdW)
			inVis := a.isRowInVisualRange(PaneEventList, idx)
			isPin := a.PinnedEvents[ev.ID]
			gutter := " "
			if idx == a.SelectedEventIdx {
				gutter = selMark
			} else if inVis {
				gutter = "▌"
			}
			if idx == a.SelectedEventIdx {
				bg := ansiBgSel
				if a.FocusPane != PaneEventList {
					bg = ansiBgSelDim
				} else if inVis {
					bg = ansiBgVisual
				}
				line := fmt.Sprintf("%s%s %s  %s  %s  %s  %s", gutter, pinMark, tsS, hostS, badge, rsS, txtS)
				evBody = append(evBody, bg+padRunes(line, innerW)+ansiReset)
			} else if inVis {
				line := fmt.Sprintf("%s%s %s  %s  %s  %s  %s", gutter, pinMark, tsS, hostS, badge, rsS, txtS)
				evBody = append(evBody, ansiBgVisual+padRunes(line, innerW)+ansiReset)
			} else if isPin {
				line := fmt.Sprintf(" %s %s  %s  %s  %s  %s", pinMark, tsS, hostS, badge, rsS, txtS)
				evBody = append(evBody, ansiBgPin+padRunes(line, innerW)+ansiReset)
			} else if isNoise {
				line := fmt.Sprintf(" %s %s  %s  %s  %s  %s", pinMark, tsS, hostS, badge, rsS, txtS)
				evBody = append(evBody, ansiMuted+padRunes(line, innerW)+ansiReset)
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
	luRight := "Enter:inspect/jump  o:open  Space:pin  x:extract"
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
			if st.Verified {
				reasonTag = "[VER] " + reasonTag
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
			inVis := a.isRowInVisualRange(PaneLeadup, i)
			isPin := a.PinnedEvents[st.EventID]
			if isSel {
				bg := ansiBgSel
				if a.FocusPane != PaneLeadup {
					bg = ansiBgSelDim
				} else if inVis {
					bg = ansiBgVisual
				}
				if st.IsTarget && a.FocusPane != PaneLeadup {
					bg = ansiBgTarget
				}
				raw := fmt.Sprintf("▸%s #%02d %s  %s  %s", pinMark, st.StepIndex, tagS, tsS, txtS)
				disp = append(disp, luLine{stepIdx: i, text: bg + padRunes(raw, innerW) + ansiReset})
			} else if inVis {
				raw := fmt.Sprintf("▌%s #%02d %s  %s  %s", pinMark, st.StepIndex, tagS, tsS, txtS)
				disp = append(disp, luLine{stepIdx: i, text: ansiBgVisual + padRunes(raw, innerW) + ansiReset})
			} else if isPin {
				raw := fmt.Sprintf(" %s #%02d %s  %s  %s", pinMark, st.StepIndex, tagS, tsS, txtS)
				disp = append(disp, luLine{stepIdx: i, text: ansiBgPin + padRunes(raw, innerW) + ansiReset})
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
			if len(st.MitreAttack) > 0 {
				attW := maxInt(12, innerW-17)
				mr := st.MitreAttack[0]
				extra := ""
				if len(st.MitreAttack) > 1 {
					extra = fmt.Sprintf(" (+%d)", len(st.MitreAttack)-1)
				}
				tac := ""
				if mr.Tactic != "" {
					tac = " (" + mr.Tactic + ")"
				}
				var attText string
				if isSel {
					attText = fmt.Sprintf("%s %s%s%s — %s", mr.ID, mr.Name, tac, extra, mr.URL)
				} else {
					attText = fmt.Sprintf("%s %s%s%s", mr.ID, mr.Name, tac, extra)
				}
				disp = append(disp, luLine{stepIdx: -1, text: ansiMagenta + "       ↳ [ATT&CK] " + clipRunes(attText, attW) + ansiReset})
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

func (a *AppState) filteredMitreTechs() []MitreTechStat {
	if a.SelectedTacticIdx <= 0 || a.SelectedTacticIdx > len(a.Mitre.Tactics) {
		return a.Mitre.Techniques
	}
	tac := a.Mitre.Tactics[a.SelectedTacticIdx-1].Tactic
	out := make([]MitreTechStat, 0)
	for _, t := range a.Mitre.Techniques {
		if t.Tactic == tac {
			out = append(out, t)
		}
	}
	return out
}

func renderBar(val, maxVal, width int, color string) string {
	if width <= 0 {
		return ""
	}
	if maxVal <= 0 || val <= 0 {
		return ansiBorder + strings.Repeat("░", width) + ansiReset
	}
	filled := val * width / maxVal
	if filled < 1 {
		filled = 1
	}
	if filled > width {
		filled = width
	}
	return color + strings.Repeat("█", filled) + ansiBorder + strings.Repeat("░", width-filled) + ansiReset
}

func renderMitreView(a *AppState, w, bodyH int) []string {
	leftW := maxInt(26, minInt(46, w*37/100))
	rightW := maxInt(28, w-leftW)
	lInner := maxInt(20, leftW-2)
	rInner := maxInt(20, rightW-2)

	// --- Left Pane: Tactics in kill-chain order ---
	tTitle := fmt.Sprintf("MITRE ATT&CK Tactics (%d)", a.Mitre.TotalTactics)
	tRight := fmt.Sprintf("%d tech · %d hits", a.Mitre.TotalTechniques, a.Mitre.TotalFindings)
	if hb := hostFocusBadge(a); hb != "" {
		tRight = hb
	}
	if a.LoadingMitre && len(a.Mitre.Tactics) == 0 {
		tTitle = "Loading ATT&CK..."
		tRight = ""
	}
	barW := maxInt(4, minInt(9, lInner-29))
	tacNameW := maxInt(10, lInner-barW-13)
	tHdr := fmt.Sprintf(" %s  %4s  %4s  %s", padRunes("TACTIC", tacNameW), "TECH", "HITS", padRunes("SHARE", barW))
	tBody := make([]string, 0, bodyH-2)
	tBody = append(tBody, ansiBold+ansiBlue+padRunes(tHdr, lInner)+ansiReset)

	totalRows := 1 + len(a.Mitre.Tactics)
	tVis := maxInt(1, bodyH-3)
	if a.SelectedTacticIdx < a.TacticScroll {
		a.TacticScroll = a.SelectedTacticIdx
	}
	if a.SelectedTacticIdx >= a.TacticScroll+tVis {
		a.TacticScroll = a.SelectedTacticIdx - tVis + 1
	}
	if a.TacticScroll < 0 {
		a.TacticScroll = 0
	}

	maxHits := 0
	for _, tc := range a.Mitre.Tactics {
		if tc.Findings > maxHits {
			maxHits = tc.Findings
		}
	}

	if a.LoadingMitre && len(a.Mitre.Tactics) == 0 {
		tBody = append(tBody, ansiMuted+" Aggregating ATT&CK tactics..."+ansiReset)
	} else {
		for r := 0; r < tVis; r++ {
			idx := a.TacticScroll + r
			if idx >= totalRows {
				break
			}
			isSel := idx == a.SelectedTacticIdx
			if idx == 0 {
				raw := fmt.Sprintf("▸%s  %4d  %4d  %s", padRunes("ALL TACTICS", tacNameW), a.Mitre.TotalTechniques, a.Mitre.TotalFindings, strings.Repeat(" ", barW))
				if isSel {
					bg := ansiBgSel
					if a.FocusPane != PaneMitreTactics {
						bg = ansiBgSelDim
					}
					tBody = append(tBody, bg+padRunes(raw, lInner)+ansiReset)
				} else {
					tBody = append(tBody, ansiAccent+" "+padRunes("ALL TACTICS", tacNameW)+ansiReset+fmt.Sprintf("  %4d  %4d", a.Mitre.TotalTechniques, a.Mitre.TotalFindings))
				}
				continue
			}
			tc := a.Mitre.Tactics[idx-1]
			bar := renderBar(tc.Findings, maxHits, barW, sevColor(tc.MaxSeverity))
			pfx := " "
			if isSel {
				pfx = "▸"
			}
			nameS := padRunes(tc.Tactic, tacNameW)
			if isSel {
				bg := ansiBgSel
				if a.FocusPane != PaneMitreTactics {
					bg = ansiBgSelDim
				}
				plain := fmt.Sprintf("%s%s  %4d  %4d  %s", pfx, nameS, tc.Techniques, tc.Findings, strings.Repeat("█", maxInt(1, tc.Findings*barW/maxInt(1, maxHits))))
				tBody = append(tBody, bg+padRunes(plain, lInner)+ansiReset)
			} else {
				tBody = append(tBody, fmt.Sprintf("%s%s%s%s  %4d  %4d  %s", pfx, sevColor(tc.MaxSeverity), nameS, ansiReset, tc.Techniques, tc.Findings, bar))
			}
		}
	}
	leftBox := renderBox(tTitle, tRight, tBody, leftW, bodyH, a.FocusPane == PaneMitreTactics, ansiMagenta)

	// --- Right Pane: Filtered Techniques + Selected Detail Strip ---
	techs := a.filteredMitreTechs()
	activeTac := "ALL TACTICS"
	if a.SelectedTacticIdx > 0 && a.SelectedTacticIdx <= len(a.Mitre.Tactics) {
		activeTac = a.Mitre.Tactics[a.SelectedTacticIdx-1].Tactic
	}
	if a.SelectedTechIdx >= len(techs) && len(techs) > 0 {
		a.SelectedTechIdx = len(techs) - 1
	}
	if a.SelectedTechIdx < 0 {
		a.SelectedTechIdx = 0
	}

	rTitle := fmt.Sprintf("Techniques (%d)", len(techs))
	rRight := activeTac

	detailRows := 4
	tblRowsH := maxInt(2, bodyH-2-detailRows)
	rBody := make([]string, 0, bodyH-2)

	nameW := maxInt(12, rInner-34)
	rHdr := fmt.Sprintf(" %-4s  %-9s  %s  %4s  %3s  %4s", "SEV", "ID", padRunes("TECHNIQUE", nameW), "HITS", "EV", "HOST")
	rBody = append(rBody, ansiBold+ansiBlue+padRunes(rHdr, rInner)+ansiReset)

	listVis := maxInt(1, tblRowsH-1)
	if len(techs) == 0 {
		msg := " No MITRE ATT&CK findings mapped yet."
		if a.LoadingMitre {
			msg = " Loading MITRE ATT&CK techniques..."
		}
		rBody = append(rBody, ansiMuted+msg+ansiReset)
	} else {
		if a.SelectedTechIdx < a.TechScroll {
			a.TechScroll = a.SelectedTechIdx
		}
		if a.SelectedTechIdx >= a.TechScroll+listVis {
			a.TechScroll = a.SelectedTechIdx - listVis + 1
		}
		if a.TechScroll < 0 {
			a.TechScroll = 0
		}
		for r := 0; r < listVis; r++ {
			idx := a.TechScroll + r
			if idx >= len(techs) {
				break
			}
			t := techs[idx]
			badge, bCol := sevBadge(t.MaxSeverity)
			idS := padRunes(t.ID, 9)
			nmS := padRunes(t.Name, nameW)
			isSel := idx == a.SelectedTechIdx
			if isSel {
				bg := ansiBgSel
				if a.FocusPane != PaneMitreTechs {
					bg = ansiBgSelDim
				}
				line := fmt.Sprintf("▸%s  %s  %s  %4d  %3d  %4d", badge, idS, nmS, t.Findings, t.Events, len(t.Hosts))
				rBody = append(rBody, bg+padRunes(line, rInner)+ansiReset)
			} else {
				rBody = append(rBody, fmt.Sprintf(" %s%s%s  %s%s%s  %s  %4d  %3d  %4d",
					bCol, badge, ansiReset,
					ansiMagenta, idS, ansiReset,
					nmS, t.Findings, t.Events, len(t.Hosts),
				))
			}
		}
	}

	// Pad table area so the detail strip stays pinned cleanly at the bottom
	for len(rBody) < tblRowsH {
		rBody = append(rBody, "")
	}
	rBody = append(rBody, ansiBorder+strings.Repeat("─", rInner)+ansiReset)
	if len(techs) > 0 && a.SelectedTechIdx >= 0 && a.SelectedTechIdx < len(techs) {
		sel := techs[a.SelectedTechIdx]
		badge, bCol := sevBadge(sel.MaxSeverity)
		hdr := fmt.Sprintf(" %s%s%s %s%s — %s%s  %s(%s)%s",
			bCol, badge, ansiReset,
			ansiBold+ansiMagenta, sel.ID, sel.Name, ansiReset,
			ansiMuted, sel.Tactic, ansiReset,
		)
		rBody = append(rBody, padVisible(hdr, rInner))
		rBody = append(rBody, ansiCyan+" URL: "+ansiWhite+clipRunes(sel.URL, maxInt(10, rInner-6))+ansiReset)
		hostList := "-"
		if len(sel.Hosts) > 0 {
			hostList = strings.Join(sel.Hosts, ", ")
		}
		meta := fmt.Sprintf(" Hosts (%d): %s  │  Enter:filter Events  F:filter Tactic", len(sel.Hosts), hostList)
		if sel.VerifiedEvents > 0 {
			meta = fmt.Sprintf(" ✓%d verified  │%s", sel.VerifiedEvents, meta)
		}
		rBody = append(rBody, ansiMuted+clipRunes(meta, rInner)+ansiReset)
	} else {
		rBody = append(rBody, ansiMuted+" Select a technique to inspect its ATT&CK reference link."+ansiReset)
		rBody = append(rBody, "")
		rBody = append(rBody, "")
	}

	rightBox := renderBox(rTitle, rRight, rBody, rightW, bodyH, a.FocusPane == PaneMitreTechs, ansiMagenta)
	return joinHorizontal(leftBox, rightBox, leftW, rightW, "")
}

func netProtoMatchesCategory(proto, catKey string) bool {
	switch catKey {
	case "proto_ssh":
		return proto == "ssh"
	case "proto_winrm":
		return proto == "winrm"
	case "proto_ldap":
		return proto == "ldap"
	case "proto_kerberos":
		return proto == "kerberos"
	case "proto_smb":
		return proto == "smb"
	case "proto_rdp":
		return proto == "rdp" || proto == "telnet"
	case "proto_http_net":
		return proto == "http" || proto == "nc" || proto == "dev_tcp"
	default:
		return false
	}
}

func (a *AppState) filteredNetEnumItems() []NetEnumItem {
	catKey := ""
	if a.NetCatIdx > 0 && a.NetCatIdx <= len(a.NetEnum.Categories) {
		catKey = a.NetEnum.Categories[a.NetCatIdx-1].Key
	}
	var out []NetEnumItem
	for _, it := range a.NetEnum.Items {
		if a.NetLinuxADOnly && !it.LinuxADAlert {
			continue
		}
		if catKey != "" && it.Category != catKey && !(it.Kind == "loop" && netProtoMatchesCategory(it.Protocol, catKey)) {
			continue
		}
		if a.NetLoopsOnly && !it.IsLoop {
			continue
		}
		out = append(out, it)
	}
	return out
}

func shortAlertBadge(tag string) string {
	switch strings.ToUpper(tag) {
	case "LINUX->KERBEROS":
		return "[LNX→KRB]"
	case "LINUX->WINRM":
		return "[LNX→WINRM]"
	case "LINUX->SMB":
		return "[LNX→SMB]"
	case "LINUX->LDAP":
		return "[LNX→LDAP]"
	default:
		if tag != "" {
			return "[" + tag + "]"
		}
		return ""
	}
}

func netScopeBadge(scope string) (string, string) {
	switch strings.ToLower(scope) {
	case "internal":
		return "INT ", ansiCyan
	case "internet":
		return "EXT ", ansiRed
	case "cidr":
		return "CIDR", ansiOrange
	case "file":
		return "FILE", ansiMagenta
	case "hostname":
		return "HOST", ansiYellow
	default:
		return "    ", ansiMuted
	}
}

func renderNetEnumView(a *AppState, w, bodyH int) []string {
	leftW := maxInt(24, minInt(40, w*32/100))
	rightW := maxInt(30, w-leftW)
	lInner := maxInt(18, leftW-2)
	rInner := maxInt(22, rightW-2)

	// --- Left Pane: Categories ---
	cTitle := fmt.Sprintf("Conn & Enum (%d)", a.NetEnum.Summary.TotalItems)
	cRight := fmt.Sprintf("%dL %dC %dT", a.NetEnum.Summary.TotalLoops, a.NetEnum.Summary.TotalConnections, a.NetEnum.Summary.UniqueTargets)
	if hb := hostFocusBadge(a); hb != "" {
		cRight = hb
	}
	if a.LoadingNetEnum && len(a.NetEnum.Categories) == 0 {
		cTitle = "Loading Conn & Enum..."
		cRight = ""
	}
	barW := maxInt(3, minInt(7, lInner-25))
	catNameW := maxInt(9, lInner-barW-9)
	cHdr := fmt.Sprintf(" %s  %4s  %s", padRunes("CATEGORY", catNameW), "HITS", padRunes("SHARE", barW))
	cBody := make([]string, 0, bodyH-2)
	cBody = append(cBody, ansiBold+ansiBlue+padRunes(cHdr, lInner)+ansiReset)

	totalRows := 1 + len(a.NetEnum.Categories)
	cVis := maxInt(1, bodyH-4)
	if a.NetCatIdx < a.NetCatScroll {
		a.NetCatScroll = a.NetCatIdx
	}
	if a.NetCatIdx >= a.NetCatScroll+cVis {
		a.NetCatScroll = a.NetCatIdx - cVis + 1
	}
	if a.NetCatScroll < 0 {
		a.NetCatScroll = 0
	}
	maxHits := 0
	for _, cat := range a.NetEnum.Categories {
		if cat.Count > maxHits {
			maxHits = cat.Count
		}
	}
	if a.LoadingNetEnum && len(a.NetEnum.Categories) == 0 {
		cBody = append(cBody, ansiMuted+" Scanning loops & connections..."+ansiReset)
	} else {
		for r := 0; r < cVis; r++ {
			idx := a.NetCatScroll + r
			if idx >= totalRows {
				break
			}
			isSel := idx == a.NetCatIdx
			if idx == 0 {
				raw := fmt.Sprintf("▸%s  %4d  %s", padRunes("ALL ACTIVITY", catNameW), a.NetEnum.Summary.TotalItems, strings.Repeat(" ", barW))
				if isSel {
					bg := ansiBgSel
					if a.FocusPane != PaneNetCats {
						bg = ansiBgSelDim
					}
					cBody = append(cBody, bg+padRunes(raw, lInner)+ansiReset)
				} else {
					cBody = append(cBody, ansiAccent+" "+padRunes("ALL ACTIVITY", catNameW)+ansiReset+fmt.Sprintf("  %4d", a.NetEnum.Summary.TotalItems))
				}
				continue
			}
			cat := a.NetEnum.Categories[idx-1]
			col := sevColor(cat.MaxSeverity)
			switch cat.Key {
			case "loop":
				col = ansiOrange
			case "proto_kerberos":
				if a.NetEnum.Summary.LinuxKerberos > 0 {
					col = ansiBold + ansiRed
				} else {
					col = ansiMagenta
				}
			case "proto_winrm", "proto_smb", "proto_ldap":
				col = ansiYellow
			case "proto_ssh":
				col = ansiCyan
			}
			bar := renderBar(cat.Count, maxHits, barW, col)
			pfx := " "
			if isSel {
				pfx = "▸"
			}
			nm := padRunes(cat.Label, catNameW)
			if isSel {
				bg := ansiBgSel
				if a.FocusPane != PaneNetCats {
					bg = ansiBgSelDim
				}
				plain := fmt.Sprintf("%s%s  %4d  %s", pfx, nm, cat.Count, strings.Repeat("█", maxInt(1, cat.Count*barW/maxInt(1, maxHits))))
				cBody = append(cBody, bg+padRunes(plain, lInner)+ansiReset)
			} else {
				cBody = append(cBody, fmt.Sprintf("%s%s%s%s  %4d  %s", pfx, col, nm, ansiReset, cat.Count, bar))
			}
		}
	}
	for len(cBody) < bodyH-3 {
		cBody = append(cBody, "")
	}
	sumLine := fmt.Sprintf(" INT:%d  EXT:%d  LNX-KRB:%d  ENUM:%d", a.NetEnum.Summary.InternalTargets, a.NetEnum.Summary.InternetTargets, a.NetEnum.Summary.LinuxKerberos, a.NetEnum.Summary.TotalEnum)
	if a.NetEnum.Summary.LinuxKerberos == 0 && a.NetEnum.Summary.LinuxADAlerts > 0 {
		sumLine = fmt.Sprintf(" INT:%d  EXT:%d  LNX-AD:%d  ENUM:%d", a.NetEnum.Summary.InternalTargets, a.NetEnum.Summary.InternetTargets, a.NetEnum.Summary.LinuxADAlerts, a.NetEnum.Summary.TotalEnum)
	}
	cBody = append(cBody, ansiMuted+clipRunes(sumLine, lInner)+ansiReset)
	leftBox := renderBox(cTitle, cRight, cBody, leftW, bodyH, a.FocusPane == PaneNetCats, ansiAccent)

	// --- Right Pane: Activity/Loops table OR Unique Targets Rollup ---
	detailRows := 4
	if !a.NetTargetMode {
		detailRows = 5
	}
	tblRowsH := maxInt(2, bodyH-2-detailRows)
	rBody := make([]string, 0, bodyH-2)
	var rTitle, rRight string

	if a.NetTargetMode {
		targets := a.NetEnum.Targets
		if a.NetTargetIdx >= len(targets) && len(targets) > 0 {
			a.NetTargetIdx = len(targets) - 1
		}
		if a.NetTargetIdx < 0 {
			a.NetTargetIdx = 0
		}
		rTitle = fmt.Sprintf("Target Rollup (%d)", len(targets))
		rRight = "t:activity  Enter:filter  o:inspect"
		tgtW := maxInt(12, rInner-36)
		hdr := fmt.Sprintf(" %-4s  %s  %-9s  %-8s  %4s  %s", "SCOP", padRunes("TARGET / RANGE", tgtW), "PROTO", "PORTS", "HITS", "L")
		rBody = append(rBody, ansiBold+ansiBlue+padRunes(hdr, rInner)+ansiReset)

		listVis := maxInt(1, tblRowsH-1)
		if len(targets) == 0 {
			rBody = append(rBody, ansiMuted+" No remote targets or sweep ranges detected."+ansiReset)
		} else {
			if a.NetTargetIdx < a.NetTargetScroll {
				a.NetTargetScroll = a.NetTargetIdx
			}
			if a.NetTargetIdx >= a.NetTargetScroll+listVis {
				a.NetTargetScroll = a.NetTargetIdx - listVis + 1
			}
			if a.NetTargetScroll < 0 {
				a.NetTargetScroll = 0
			}
			for r := 0; r < listVis; r++ {
				idx := a.NetTargetScroll + r
				if idx >= len(targets) {
					break
				}
				tg := targets[idx]
				sb, sCol := netScopeBadge(tg.IPScope)
				loopMark := " "
				if tg.ViaLoop {
					loopMark = "↺"
				}
				protoS := padRunes(emptyDash(strings.Join(tg.Protocols, ",")), 9)
				portS := padRunes(emptyDash(strings.Join(tg.Ports, ",")), 8)
				tgtS := padRunes(tg.Target, tgtW)
				if idx == a.NetTargetIdx {
					bg := ansiBgSel
					if a.FocusPane != PaneNetItems {
						bg = ansiBgSelDim
					}
					line := fmt.Sprintf("▸%s  %s  %s  %s  %4d  %s", sb, tgtS, protoS, portS, tg.HitCount, loopMark)
					rBody = append(rBody, bg+padRunes(line, rInner)+ansiReset)
				} else {
					rBody = append(rBody, fmt.Sprintf(" %s%s%s  %s%s%s  %s  %s  %4d  %s%s%s",
						sCol, sb, ansiReset,
						sevColor(tg.MaxSeverity), tgtS, ansiReset,
						protoS, portS, tg.HitCount,
						ansiOrange, loopMark, ansiReset,
					))
				}
			}
		}
		for len(rBody) < tblRowsH {
			rBody = append(rBody, "")
		}
		rBody = append(rBody, ansiBorder+strings.Repeat("─", rInner)+ansiReset)
		if len(targets) > 0 && a.NetTargetIdx >= 0 && a.NetTargetIdx < len(targets) {
			sel := targets[a.NetTargetIdx]
			sb, sCol := netScopeBadge(sel.IPScope)
			loopTag := ""
			if sel.ViaLoop {
				loopTag = "  [VIA LOOP]"
			}
			rBody = append(rBody, padVisible(fmt.Sprintf(" %s%s%s %s%s%s%s", sCol, sb, ansiReset, ansiBold+ansiWhite, sel.Target, ansiReset, ansiOrange+loopTag+ansiReset), rInner))
			rBody = append(rBody, ansiCyan+clipRunes(fmt.Sprintf(" Src: %s  │  %s .. %s", emptyDash(strings.Join(sel.SourceHosts, ", ")), emptyDash(shortTS(sel.FirstSeen)), emptyDash(shortTS(sel.LastSeen))), rInner)+ansiReset)
			if sel.SampleCommand != "" {
				rBody = append(rBody, ansiMuted+clipRunes(fmt.Sprintf(" Ev:%d  Protos:%s  Ports:%s │ Cmd: %s", len(sel.EventIDs), emptyDash(strings.Join(sel.Protocols, ",")), emptyDash(strings.Join(sel.Ports, ",")), sel.SampleCommand), rInner)+ansiReset)
			} else {
				rBody = append(rBody, ansiMuted+clipRunes(fmt.Sprintf(" Events: %d  │  Protos: %s  │  Ports: %s", len(sel.EventIDs), emptyDash(strings.Join(sel.Protocols, ",")), emptyDash(strings.Join(sel.Ports, ","))), rInner)+ansiReset)
			}
		} else {
			rBody = append(rBody, ansiMuted+" Press t to switch back to Activity/Loops view."+ansiReset)
		}
	} else {
		items := a.filteredNetEnumItems()
		activeCat := "ALL ACTIVITY"
		if a.NetCatIdx > 0 && a.NetCatIdx <= len(a.NetEnum.Categories) {
			activeCat = a.NetEnum.Categories[a.NetCatIdx-1].Label
		}
		if a.NetItemIdx >= len(items) && len(items) > 0 {
			a.NetItemIdx = len(items) - 1
		}
		if a.NetItemIdx < 0 {
			a.NetItemIdx = 0
		}
		rTitle = fmt.Sprintf("%s (%d)", activeCat, len(items))
		var rTags []string
		if a.NetLoopsOnly {
			rTags = append(rTags, "LOOPS-ONLY")
		}
		if a.NetLinuxADOnly {
			rTags = append(rTags, "LINUX-AD")
		}
		if lo, hi, ok := a.visualRangeBounds(PaneNetItems); ok {
			rTags = append(rTags, fmt.Sprintf("VISUAL:%d", hi-lo+1))
		}
		if len(a.PinnedEvents) > 0 {
			rTags = append(rTags, fmt.Sprintf("PIN:%d", len(a.PinnedEvents)))
		}
		rTags = append(rTags, "K:lnx-ad  L:loops  t:targets  o:open")
		rRight = strings.Join(rTags, "  ")

		sumW := maxInt(10, rInner-43)
		hdr := fmt.Sprintf("  %-8s %-9s %-10s %-14s %s", "TIME", "HOST", "TYPE", "TARGET", padRunes("SUMMARY / LOOP", sumW))
		rBody = append(rBody, ansiBold+ansiBlue+padRunes(hdr, rInner)+ansiReset)

		listVis := maxInt(1, tblRowsH-1)
		if len(items) == 0 {
			msg := " No matching connection attempts, loops, or enumeration."
			if a.LoadingNetEnum {
				msg = " Loading connection & enumeration activity..."
			}
			rBody = append(rBody, ansiMuted+msg+ansiReset)
		} else {
			if a.NetItemIdx < a.NetItemScroll {
				a.NetItemScroll = a.NetItemIdx
			}
			if a.NetItemIdx >= a.NetItemScroll+listVis {
				a.NetItemScroll = a.NetItemIdx - listVis + 1
			}
			if a.NetItemScroll < 0 {
				a.NetItemScroll = 0
			}
			for r := 0; r < listVis; r++ {
				idx := a.NetItemScroll + r
				if idx >= len(items) {
					break
				}
				it := items[idx]
				pinMark := " "
				if a.PinnedEvents[it.EventID] {
					pinMark = "✓"
				}
				tsShort := shortTS(it.TS)
				if len(tsShort) > 8 {
					tsShort = tsShort[len(tsShort)-8:]
				}
				kindLbl := it.Protocol
				if it.IsLoop && it.LoopKind != "" {
					kindLbl = "↺" + strings.Split(it.LoopKind, " ")[0]
				} else if it.Kind == "enum" {
					kindLbl = it.Category
				}
				tgtTxt := it.TargetSummary
				if it.Ports != "" && tgtTxt != "" {
					tgtTxt += ":" + it.Ports
				}
				if tgtTxt == "" {
					tgtTxt = "-"
				}
				sumTxt := it.Snippet
				if it.LoopDetail != "" {
					sumTxt = it.LoopDetail
				}
				if it.LinuxADAlert {
					sumTxt = shortAlertBadge(it.AlertTag) + " " + sumTxt
				}
				if it.FromDecoded {
					sumTxt = "[B64] " + sumTxt
				}
				if it.Verified {
					sumTxt = "[VER] " + sumTxt
				}
				inVis := a.isRowInVisualRange(PaneNetItems, idx)
				isPin := a.PinnedEvents[it.EventID]
				if idx == a.NetItemIdx {
					bg := ansiBgSel
					if a.FocusPane != PaneNetItems {
						bg = ansiBgSelDim
					} else if inVis {
						bg = ansiBgVisual
					}
					row := fmt.Sprintf("▸%s%-8s %-9s %-10s %-14s %s", pinMark, padRunes(tsShort, 8), padRunes(emptyDash(it.SourceHost), 9), padRunes(kindLbl, 10), padRunes(tgtTxt, 14), clipRunes(sumTxt, sumW))
					rBody = append(rBody, bg+padRunes(row, rInner)+ansiReset)
				} else if inVis {
					row := fmt.Sprintf("▌%s%-8s %-9s %-10s %-14s %s", pinMark, padRunes(tsShort, 8), padRunes(emptyDash(it.SourceHost), 9), padRunes(kindLbl, 10), padRunes(tgtTxt, 14), clipRunes(sumTxt, sumW))
					rBody = append(rBody, ansiBgVisual+padRunes(row, rInner)+ansiReset)
				} else if isPin {
					row := fmt.Sprintf(" %s%-8s %-9s %-10s %-14s %s", pinMark, padRunes(tsShort, 8), padRunes(emptyDash(it.SourceHost), 9), padRunes(kindLbl, 10), padRunes(tgtTxt, 14), clipRunes(sumTxt, sumW))
					rBody = append(rBody, ansiBgPin+padRunes(row, rInner)+ansiReset)
				} else {
					kCol := ansiCyan
					if it.LinuxADAlert {
						kCol = ansiBold + ansiRed
					} else if it.IsLoop {
						kCol = ansiOrange
					} else if it.Kind == "enum" {
						kCol = ansiMagenta
					}
					pCol := ansiGreen
					if pinMark == " " {
						pCol = ansiMuted
					}
					rBody = append(rBody, fmt.Sprintf(" %s%s%s%s%-8s%s %-9s %s%-10s%s %-14s %s",
						pCol, pinMark, ansiReset,
						ansiCyan, padRunes(tsShort, 8), ansiReset,
						padRunes(emptyDash(it.SourceHost), 9),
						kCol, padRunes(kindLbl, 10), ansiReset,
						padRunes(tgtTxt, 14),
						clipRunes(sumTxt, sumW),
					))
				}
			}
		}
		for len(rBody) < tblRowsH {
			rBody = append(rBody, "")
		}
		rBody = append(rBody, ansiBorder+strings.Repeat("─", rInner)+ansiReset)
		if len(items) > 0 && a.NetItemIdx >= 0 && a.NetItemIdx < len(items) {
			sel := items[a.NetItemIdx]
			tags := ""
			if sel.IsLoop {
				tags += " [" + sel.LoopKind + "]"
			}
			if sel.FromDecoded {
				tags += " [B64]"
			}
			if sel.Verified {
				tags += " [VER]"
			}
			if sel.MitreTechniques != "" {
				tags += " [" + strings.TrimSpace(strings.Split(sel.MitreTechniques, ",")[0]) + "]"
			}
			meta := fmt.Sprintf(" Event #%d  │  %s  │  %s%s", sel.EventID, emptyDash(sel.TS), emptyDash(sel.SourceHost), tags)
			rBody = append(rBody, ansiCyan+clipRunes(meta, rInner)+ansiReset)
			originTxt := emptyDash(sel.OriginOS)
			if sel.OriginOSSource == "manual" && sel.OriginOS != "" {
				originTxt = sel.OriginOS + " [manual]"
			}
			if sel.LinuxADAlert {
				rBody = append(rBody, ansiBold+ansiRed+clipRunes(fmt.Sprintf(" Alert: [%s] (origin: %s)  Proto: %s", sel.AlertTag, originTxt, sel.Protocol), rInner)+ansiReset)
			} else if len(sel.ContactedEndpoints) > 0 {
				shownEPs := sel.ContactedEndpoints
				extra := ""
				if len(shownEPs) > 5 {
					extra = fmt.Sprintf(" (+%d)", len(shownEPs)-5)
					shownEPs = shownEPs[:5]
				}
				epLine := " Endpoints: " + strings.Join(shownEPs, ", ") + extra
				if sel.Ports != "" {
					epLine += "  Ports: " + sel.Ports
				}
				if sel.OriginOS != "" {
					epLine += "  │  Origin: " + originTxt
				}
				epCol := ansiGreen
				if sel.IsLoop {
					epCol = ansiOrange
				}
				rBody = append(rBody, epCol+clipRunes(epLine, rInner)+ansiReset)
			} else if sel.LoopDetail != "" {
				loopLine := " Loop: " + sel.LoopDetail
				if sel.OriginOS != "" {
					loopLine += "  │  Origin: " + originTxt
				}
				rBody = append(rBody, ansiOrange+clipRunes(loopLine, rInner)+ansiReset)
			} else if sel.TargetSummary != "" {
				tgtLine := fmt.Sprintf(" Target: %s (%s)  Ports: %s  Proto: %s", sel.TargetSummary, emptyDash(sel.IPScope), emptyDash(sel.Ports), sel.Protocol)
				if sel.OriginOS != "" {
					tgtLine += "  │  Origin: " + originTxt
				}
				rBody = append(rBody, ansiGreen+clipRunes(tgtLine, rInner)+ansiReset)
			} else {
				catLine := " Category: " + sel.Category + "  │  Proto: " + sel.Protocol
				if sel.OriginOS != "" {
					catLine += "  │  Origin: " + originTxt
				}
				rBody = append(rBody, ansiMuted+clipRunes(catLine, rInner)+ansiReset)
			}
			rBody = append(rBody, ansiWhite+clipRunes(" "+sel.Snippet, rInner)+ansiReset)
			if sel.CommandUsed != "" || sel.Credentials != "" {
				var parts []string
				if sel.CommandUsed != "" {
					parts = append(parts, "Cmd: "+sel.CommandUsed)
				}
				if sel.Credentials != "" {
					parts = append(parts, "Creds: "+sel.Credentials)
				}
				rBody = append(rBody, ansiYellow+clipRunes(" "+strings.Join(parts, "  │  "), rInner)+ansiReset)
			}
		} else {
			rBody = append(rBody, ansiMuted+" Select an entry and press o/Enter to inspect the full event."+ansiReset)
		}
	}
	rightBox := renderBox(rTitle, rRight, rBody, rightW, bodyH, a.FocusPane == PaneNetItems, ansiCyan)
	return joinHorizontal(leftBox, rightBox, leftW, rightW, "")
}

func (a *AppState) filteredDBQueryItems() []DBQueryItem {
	catKey := ""
	if a.DBCatIdx > 0 && a.DBCatIdx <= len(a.DBQueries.Categories) {
		catKey = a.DBQueries.Categories[a.DBCatIdx-1].Key
	}
	var out []DBQueryItem
	for _, it := range a.DBQueries.Items {
		if catKey != "" && it.Category != catKey {
			continue
		}
		if a.DBConcatOnly && !it.IsConcatenated {
			continue
		}
		out = append(out, it)
	}
	return out
}

func dbTargetKindBadge(kind string) (string, string) {
	switch strings.ToLower(kind) {
	case "table":
		return "TBL ", ansiCyan
	case "database":
		return " DB ", ansiMagenta
	case "db_host":
		return "HOST", ansiYellow
	default:
		return "    ", ansiMuted
	}
}

func renderDBQueriesView(a *AppState, w, bodyH int) []string {
	leftW := maxInt(24, minInt(40, w*31/100))
	rightW := maxInt(30, w-leftW)
	lInner := maxInt(18, leftW-2)
	rInner := maxInt(22, rightW-2)

	// --- Left Pane: Categories ---
	cTitle := fmt.Sprintf("DB Queries (%d)", a.DBQueries.Summary.TotalQueries)
	cRight := fmt.Sprintf("%d⊕ %dI %dT", a.DBQueries.Summary.TotalConcat, a.DBQueries.Summary.TotalInterpreter, a.DBQueries.Summary.UniqueTables)
	if hb := hostFocusBadge(a); hb != "" {
		cRight = hb
	}
	if a.LoadingDBQueries && len(a.DBQueries.Categories) == 0 {
		cTitle = "Loading DB Queries..."
		cRight = ""
	}
	barW := maxInt(3, minInt(7, lInner-25))
	catNameW := maxInt(9, lInner-barW-9)
	cHdr := fmt.Sprintf(" %s  %4s  %s", padRunes("CATEGORY", catNameW), "HITS", padRunes("SHARE", barW))
	cBody := make([]string, 0, bodyH-2)
	cBody = append(cBody, ansiBold+ansiBlue+padRunes(cHdr, lInner)+ansiReset)

	totalRows := 1 + len(a.DBQueries.Categories)
	cVis := maxInt(1, bodyH-4)
	if a.DBCatIdx < a.DBCatScroll {
		a.DBCatScroll = a.DBCatIdx
	}
	if a.DBCatIdx >= a.DBCatScroll+cVis {
		a.DBCatScroll = a.DBCatIdx - cVis + 1
	}
	if a.DBCatScroll < 0 {
		a.DBCatScroll = 0
	}
	maxHits := 0
	for _, cat := range a.DBQueries.Categories {
		if cat.Count > maxHits {
			maxHits = cat.Count
		}
	}
	if a.LoadingDBQueries && len(a.DBQueries.Categories) == 0 {
		cBody = append(cBody, ansiMuted+" Scanning SQL & DB clients..."+ansiReset)
	} else {
		for r := 0; r < cVis; r++ {
			idx := a.DBCatScroll + r
			if idx >= totalRows {
				break
			}
			isSel := idx == a.DBCatIdx
			if idx == 0 {
				raw := fmt.Sprintf("▸%s  %4d  %s", padRunes("ALL QUERIES", catNameW), a.DBQueries.Summary.TotalQueries, strings.Repeat(" ", barW))
				if isSel {
					bg := ansiBgSel
					if a.FocusPane != PaneDBCats {
						bg = ansiBgSelDim
					}
					cBody = append(cBody, bg+padRunes(raw, lInner)+ansiReset)
				} else {
					cBody = append(cBody, ansiAccent+" "+padRunes("ALL QUERIES", catNameW)+ansiReset+fmt.Sprintf("  %4d", a.DBQueries.Summary.TotalQueries))
				}
				continue
			}
			cat := a.DBQueries.Categories[idx-1]
			col := sevColor(cat.MaxSeverity)
			if cat.Key == "rce_os" {
				col = ansiRed
			}
			bar := renderBar(cat.Count, maxHits, barW, col)
			pfx := " "
			if isSel {
				pfx = "▸"
			}
			nm := padRunes(cat.Label, catNameW)
			if isSel {
				bg := ansiBgSel
				if a.FocusPane != PaneDBCats {
					bg = ansiBgSelDim
				}
				plain := fmt.Sprintf("%s%s  %4d  %s", pfx, nm, cat.Count, strings.Repeat("█", maxInt(1, cat.Count*barW/maxInt(1, maxHits))))
				cBody = append(cBody, bg+padRunes(plain, lInner)+ansiReset)
			} else {
				cBody = append(cBody, fmt.Sprintf("%s%s%s%s  %4d  %s", pfx, col, nm, ansiReset, cat.Count, bar))
			}
		}
	}
	for len(cBody) < bodyH-3 {
		cBody = append(cBody, "")
	}
	sumLine := fmt.Sprintf(" CONCAT:%d  CRED:%d  HOST:%d  TBL:%d", a.DBQueries.Summary.TotalConcat, a.DBQueries.Summary.TotalWithCreds, a.DBQueries.Summary.UniqueDBHosts, a.DBQueries.Summary.UniqueTables)
	cBody = append(cBody, ansiMuted+clipRunes(sumLine, lInner)+ansiReset)
	leftBox := renderBox(cTitle, cRight, cBody, leftW, bodyH, a.FocusPane == PaneDBCats, ansiAccent)

	// --- Right Pane: Queries table OR Tables/Targets Rollup ---
	detailRows := 5
	if bodyH >= 15 {
		detailRows = 6
	}
	tblRowsH := maxInt(2, bodyH-2-detailRows)
	rBody := make([]string, 0, bodyH-2)
	var rTitle, rRight string

	if a.DBTargetMode {
		targets := a.DBQueries.Targets
		if a.DBTargetIdx >= len(targets) && len(targets) > 0 {
			a.DBTargetIdx = len(targets) - 1
		}
		if a.DBTargetIdx < 0 {
			a.DBTargetIdx = 0
		}
		rTitle = fmt.Sprintf("Tables & DB Targets (%d)", len(targets))
		rRight = "t:queries  Enter:filter  o:inspect"
		tgtW := maxInt(12, rInner-36)
		hdr := fmt.Sprintf(" %-4s  %s  %-9s  %-10s  %4s  %s", "KIND", padRunes("TABLE / DB TARGET", tgtW), "ENGINE", "OPS", "HITS", "⊕")
		rBody = append(rBody, ansiBold+ansiBlue+padRunes(hdr, rInner)+ansiReset)

		listVis := maxInt(1, tblRowsH-1)
		if len(targets) == 0 {
			rBody = append(rBody, ansiMuted+" No tables, databases, or DB hosts extracted."+ansiReset)
		} else {
			if a.DBTargetIdx < a.DBTargetScroll {
				a.DBTargetScroll = a.DBTargetIdx
			}
			if a.DBTargetIdx >= a.DBTargetScroll+listVis {
				a.DBTargetScroll = a.DBTargetIdx - listVis + 1
			}
			if a.DBTargetScroll < 0 {
				a.DBTargetScroll = 0
			}
			for r := 0; r < listVis; r++ {
				idx := a.DBTargetScroll + r
				if idx >= len(targets) {
					break
				}
				tg := targets[idx]
				kb, kCol := dbTargetKindBadge(tg.Kind)
				cMark := " "
				if tg.ViaConcat {
					cMark = "⊕"
				}
				engS := padRunes(emptyDash(strings.Join(tg.Engines, ",")), 9)
				opS := padRunes(emptyDash(strings.Join(tg.Operations, ",")), 10)
				tgtS := padRunes(tg.Target, tgtW)
				if idx == a.DBTargetIdx {
					bg := ansiBgSel
					if a.FocusPane != PaneDBItems {
						bg = ansiBgSelDim
					}
					line := fmt.Sprintf("▸%s  %s  %s  %s  %4d  %s", kb, tgtS, engS, opS, tg.HitCount, cMark)
					rBody = append(rBody, bg+padRunes(line, rInner)+ansiReset)
				} else {
					rBody = append(rBody, fmt.Sprintf(" %s%s%s  %s%s%s  %s  %s  %4d  %s%s%s",
						kCol, kb, ansiReset,
						sevColor(tg.MaxSeverity), tgtS, ansiReset,
						engS, opS, tg.HitCount,
						ansiOrange, cMark, ansiReset,
					))
				}
			}
		}
		for len(rBody) < tblRowsH {
			rBody = append(rBody, "")
		}
		rBody = append(rBody, ansiBorder+strings.Repeat("─", rInner)+ansiReset)
		if len(targets) > 0 && a.DBTargetIdx >= 0 && a.DBTargetIdx < len(targets) {
			sel := targets[a.DBTargetIdx]
			kb, kCol := dbTargetKindBadge(sel.Kind)
			cTag := ""
			if sel.ViaConcat {
				cTag = "  [VIA CONCAT]"
			}
			rBody = append(rBody, padVisible(fmt.Sprintf(" %s%s%s %s%s%s%s", kCol, kb, ansiReset, ansiBold+ansiWhite, sel.Target, ansiReset, ansiOrange+cTag+ansiReset), rInner))
			rBody = append(rBody, ansiCyan+clipRunes(fmt.Sprintf(" Src: %s  │  %s .. %s", emptyDash(strings.Join(sel.SourceHosts, ", ")), emptyDash(shortTS(sel.FirstSeen)), emptyDash(shortTS(sel.LastSeen))), rInner)+ansiReset)
			if len(sel.Creds) > 0 || len(sel.DBUsers) > 0 {
				ucCol := ansiYellow
				if len(sel.Creds) > 0 {
					ucCol = ansiRed
				}
				rBody = append(rBody, ucCol+clipRunes(fmt.Sprintf(" DB Users: %s  │  Creds: %s", emptyDash(strings.Join(sel.DBUsers, ", ")), emptyDash(strings.Join(sel.Creds, "; "))), rInner)+ansiReset)
			}
			rBody = append(rBody, ansiMuted+clipRunes(fmt.Sprintf(" Events: %d  │  Engines: %s  │  Ops: %s", len(sel.EventIDs), emptyDash(strings.Join(sel.Engines, ",")), emptyDash(strings.Join(sel.Operations, ","))), rInner)+ansiReset)
			rBody = append(rBody, ansiMuted+clipRunes(" Enter:filter Events by target  │  o:open event  │  t:queries", rInner)+ansiReset)
		} else {
			rBody = append(rBody, ansiMuted+" Press t to switch back to DB Queries view."+ansiReset)
		}
	} else {
		items := a.filteredDBQueryItems()
		activeCat := "ALL QUERIES"
		if a.DBCatIdx > 0 && a.DBCatIdx <= len(a.DBQueries.Categories) {
			activeCat = a.DBQueries.Categories[a.DBCatIdx-1].Label
		}
		if a.DBItemIdx >= len(items) && len(items) > 0 {
			a.DBItemIdx = len(items) - 1
		}
		if a.DBItemIdx < 0 {
			a.DBItemIdx = 0
		}
		rTitle = fmt.Sprintf("%s (%d)", activeCat, len(items))
		var rTags []string
		if a.DBConcatOnly {
			rTags = append(rTags, "CONCAT-ONLY")
		}
		if lo, hi, ok := a.visualRangeBounds(PaneDBItems); ok {
			rTags = append(rTags, fmt.Sprintf("VISUAL:%d", hi-lo+1))
		}
		if len(a.PinnedEvents) > 0 {
			rTags = append(rTags, fmt.Sprintf("PIN:%d", len(a.PinnedEvents)))
		}
		rTags = append(rTags, "K:concat  t:tables  y:copy  o:open")
		rRight = strings.Join(rTags, "  ")

		timeW := 8
		hostW, tgtW, engW, opW := 8, 13, 8, 12
		qW := maxInt(10, rInner-56)
		if rInner < 74 {
			hostW, tgtW, engW, opW = 7, 11, 7, 8
			qW = maxInt(10, rInner-46)
		}
		hdr := fmt.Sprintf("  %-*s %-*s %-*s %-*s %-*s %s", timeW, "TIME", hostW, "HOST", tgtW, "TARGET", engW, "ENGINE", opW, "OP", padRunes("RECONSTRUCTED QUERY", qW))
		rBody = append(rBody, ansiBold+ansiBlue+padRunes(hdr, rInner)+ansiReset)

		listVis := maxInt(1, tblRowsH-1)
		if len(items) == 0 {
			msg := " No matching DB queries, SQL syntax, or interpreters."
			if a.LoadingDBQueries {
				msg = " Loading DB query analysis..."
			}
			rBody = append(rBody, ansiMuted+msg+ansiReset)
		} else {
			if a.DBItemIdx < a.DBItemScroll {
				a.DBItemScroll = a.DBItemIdx
			}
			if a.DBItemIdx >= a.DBItemScroll+listVis {
				a.DBItemScroll = a.DBItemIdx - listVis + 1
			}
			if a.DBItemScroll < 0 {
				a.DBItemScroll = 0
			}
			for r := 0; r < listVis; r++ {
				idx := a.DBItemScroll + r
				if idx >= len(items) {
					break
				}
				it := items[idx]
				pinMark := " "
				if a.PinnedEvents[it.EventID] {
					pinMark = "✓"
				}
				tsShort := shortTS(it.TS)
				if len(tsShort) > timeW {
					tsShort = tsShort[len(tsShort)-timeW:]
				}
				tgtLbl := it.DBHost
				if tgtLbl != "" && it.DBPort != "" {
					tgtLbl += ":" + it.DBPort
				}
				if tgtLbl == "" {
					tgtLbl = it.DBName
				}
				if tgtLbl == "" {
					tgtLbl = "-"
				}
				engLbl := emptyDash(it.Engine)
				if it.IsConcatenated {
					engLbl = "⊕" + engLbl
				}
				qTxt := it.Snippet
				if len(it.DBCreds) > 0 {
					qTxt = "[CRED] " + qTxt
				}
				if it.IsConcatenated {
					qTxt = "[CAT] " + qTxt
				}
				if it.FromDecoded {
					qTxt = "[B64] " + qTxt
				}
				if it.Verified {
					qTxt = "[✓] " + qTxt
				}
				inVis := a.isRowInVisualRange(PaneDBItems, idx)
				isPin := a.PinnedEvents[it.EventID]
				if idx == a.DBItemIdx {
					bg := ansiBgSel
					if a.FocusPane != PaneDBItems {
						bg = ansiBgSelDim
					} else if inVis {
						bg = ansiBgVisual
					}
					row := fmt.Sprintf("▸%s%-*s %-*s %-*s %-*s %-*s %s", pinMark, timeW, padRunes(tsShort, timeW), hostW, padRunes(emptyDash(it.Host), hostW), tgtW, padRunes(tgtLbl, tgtW), engW, padRunes(engLbl, engW), opW, padRunes(emptyDash(it.Operation), opW), clipRunes(qTxt, qW))
					rBody = append(rBody, bg+padRunes(row, rInner)+ansiReset)
				} else if inVis {
					row := fmt.Sprintf("▌%s%-*s %-*s %-*s %-*s %-*s %s", pinMark, timeW, padRunes(tsShort, timeW), hostW, padRunes(emptyDash(it.Host), hostW), tgtW, padRunes(tgtLbl, tgtW), engW, padRunes(engLbl, engW), opW, padRunes(emptyDash(it.Operation), opW), clipRunes(qTxt, qW))
					rBody = append(rBody, ansiBgVisual+padRunes(row, rInner)+ansiReset)
				} else if isPin {
					row := fmt.Sprintf(" %s%-*s %-*s %-*s %-*s %-*s %s", pinMark, timeW, padRunes(tsShort, timeW), hostW, padRunes(emptyDash(it.Host), hostW), tgtW, padRunes(tgtLbl, tgtW), engW, padRunes(engLbl, engW), opW, padRunes(emptyDash(it.Operation), opW), clipRunes(qTxt, qW))
					rBody = append(rBody, ansiBgPin+padRunes(row, rInner)+ansiReset)
				} else {
					eCol := ansiCyan
					if it.IsConcatenated {
						eCol = ansiOrange
					}
					oCol := sevColor(it.Severity)
					pCol := ansiGreen
					if pinMark == " " {
						pCol = ansiMuted
					}
					rBody = append(rBody, fmt.Sprintf(" %s%s%s%s%-*s%s %-*s %s%-*s%s %s%-*s%s %s%-*s%s %s",
						pCol, pinMark, ansiReset,
						ansiCyan, timeW, padRunes(tsShort, timeW), ansiReset,
						hostW, padRunes(emptyDash(it.Host), hostW),
						ansiYellow, tgtW, padRunes(tgtLbl, tgtW), ansiReset,
						eCol, engW, padRunes(engLbl, engW), ansiReset,
						oCol, opW, padRunes(emptyDash(it.Operation), opW), ansiReset,
						clipRunes(qTxt, qW),
					))
				}
			}
		}
		for len(rBody) < tblRowsH {
			rBody = append(rBody, "")
		}
		rBody = append(rBody, ansiBorder+strings.Repeat("─", rInner)+ansiReset)
		if len(items) > 0 && a.DBItemIdx >= 0 && a.DBItemIdx < len(items) {
			sel := items[a.DBItemIdx]
			badges := fmt.Sprintf("[%s", emptyDash(sel.Engine))
			if sel.Interpreter != "" {
				badges += "/" + sel.Interpreter
			}
			badges += "] [" + emptyDash(sel.DetectVia) + "]"
			if sel.IsConcatenated {
				badges += fmt.Sprintf(" [%s ×%d]", sel.ConcatMethod, sel.FragmentCount)
			}
			if len(sel.DBCreds) > 0 {
				badges += " [CRED]"
			}
			if sel.FromDecoded {
				badges += " [B64]"
			}
			if sel.Verified {
				badges += " [VER]"
			}
			rBody = append(rBody, ansiOrange+clipRunes(fmt.Sprintf(" Event #%d  %s", sel.EventID, badges), rInner)+ansiReset)
			tgtHost := emptyDash(sel.DBHost)
			if sel.DBHost != "" && sel.DBPort != "" {
				tgtHost += ":" + sel.DBPort
			}
			srcLbl := emptyDash(sel.Host)
			if sel.User != "" {
				srcLbl += " (" + sel.User + ")"
			}
			tblStr := emptyDash(strings.Join(sel.Tables, ", "))
			meta := fmt.Sprintf(" Src: %s │ Target: %s │ DB: %s │ Tables: %s", srcLbl, tgtHost, emptyDash(sel.DBName), tblStr)
			rBody = append(rBody, ansiCyan+clipRunes(meta, rInner)+ansiReset)
			credStr := emptyDash(strings.Join(sel.DBCreds, "; "))
			credCol := ansiMuted
			if len(sel.DBCreds) > 0 {
				credCol = ansiRed
			} else if sel.DBUser != "" {
				credCol = ansiYellow
			}
			rBody = append(rBody, credCol+clipRunes(fmt.Sprintf(" Creds: %s  │  DB User: %s", credStr, emptyDash(sel.DBUser)), rInner)+ansiReset)
			maxSQL := 1
			if detailRows >= 6 {
				maxSQL = 2
			}
			wrapped := wrapRunes(sanitizeOneLine(sel.ReconstructedQuery), maxInt(12, rInner-2), maxSQL)
			for i := 0; i < len(wrapped) && i < maxSQL; i++ {
				ln := wrapped[i]
				rBody = append(rBody, ansiWhite+clipRunes(" "+ln, rInner)+ansiReset)
			}
		} else {
			rBody = append(rBody, ansiMuted+" Select a query and press y to copy SQL or o/Enter to inspect event."+ansiReset)
		}
	}
	rightBox := renderBox(rTitle, rRight, rBody, rightW, bodyH, a.FocusPane == PaneDBItems, ansiCyan)
	return joinHorizontal(leftBox, rightBox, leftW, rightW, "")
}

func renderGraphView(a *AppState, w, bodyH int) []string {
	leftW := maxInt(32, minInt(46, w*34/100))
	rightW := w - leftW
	graphH := maxInt(6, bodyH*46/100)
	inspH := bodyH - graphH

	// Left: Redesigned Nodes box with Type Filter Bar + aligned table columns
	leftTitle := fmt.Sprintf("Nodes (%d)", len(a.Nodes))
	if a.LoadingList {
		leftTitle = "Loading nodes..."
	} else if a.TypeFilter == "" && a.QueryFilter == "" && a.Summary.Nodes > len(a.Nodes) {
		leftTitle = fmt.Sprintf("Nodes (%d/%d)", len(a.Nodes), a.Summary.Nodes)
	}
	leftRight := "c:type  /:find"
	if len(a.Nodes) > 0 {
		leftRight = fmt.Sprintf("%d/%d", a.SelectedNodeIdx+1, len(a.Nodes))
		if a.TypeFilter != "" {
			leftRight += " · " + strings.ToUpper(a.TypeFilter)
		}
	}
	if hb := hostFocusBadge(a); hb != "" {
		leftRight = hb
	}

	leftInnerW := maxInt(16, leftW-2)
	leftBody := make([]string, 0, maxInt(1, bodyH-2))

	// Row 1: Type filter chips
	chips := []struct {
		key   string
		label string
	}{
		{"", "ALL"},
		{"host", "HOST"},
		{"cred_user", "CRED"},
		{"artifact", "ARTF"},
		{"ip_domain", "IP"},
		{"other", "OTH"},
	}
	var chipBuf strings.Builder
	chipBuf.WriteByte(' ')
	for _, ch := range chips {
		if ch.key == a.TypeFilter {
			chipBuf.WriteString(ansiBgPillOn + " " + ch.label + " " + ansiReset + " ")
		} else {
			chipBuf.WriteString(ansiMuted + ch.label + ansiReset + " ")
		}
	}
	leftBody = append(leftBody, padVisible(chipBuf.String(), leftInnerW))

	// Row 2: Aligned table header (TYPE, NODE, DEG, EV)
	degW := 3
	evW := 4
	nameW := maxInt(6, leftInnerW-17)
	hdrLine := fmt.Sprintf("  %-4s %-*s %*s %*s", "TYPE", nameW, "NODE", degW, "DEG", evW, "EV")
	leftBody = append(leftBody, ansiBold+ansiBlue+padRunes(hdrLine, leftInnerW)+ansiReset)

	listVis := maxInt(1, bodyH-4)
	if len(a.Nodes) == 0 {
		msg := " (no matching nodes — c:type /:find)"
		if a.LoadingList {
			msg = " Loading nodes..."
		}
		leftBody = append(leftBody, ansiMuted+msg+ansiReset)
	} else {
		if a.SelectedNodeIdx < a.NodeScroll {
			a.NodeScroll = a.SelectedNodeIdx
		}
		if a.SelectedNodeIdx >= a.NodeScroll+listVis {
			a.NodeScroll = a.SelectedNodeIdx - listVis + 1
		}
		if a.NodeScroll < 0 {
			a.NodeScroll = 0
		}
		for r := 0; r < listVis; r++ {
			idx := a.NodeScroll + r
			if idx >= len(a.Nodes) {
				break
			}
			n := a.Nodes[idx]
			badge, bCol := typeBadge(n.NodeType)
			lbl := sanitizeOneLine(n.Label)
			if n.Manual == 1 {
				lbl += "*"
			}
			deg := n.InDegree + n.OutDegree
			nameCell := padRunes(lbl, nameW)
			if idx == a.SelectedNodeIdx {
				bg := ansiBgSel
				if a.FocusPane != PaneNodes {
					bg = ansiBgSelDim
				}
				row := fmt.Sprintf("▸ %s %s %*d %*d", badge, nameCell, degW, deg, evW, n.EventCount)
				leftBody = append(leftBody, bg+padRunes(row, leftInnerW)+ansiReset)
			} else {
				leftBody = append(leftBody, fmt.Sprintf("  %s%s%s %s%s%s %s%*d %*d%s",
					bCol, badge, ansiReset,
					sevColor(n.Severity), nameCell, ansiReset,
					ansiMuted, degW, deg, evW, n.EventCount, ansiReset,
				))
			}
		}
	}
	leftBox := renderBox(leftTitle, leftRight, leftBody, leftW, bodyH, a.FocusPane == PaneNodes, ansiAccent)

	// Top-right: Graph Neighborhood box (keep header stable while async detail loads)
	gTitle := "Graph Neighborhood"
	gRight := "Enter:pivot  b:back"
	if a.Detail != nil {
		b, _ := typeBadge(a.Detail.Node.NodeType)
		inS := fmt.Sprintf("%d", len(a.Detail.InboundEdges))
		if a.Detail.TotalInbound > len(a.Detail.InboundEdges) {
			inS = fmt.Sprintf("%d/%d", len(a.Detail.InboundEdges), a.Detail.TotalInbound)
		}
		outS := fmt.Sprintf("%d", len(a.Detail.OutboundEdges))
		if a.Detail.TotalOutbound > len(a.Detail.OutboundEdges) {
			outS = fmt.Sprintf("%d/%d", len(a.Detail.OutboundEdges), a.Detail.TotalOutbound)
		}
		gTitle = fmt.Sprintf("Focus: [%s] %s", b, sanitizeOneLine(a.Detail.Node.Label))
		if a.LoadingNodeID != 0 && a.Detail.Node.ID != a.LoadingNodeID {
			gRight = "loading..."
		} else {
			gRight = fmt.Sprintf("in:%s out:%s", inS, outS)
		}
	} else if a.LoadingNodeID != 0 {
		lbl := ""
		if a.SelectedNodeIdx >= 0 && a.SelectedNodeIdx < len(a.Nodes) && a.Nodes[a.SelectedNodeIdx].ID == a.LoadingNodeID {
			lbl = " " + sanitizeOneLine(a.Nodes[a.SelectedNodeIdx].Label)
		}
		gTitle = fmt.Sprintf("Loading node detail%s...", lbl)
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
	// Synchronized output + explicit row addressing eliminates tearing/scroll artifacts.
	sb.WriteString("\x1b[?2026h")
	row := 1
	writeRow := func(line string) {
		if row > h {
			return
		}
		sb.WriteString(fmt.Sprintf("\x1b[%d;1H", row))
		sb.WriteString(padVisible(line, w))
		sb.WriteString(ansiReset + "\x1b[K")
		row++
	}

	writeRow(renderTopHeader(a, w))

	usedTop := 1
	if h >= 18 {
		kpis := renderKPIRow(a, w)
		for _, ln := range kpis {
			writeRow(ln)
		}
		usedTop += len(kpis)
	}

	bodyH := maxInt(6, h-usedTop-1)
	var body []string
	if a.ActiveView == ViewEvents {
		body = renderEventsView(a, w, bodyH)
	} else if a.ActiveView == ViewMitre {
		body = renderMitreView(a, w, bodyH)
	} else if a.ActiveView == ViewNetEnum {
		body = renderNetEnumView(a, w, bodyH)
	} else if a.ActiveView == ViewDBQueries {
		body = renderDBQueriesView(a, w, bodyH)
	} else {
		body = renderGraphView(a, w, bodyH)
	}
	for _, ln := range body {
		writeRow(ln)
	}

	foot := a.StatusMsg
	if foot == "" {
		if a.ActiveView == ViewEvents {
			if a.MitreFilter != "" {
				foot = "[1]Events [2]Graph [3]ATT&CK [4]Conn [5]DB │ H:hosts M:clr o:open m:marker N:noise V:noise e:edit i:IOCs R:rebuild"
			} else {
				foot = "[1]Events [2]Graph [3]ATT&CK [4]Conn [5]DB │ H:hosts o:open m:marker N:noise V:noise e:edit i:IOCs R:rebuild ?:help"
			}
		} else if a.ActiveView == ViewMitre {
			foot = "[1]Events [2]Graph [3]ATT&CK [4]Conn [5]DB │ H:hosts Tab:pane Enter:filter F:tactic i:IOCs R:rebuild ?:help q:quit"
		} else if a.ActiveView == ViewNetEnum {
			foot = "[1]Events [2]Graph [3]ATT&CK [4]Conn [5]DB │ H:hosts Tab:pane K:lnx-ad L:loops t:targets x:endpoints o:open"
		} else if a.ActiveView == ViewDBQueries {
			foot = "[1]Events [2]Graph [3]ATT&CK [4]Conn [5]DB │ H:hosts Tab:pane K:concat t:tables y:copySQL o:open Space:pin ?:help"
		} else {
			foot = "[1]Events [2]Graph [3]ATT&CK [4]Conn [5]DB │ H:hosts Tab:pane Enter:pivot c:type B:b64 x:extract i:IOCs q:quit"
		}
	}
	sb.WriteString(fmt.Sprintf("\x1b[%d;1H", h))
	sb.WriteString(ansiBgFoot + padRunes(foot, w) + ansiReset + "\x1b[K")

	if a.Modal != nil {
		switch a.Modal.Kind {
		case ModalHostPicker:
			renderHostPickerModal(&sb, a, w, h)
		case ModalEventDetail:
			renderEventDetailModal(&sb, a, w, h)
		case ModalCopyPicker:
			renderCopyPickerModal(&sb, a, w, h)
		case ModalEditEvent:
			renderEditEventModal(&sb, a, w, h)
		case ModalMitrePicker:
			renderMitrePickerModal(&sb, a, w, h)
		case ModalExtract:
			renderExtractModal(&sb, a, w, h)
		case ModalCSVColumns:
			renderCSVColumnsModal(&sb, a, w, h)
		case ModalIOCExtract:
			renderIOCPickerModal(&sb, a, w, h)
		case ModalRebuildFiles:
			renderRebuildModal(&sb, a, w, h)
		default:
			renderModal(&sb, a.Modal, w, h)
		}
	}
	sb.WriteString("\x1b[?2026l")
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
			"  1 / 2 / 3 / 4 / 5  Switch views ([4]Conn & Enum, [5]DB Queries)",
			"  L / t / K / y  [4]L:loops K:lnx-ad t:targets | [5]K:concat t:tables y:copy",
			"  H              Choose focus host(s) & tag host OS (o:linux/windows/macos/auto)",
			"  M              Open MITRE ATT&CK view (or clear active filter in [1])",
			"  Tab/Shift+Tab  Cycle panes in current view (also h/l, Left/Right)",
			"  Up/Down, j/k   Move selection or scroll",
			"  PgUp/PgDn      Jump 10 rows (also Ctrl+U / Ctrl+D)",
			"  Home/End, g/G  Jump to top / bottom",
			"  Enter          [1] jump | [2] pivot | [3] filter Events by tactic/ID",
			"  F              [3] MITRE ATT&CK: filter Events by highlighted tactic",
			"  b              Navigate back in jump/pivot history",
			"",
			ansiBold + ansiAccent + "Events, Tracing & Extraction:" + ansiReset,
			"  Space / s      Pin single row / Visual Range highlight multi-select",
			"  A / c          Select all listed rows / clear selection & pins",
			"  d              Delete selected event(s) permanently (with confirm)",
			"  v              Verify / unverify focused (or pinned) event(s) in [1]",
			"  U              Toggle verified-only filter in Events view",
			"  N              Mark pinned (or focused) event(s) as noise / restore active",
			"  V              Toggle showing noise-marked events in Events & Lead-Up",
			"  e              Edit event toggles (status/sev/verified/marker/notes) in [1]",
			"  m              Change event ATT&CK marker via searchable MITRE picker",
			"  y / Y          Inside Event Detail: copy picker / instant yank event text",
			"  c              Events: clear pins | Graph: cycle node type filter",
			"  f              Toggle findings-only in Events view",
			"  B              Toggle decoded Base64 payload display (Traces/Events/Lead-Up)",
			"  /              Search full DB (events in [1], nodes in [2])",
			"  x              Extract findings (PDF/Typst/MD/CSV/JSON) with content toggles",
			"  i              Interactive IOC picker (IPs/FQDNs + scope, Cred Access, Artefacts)",
			"  R              Reconstruct & export files written in logs (echo/b64/heredoc/PS)",
			"  o / Enter      Open full Event Detail inspector (TARGET or any event)",
			"",
			ansiBold + ansiAccent + "Graph Authoring ([2] Graph Explorer):" + ansiReset,
			"  a node  e edge  v event  t trace  p path  n note  d delete  r reload  q quit",
		}
	} else if m.Kind == ModalConfirmDelete {
		content = []string{m.ConfirmMsg, "", ansiMuted + "Press Enter/y to confirm, Esc/n to cancel." + ansiReset}
	} else {
		for i, f := range m.Fields {
			prefix := "  "
			if i == m.ActiveIdx {
				prefix = "▸ "
			}
			lblPart := fmt.Sprintf("%s%-12s: ", prefix, f.Label)
			availW := maxInt(6, boxW-4-visibleRuneLen(lblPart))
			cur := f.Cursor
			if !f.CursorSet {
				cur = len([]rune(f.Value))
			}
			if i == m.ActiveIdx {
				content = append(content, ansiAccent+lblPart+ansiReset+ansiBgBox+renderEditableText(f.Value, cur, availW, true))
			} else {
				content = append(content, lblPart+clipRunes(f.Value, availW))
			}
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

type csvColItem struct {
	Name    string
	Enabled bool
}

var defaultCaseCSVCols = []string{
	"finding_id", "ts", "hostname", "user", "source", "category", "rule_id", "rule_name",
	"severity", "attribution", "mitre_tactics", "mitre_techniques", "mitre_urls",
	"chain_ids", "chain_roles", "hosts_extracted", "creds_extracted", "artifacts_extracted",
	"match", "line", "file", "line_no",
}

var defaultExtractCSVCols = []string{
	"step", "relation", "ts", "host", "user", "source", "severity", "attribution", "rule",
	"mitre_tactics", "mitre_techniques", "mitre_urls", "entities", "event_text",
	"decoded_text", "file", "line_no", "notes",
}

var defaultIOCCSVCols = []string{
	"ts", "ioc_type", "ioc_value", "ip_scope", "source_host", "user", "source", "severity",
	"attribution", "rule_id", "rule_name", "mitre_tactics", "mitre_techniques",
	"mitre_urls", "chain_ids", "first_seen", "last_seen", "hit_count", "event_text",
	"decoded_text", "file", "line_no",
}

var defaultIOCUniqueCSVCols = []string{
	"ioc_type", "ioc_value", "ip_scope", "first_seen", "last_seen", "hit_count",
	"max_severity", "attribution", "source_hosts", "users", "rules", "mitre_tactics",
	"mitre_techniques", "mitre_urls", "chain_ids", "sample_event", "sample_decoded",
	"sample_file", "sample_line_no",
}

var defaultEndpointsCSVCols = []string{
	"ts", "source_host", "endpoint", "ports", "protocol", "command_used",
	"credentials", "source_os", "user", "endpoint_type", "ip_scope",
	"via_loop", "loop_kind", "estimated_targets", "severity", "alert_tag",
	"attribution", "mitre_techniques", "command", "source", "file", "line_no",
}

var defaultCredentialsCSVCols = []string{
	"ts", "username", "obfuscated_password", "where_seen", "cred_kind",
	"source_host", "source", "file", "line_no", "command",
}

func defaultCSVColumnsForSchema(schema string) []string {
	switch schema {
	case "case", "trace":
		return defaultCaseCSVCols
	case "ioc":
		return defaultIOCCSVCols
	case "ioc_unique":
		return defaultIOCUniqueCSVCols
	case "endpoints":
		return defaultEndpointsCSVCols
	case "credentials":
		return defaultCredentialsCSVCols
	default:
		return defaultExtractCSVCols
	}
}

func (a *AppState) activeCSVSchemaForExtract() string {
	idx := minInt(maxInt(0, a.ExtractScopeIdx), len(extractScopeOptions)-1)
	if extractScopeOptions[idx].key == "case" {
		return "case"
	}
	if extractScopeOptions[idx].key == "endpoints" {
		return "endpoints"
	}
	if extractScopeOptions[idx].key == "credentials" {
		return "credentials"
	}
	return "extract"
}

func (a *AppState) activeCSVSchemaForIOC() string {
	if a.IOCPickerUnique {
		return "ioc_unique"
	}
	return "ioc"
}

func (a *AppState) selectedCSVColumns(schema string) ([]string, bool) {
	defs := defaultCSVColumnsForSchema(schema)
	items := a.CSVColSelections[schema]
	if len(items) == 0 {
		out := make([]string, len(defs))
		copy(out, defs)
		return out, false
	}
	var out []string
	for _, it := range items {
		if it.Enabled {
			out = append(out, it.Name)
		}
	}
	isCustom := len(out) != len(defs)
	if !isCustom {
		for i := range defs {
			if out[i] != defs[i] {
				isCustom = true
				break
			}
		}
	}
	return out, isCustom
}

func (a *AppState) formatCSVColumnsSummary(schema string, maxW int) string {
	defs := defaultCSVColumnsForSchema(schema)
	cols, isCustom := a.selectedCSVColumns(schema)
	if !isCustom {
		return clipRunes(fmt.Sprintf("All %d default cols  (Enter/Space/c:select & order)", len(defs)), maxW)
	}
	preview := strings.Join(cols, ",")
	if len(preview) > maxW-18 && maxW > 24 {
		preview = preview[:maxW-21] + "..."
	}
	return clipRunes(fmt.Sprintf("%d/%d custom: %s", len(cols), len(defs), preview), maxW)
}

func renderCSVColumnsModal(sb *strings.Builder, a *AppState, w, h int) {
	boxW := minInt(w-6, 72)
	if boxW < 46 {
		boxW = 46
	}
	innerW := boxW - 4
	listH := minInt(14, maxInt(4, h-9))

	if a.CSVColPickerIdx >= len(a.CSVColPickerItems) && len(a.CSVColPickerItems) > 0 {
		a.CSVColPickerIdx = len(a.CSVColPickerItems) - 1
	}
	if a.CSVColPickerIdx < 0 {
		a.CSVColPickerIdx = 0
	}
	if a.CSVColPickerIdx < a.CSVColPickerScroll {
		a.CSVColPickerScroll = a.CSVColPickerIdx
	}
	if a.CSVColPickerIdx >= a.CSVColPickerScroll+listH {
		a.CSVColPickerScroll = a.CSVColPickerIdx - listH + 1
	}
	if a.CSVColPickerScroll < 0 {
		a.CSVColPickerScroll = 0
	}

	enabledCount := 0
	for _, it := range a.CSVColPickerItems {
		if it.Enabled {
			enabledCount++
		}
	}
	schemaLbl := strings.ToUpper(strings.ReplaceAll(a.CSVColPickerSchema, "_", " "))
	hdr := fmt.Sprintf("Schema: %s  │  Included: %d/%d  (order = CSV header order)", schemaLbl, enabledCount, len(a.CSVColPickerItems))

	var lines []string
	lines = append(lines, ansiCyan+clipRunes(hdr, innerW)+ansiReset)
	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)
	for r := 0; r < listH; r++ {
		idx := a.CSVColPickerScroll + r
		if idx >= len(a.CSVColPickerItems) {
			lines = append(lines, "")
			continue
		}
		it := a.CSVColPickerItems[idx]
		chk := "[ ]"
		if it.Enabled {
			chk = "[✓]"
		}
		raw := fmt.Sprintf(" %02d. %s %s", idx+1, chk, it.Name)
		if idx == a.CSVColPickerIdx {
			lines = append(lines, ansiBgSel+padRunes("▸"+raw[1:], innerW)+ansiReset)
		} else if it.Enabled {
			lines = append(lines, ansiGreen+padRunes(raw, innerW)+ansiReset)
		} else {
			lines = append(lines, ansiMuted+padRunes(raw, innerW)+ansiReset)
		}
	}

	top := maxInt(1, (h-(len(lines)+4))/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := " CSV Columns — Select & Order "
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	for i, ln := range lines {
		writeAt(top+1+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	footRow := top + 1 + len(lines)
	writeAt(footRow, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiBorder+strings.Repeat("─", innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	foot := "Space:toggle  K/J or [/]:reorder  a:all  n:none  R:reset  Enter:apply  Esc:back"
	writeAt(footRow+1, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiMuted+clipRunes(foot, innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+2, left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

type extractOption struct {
	key   string
	label string
	ext   string
}

var extractScopeOptions = []extractOption{
	{key: "leadup", label: "Lead-Up"},
	{key: "pinned", label: "Pinned"},
	{key: "node_traces", label: "Traces"},
	{key: "case", label: "Case"},
	{key: "endpoints", label: "Endpoints"},
	{key: "credentials", label: "Creds"},
}

var extractFormatOptions = []extractOption{
	{key: "pdf", label: "PDF", ext: ".pdf"},
	{key: "typst", label: "Typst", ext: ".typ"},
	{key: "markdown", label: "Markdown", ext: ".md"},
	{key: "csv", label: "CSV", ext: ".csv"},
	{key: "json", label: "JSON", ext: ".json"},
}

func clampCursor(val string, cur int) int {
	n := len([]rune(val))
	if cur < 0 {
		return 0
	}
	if cur > n {
		return n
	}
	return cur
}

func renderEditableText(val string, cursor int, maxW int, active bool) string {
	if maxW < 1 {
		maxW = 1
	}
	runes := []rune(val)
	cur := clampCursor(val, cursor)
	if !active {
		return clipRunes(val, maxW)
	}
	dispW := func(r rune) int {
		w := runeDisplayWidth(r)
		if w == 0 {
			return 1
		}
		return w
	}
	curW := 1
	if cur < len(runes) {
		curW = dispW(runes[cur])
	}
	start := 0
	for start < cur {
		prefixW := 0
		for i := start; i < cur; i++ {
			prefixW += dispW(runes[i])
		}
		if prefixW+curW <= maxW {
			break
		}
		start++
	}
	var b strings.Builder
	widthUsed := 0
	for i := start; i < len(runes); i++ {
		ch := runes[i]
		rw := dispW(ch)
		if runeDisplayWidth(ch) == 0 {
			ch = ' '
		}
		if widthUsed+rw > maxW {
			break
		}
		if i == cur {
			b.WriteString(ansiReverse)
			b.WriteRune(ch)
			b.WriteString(ansiReset)
			b.WriteString(ansiBgBox)
		} else {
			b.WriteRune(ch)
		}
		widthUsed += rw
	}
	if cur == len(runes) && widthUsed < maxW {
		b.WriteString(ansiReverse)
		b.WriteRune(' ')
		b.WriteString(ansiReset)
		b.WriteString(ansiBgBox)
		widthUsed++
	}
	if widthUsed < maxW {
		b.WriteString(strings.Repeat(" ", maxW-widthUsed))
	}
	return b.String()
}

func renderExtractModal(sb *strings.Builder, a *AppState, w, h int) {
	boxW := minInt(w-4, 82)
	if boxW < 48 {
		boxW = 48
	}
	innerW := boxW - 4

	hostsTxt := "ALL HOSTS"
	if len(a.FocusHosts) > 0 {
		hostsTxt = strings.Join(a.FocusHosts, ", ")
	}
	curFmt := extractFormatOptions[minInt(maxInt(0, a.ExtractFormatIdx), len(extractFormatOptions)-1)]
	curScope := extractScopeOptions[minInt(maxInt(0, a.ExtractScopeIdx), len(extractScopeOptions)-1)]
	ctxDetail := ""
	switch curScope.key {
	case "pinned":
		ctxDetail = fmt.Sprintf("%d pinned", len(a.PinnedEvents))
	case "leadup":
		if a.Leadup != nil {
			ctxDetail = fmt.Sprintf("Event #%d", a.Leadup.Target.ID)
		} else if len(a.Events) > 0 && a.SelectedEventIdx < len(a.Events) {
			ctxDetail = fmt.Sprintf("Event #%d", a.Events[a.SelectedEventIdx].ID)
		}
	case "node_traces":
		if a.Detail != nil {
			ctxDetail = a.Detail.Node.NodeKey
		}
	case "case":
		ctxDetail = "all findings/traces"
	case "endpoints":
		ctxDetail = "contacted endpoints (conns + loops)"
	case "credentials":
		ctxDetail = "obfuscated creds + file accesses"
	}
	ctxLine := fmt.Sprintf("Hosts: %s", hostsTxt)
	if ctxDetail != "" {
		ctxLine += "  │  Target: " + ctxDetail
	}

	renderChips := func(rowIdx int, label string, opts []extractOption, selIdx int) string {
		pfx := "  "
		if a.ExtractRowIdx == rowIdx {
			pfx = "▸ "
		}
		var b strings.Builder
		b.WriteString(ansiCyan + fmt.Sprintf("%s%-8s: ", pfx, label) + ansiReset + ansiBgBox)
		for i, opt := range opts {
			if i == selIdx {
				if a.ExtractRowIdx == rowIdx {
					b.WriteString(ansiBgPillOn + " " + opt.label + " " + ansiReset + ansiBgBox)
				} else {
					b.WriteString(ansiGreen + ansiBold + "[" + opt.label + "]" + ansiReset + ansiBgBox)
				}
			} else {
				b.WriteString(ansiMuted + " " + opt.label + " " + ansiReset + ansiBgBox)
			}
			if i < len(opts)-1 {
				b.WriteString(" ")
			}
		}
		return b.String()
	}

	renderInput := func(rowIdx int, label, val string, cur int) string {
		pfx := "  "
		active := a.ExtractRowIdx == rowIdx
		if active {
			pfx = "▸ "
		}
		lbl := fmt.Sprintf("%s%-8s: ", pfx, label)
		avail := maxInt(8, innerW-visibleRuneLen(lbl))
		if active {
			return ansiAccent + lbl + ansiReset + ansiBgBox + renderEditableText(val, cur, avail, true)
		}
		return ansiWhite + lbl + ansiReset + ansiBgBox + clipRunes(val, avail)
	}

	isDocFmt := curFmt.key == "pdf" || curFmt.key == "typst" || curFmt.key == "markdown"
	docNote := ""
	if !isDocFmt {
		docNote = " (PDF/Typst/MD)"
	}
	type chkRow struct {
		rowIdx  int
		checked bool
		label   string
		muted   bool
	}
	checks := []chkRow{
		{4, a.ExtractIncludeCards, "Visual Timeline Cards / Flow" + docNote, !isDocFmt},
		{5, a.ExtractIncludeTable, "Copyable Evidence Table" + docNote, !isDocFmt},
		{6, a.ExtractIncludeDecoded, "Decoded Base64 Payloads", false},
		{7, a.ExtractIncludeMitre, "MITRE ATT&CK Links & Mapping", false},
		{8, a.ExtractIncludeNotes, "Analyst Notes", false},
		{9, a.ExtractVerifiedOnly, "Verified Events Only", false},
	}

	var lines []string
	lines = append(lines, ansiCyan+clipRunes(ctxLine, innerW)+ansiReset)
	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)
	lines = append(lines, renderChips(0, "Scope", extractScopeOptions, a.ExtractScopeIdx))
	lines = append(lines, renderChips(1, "Format", extractFormatOptions, a.ExtractFormatIdx))
	lines = append(lines, renderInput(2, "Path", a.ExtractPath, a.ExtractPathCursor))
	lines = append(lines, renderInput(3, "Title", a.ExtractTitle, a.ExtractTitleCursor))
	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)
	lines = append(lines, ansiBold+ansiWhite+"Content to Include (Space to toggle):"+ansiReset)
	for _, cr := range checks {
		mark := "[ ]"
		if cr.checked {
			mark = "[✓]"
		}
		raw := fmt.Sprintf(" %s %s", mark, cr.label)
		if a.ExtractRowIdx == cr.rowIdx {
			lines = append(lines, ansiBgSel+padRunes("▸"+raw[1:], innerW)+ansiReset)
		} else if cr.muted {
			lines = append(lines, ansiMuted+padRunes(raw, innerW)+ansiReset)
		} else if cr.checked {
			lines = append(lines, ansiGreen+padRunes(raw, innerW)+ansiReset)
		} else {
			lines = append(lines, padRunes(raw, innerW))
		}
	}
	if curFmt.key == "csv" {
		pfx := "  "
		if a.ExtractRowIdx == 10 {
			pfx = "▸ "
		}
		lbl := fmt.Sprintf("%s%-8s: ", pfx, "Columns")
		sumTxt := a.formatCSVColumnsSummary(a.activeCSVSchemaForExtract(), maxInt(8, innerW-visibleRuneLen(lbl)))
		if a.ExtractRowIdx == 10 {
			lines = append(lines, ansiBgSel+padRunes(lbl+sumTxt, innerW)+ansiReset)
		} else {
			lines = append(lines, ansiCyan+lbl+ansiReset+ansiBgBox+ansiYellow+sumTxt+ansiReset)
		}
	}

	foot := "Up/Down/Tab:row  Left/Right/Space:cycle  Enter:extract  Esc:cancel"
	switch {
	case a.ExtractRowIdx == 2 || a.ExtractRowIdx == 3:
		foot = "Left/Right/Home/End:cursor  Bksp/Del:edit  Ctrl+U/K:clear  Enter:extract  Esc:cancel"
	case a.ExtractRowIdx == 10:
		foot = "Enter/Space/c:select & order CSV columns  Up/Down:row  Esc:cancel"
	case a.ExtractRowIdx >= 4 && curFmt.key == "csv":
		foot = "Up/Down/Tab:row  Space:toggle  c:CSV columns  Enter:extract  Esc:cancel"
	case a.ExtractRowIdx >= 4:
		foot = "Up/Down/Tab:row  Space:toggle  Enter:extract  Esc:cancel"
	}

	top := maxInt(1, (h-(len(lines)+4))/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := " Extract Findings & Report "
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	for i, ln := range lines {
		writeAt(top+1+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	footRow := top + 1 + len(lines)
	writeAt(footRow, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiBorder+strings.Repeat("─", innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+1, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiMuted+clipRunes(foot, innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+2, left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

type iocOption struct {
	key   string
	label string
	types string
}

var iocPickerOptions = []iocOption{
	{key: "net_ip_fqdn", label: "IPs & FQDNs (with internet/internal IP scope)", types: "fqdn,ip"},
	{key: "cred_access", label: "Credential Access (secrets & cred-access hits)", types: "cred_access"},
	{key: "artifact", label: "File Artefacts (paths, scripts, archives, configs)", types: "artifact"},
	{key: "url", label: "URLs (http/https/ftp/db endpoints)", types: "url"},
	{key: "host", label: "Short Remote Hostnames (dc01, db01...)", types: "host"},
}

type copyItem struct {
	Label   string
	Preview string
	Text    string
}

var editStatusOptions = []extractOption{
	{key: "active", label: "Active"},
	{key: "suspicious", label: "Suspicious"},
	{key: "confirmed", label: "Confirmed"},
	{key: "noise", label: "Noise"},
}

var editSeverityOptions = []extractOption{
	{key: "", label: "Auto"},
	{key: "info", label: "Info"},
	{key: "low", label: "Low"},
	{key: "medium", label: "Medium"},
	{key: "high", label: "High"},
	{key: "critical", label: "Critical"},
}

var bulkEditStatusOptions = []extractOption{
	{key: "__keep__", label: "Keep"},
	{key: "active", label: "Active"},
	{key: "suspicious", label: "Suspicious"},
	{key: "confirmed", label: "Confirmed"},
	{key: "noise", label: "Noise"},
}

var bulkEditSeverityOptions = []extractOption{
	{key: "__keep__", label: "Keep"},
	{key: "", label: "Auto"},
	{key: "info", label: "Info"},
	{key: "low", label: "Low"},
	{key: "medium", label: "Med"},
	{key: "high", label: "High"},
	{key: "critical", label: "Crit"},
}

var bulkEditVerifiedOptions = []extractOption{
	{key: "__keep__", label: "Keep"},
	{key: "true", label: "Verified"},
	{key: "false", label: "Automated"},
}

func renderEditEventModal(sb *strings.Builder, a *AppState, w, h int) {
	isBulk := len(a.EditEventIDs) > 1
	boxW := minInt(w-4, 80)
	if boxW < 48 {
		boxW = 48
	}
	innerW := boxW - 4

	var prov string
	if isBulk {
		prov = fmt.Sprintf("Applying changes to %d selected event(s)  │  Host & Source (immutable)", len(a.EditEventIDs))
	} else {
		prov = fmt.Sprintf("Host: %s  │  Source: %s", emptyDash(a.EditEventHost), emptyDash(a.EditEventSource))
		if a.EditEventLoc != "" {
			prov += "  │  " + a.EditEventLoc
		}
		prov += "  (immutable)"
	}

	renderChips := func(rowIdx int, label string, opts []extractOption, selIdx int) string {
		pfx := "  "
		if a.EditEventRowIdx == rowIdx {
			pfx = "▸ "
		}
		var b strings.Builder
		b.WriteString(ansiCyan + fmt.Sprintf("%s%-9s: ", pfx, label) + ansiReset + ansiBgBox)
		for i, opt := range opts {
			if i == selIdx {
				if a.EditEventRowIdx == rowIdx {
					b.WriteString(ansiBgPillOn + " " + opt.label + " " + ansiReset + ansiBgBox)
				} else {
					b.WriteString(ansiGreen + ansiBold + "[" + opt.label + "]" + ansiReset + ansiBgBox)
				}
			} else {
				b.WriteString(ansiMuted + " " + opt.label + " " + ansiReset + ansiBgBox)
			}
			if i < len(opts)-1 {
				b.WriteString(" ")
			}
		}
		return b.String()
	}

	var verLine string
	if isBulk {
		verLine = renderChips(2, "Verified", bulkEditVerifiedOptions, a.EditEventVerifiedMode)
	} else {
		verPfx := "  "
		if a.EditEventRowIdx == 2 {
			verPfx = "▸ "
		}
		verMark := "[ ] Automated Attribution"
		if a.EditEventVerified {
			verMark = "[✓] Analyst-Verified Attribution"
		}
		verLine = fmt.Sprintf("%s%-9s: %s", verPfx, "Verified", verMark)
		if a.EditEventRowIdx == 2 {
			verLine = ansiBgSel + padRunes(verLine, innerW) + ansiReset
		} else if a.EditEventVerified {
			verLine = ansiGreen + padRunes(verLine, innerW) + ansiReset
		} else {
			verLine = ansiWhite + padRunes(verLine, innerW) + ansiReset
		}
	}

	mkPfx := "  "
	if a.EditEventRowIdx == 3 {
		mkPfx = "▸ "
	}
	mkVal := "Auto (rule-matched)"
	if isBulk {
		switch a.EditEventMitreAction {
		case 1:
			if strings.EqualFold(strings.TrimSpace(a.EditEventMitre), "NONE") {
				mkVal = "NONE (all markings cleared)"
			} else {
				mkVal = a.EditEventMitre
			}
		case 2:
			mkVal = "Reset to auto (rule-matched)"
		default:
			mkVal = "Keep existing"
		}
	} else if strings.EqualFold(strings.TrimSpace(a.EditEventMitre), "NONE") {
		mkVal = "NONE (all markings cleared)"
	} else if strings.TrimSpace(a.EditEventMitre) != "" {
		mkVal = a.EditEventMitre
	} else if strings.TrimSpace(a.EditEventDefaultMitre) != "" {
		mkVal = "Auto: " + a.EditEventDefaultMitre
	}
	mkLine := fmt.Sprintf("%s%-9s: %s  (Space/m:pick ATT&CK  Ctrl+X:auto)", mkPfx, "Marker", mkVal)
	if a.EditEventRowIdx == 3 {
		mkLine = ansiBgSel + padRunes(clipRunes(mkLine, innerW), innerW) + ansiReset
	} else if strings.EqualFold(strings.TrimSpace(a.EditEventMitre), "NONE") {
		mkLine = ansiYellow + padRunes(clipRunes(mkLine, innerW), innerW) + ansiReset
	} else if (isBulk && a.EditEventMitreAction == 1) || (!isBulk && strings.TrimSpace(a.EditEventMitre) != "") {
		mkLine = ansiGreen + padRunes(clipRunes(mkLine, innerW), innerW) + ansiReset
	} else {
		mkLine = ansiWhite + padRunes(clipRunes(mkLine, innerW), innerW) + ansiReset
	}

	notePfx := "  "
	if a.EditEventRowIdx == 4 {
		notePfx = "▸ "
	}
	noteLbl := fmt.Sprintf("%s%-9s: ", notePfx, "Notes")
	noteAvail := maxInt(8, innerW-visibleRuneLen(noteLbl))
	var noteLine string
	if a.EditEventRowIdx == 4 {
		noteLine = ansiAccent + noteLbl + ansiReset + ansiBgBox + renderEditableText(a.EditEventNotes, a.EditEventNotesCursor, noteAvail, true)
	} else if isBulk && a.EditEventNotes == "" {
		noteLine = ansiWhite + noteLbl + ansiReset + ansiBgBox + ansiMuted + "(blank = keep existing)" + ansiReset
	} else {
		noteLine = ansiWhite + noteLbl + ansiReset + ansiBgBox + clipRunes(a.EditEventNotes, noteAvail)
	}

	statusOpts := editStatusOptions
	sevOpts := editSeverityOptions
	if isBulk {
		statusOpts = bulkEditStatusOptions
		sevOpts = bulkEditSeverityOptions
	}

	lines := []string{
		ansiMuted + clipRunes(prov, innerW) + ansiReset,
		ansiBorder + strings.Repeat("─", innerW) + ansiReset,
		renderChips(0, "Status", statusOpts, a.EditEventStatusIdx),
		renderChips(1, "Severity", sevOpts, a.EditEventSevIdx),
		verLine,
		mkLine,
		noteLine,
	}

	foot := "Up/Down/Tab:row  Left/Right/Space:cycle  Enter:save  Esc:cancel"
	switch a.EditEventRowIdx {
	case 2:
		if isBulk {
			foot = "Up/Down/Tab:row  Left/Right/Space:cycle  Enter:apply  Esc:cancel"
		} else {
			foot = "Up/Down/Tab:row  Space:toggle verified  Enter:save  Esc:cancel"
		}
	case 3:
		foot = "Space/m:pick ATT&CK marker  Ctrl+X:reset auto  Enter:save  Esc:cancel"
	case 4:
		foot = "Left/Right/Home/End:cursor  Bksp/Del:edit  Ctrl+U/K:clear  Enter:save  Esc:cancel"
	}

	top := maxInt(1, (h-(len(lines)+4))/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := fmt.Sprintf(" Edit Event #%d Attributes ", a.EditEventID)
	if isBulk {
		title = fmt.Sprintf(" Bulk Edit %d Event(s) ", len(a.EditEventIDs))
	}
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	for i, ln := range lines {
		writeAt(top+1+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	footRow := top + 1 + len(lines)
	writeAt(footRow, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiBorder+strings.Repeat("─", innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+1, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiMuted+clipRunes(foot, innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+2, left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

func renderCopyPickerModal(sb *strings.Builder, a *AppState, w, h int) {
	boxW := minInt(w-4, 78)
	if boxW < 46 {
		boxW = 46
	}
	innerW := boxW - 4

	var lines []string
	lines = append(lines, ansiCyan+clipRunes("Choose content to copy to clipboard (native + OSC52):", innerW)+ansiReset)
	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)
	if len(a.CopyPickerItems) == 0 {
		lines = append(lines, ansiMuted+"No copyable content available for this event."+ansiReset)
	} else {
		for i, it := range a.CopyPickerItems {
			sizeTag := fmt.Sprintf("(%d B)", len(it.Text))
			lbl := fmt.Sprintf(" %d. %s %s", i+1, it.Label, sizeTag)
			prevW := maxInt(8, innerW-len([]rune(lbl))-3)
			rowTxt := lbl
			if it.Preview != "" {
				rowTxt += " — " + clipRunes(it.Preview, prevW)
			}
			if i == a.CopyPickerIdx {
				lines = append(lines, ansiBgSel+padRunes("▸"+rowTxt[1:], innerW)+ansiReset)
			} else {
				lines = append(lines, padRunes(rowTxt, innerW))
			}
		}
	}

	top := maxInt(1, (h-(len(lines)+4))/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := " Copy Event Content to Clipboard "
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	for i, ln := range lines {
		writeAt(top+1+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	footRow := top + 1 + len(lines)
	writeAt(footRow, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiBorder+strings.Repeat("─", innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	foot := fmt.Sprintf("1-%d/Enter:copy to clipboard  Up/Down:select  Esc:back", maxInt(1, len(a.CopyPickerItems)))
	writeAt(footRow+1, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiMuted+clipRunes(foot, innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+2, left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

func renderEventDetailModal(sb *strings.Builder, a *AppState, w, h int) {
	det := a.EventDetail
	if det == nil {
		return
	}
	ev := det.Event
	boxW := minInt(w-4, 114)
	if boxW < 46 {
		boxW = 46
	}
	boxH := minInt(h-2, maxInt(14, h-4))
	innerW := boxW - 4

	var lines []string
	meta1 := fmt.Sprintf("Host: %s  │  User: %s  │  Time: %s  │  Source: %s", emptyDash(ev.Host), emptyDash(ev.User), emptyDash(ev.TS), emptyDash(ev.Source))
	lines = append(lines, ansiCyan+clipRunes(meta1, innerW)+ansiReset)
	statusTxt := ev.TriageStatus
	if statusTxt == "" {
		statusTxt = "active"
	}
	loc := fmt.Sprintf("File: %s:%d  │  Status: %s", emptyDash(ev.File), ev.LineNo, strings.ToUpper(statusTxt))
	if ev.SeverityOverride != "" {
		loc += fmt.Sprintf("  │  Sev Override: %s", strings.ToUpper(ev.SeverityOverride))
	}
	if a.PinnedEvents[ev.ID] {
		loc += "  [PINNED]"
	}
	lines = append(lines, ansiMuted+clipRunes(loc, innerW)+ansiReset)
	if ev.Verified {
		vTxt := "Attribution: [VERIFIED]"
		if ev.VerifiedAt != "" {
			vTxt = fmt.Sprintf("Attribution: [VERIFIED %s]", ev.VerifiedAt)
		}
		lines = append(lines, ansiGreen+ansiBold+clipRunes(vTxt, innerW)+ansiReset)
	} else {
		lines = append(lines, ansiMuted+"Attribution: [AUTOMATED] (press v to verify or m to override marker)"+ansiReset)
	}
	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)

	if strings.EqualFold(strings.TrimSpace(ev.MitreOverride), "NONE") {
		lines = append(lines, ansiBold+ansiYellow+"[MARKINGS CLEARED] No MITRE ATT&CK classification (analyst-verified)"+ansiReset)
		lines = append(lines, "")
	} else if ev.MitreOverride != "" {
		lines = append(lines, ansiBold+ansiGreen+"[MARKER OVERRIDE] Active MITRE ATT&CK Classification:"+ansiReset)
		if len(ev.MitreAttack) > 0 {
			for _, mr := range ev.MitreAttack {
				attLine := fmt.Sprintf("%s %s (%s) — %s", mr.ID, mr.Name, mr.Tactic, mr.URL)
				lines = append(lines, ansiGreen+"   "+clipRunes(attLine, maxInt(10, innerW-3))+ansiReset)
			}
		} else {
			lines = append(lines, ansiGreen+"   "+clipRunes(ev.MitreOverride, maxInt(10, innerW-3))+ansiReset)
		}
		lines = append(lines, "")
	}

	if len(det.Findings) > 0 {
		hdrLbl := fmt.Sprintf("Matched Findings (%d):", len(det.Findings))
		if ev.MitreOverride != "" {
			hdrLbl = fmt.Sprintf("Original Auto-Matched Findings (%d) [overridden]:", len(det.Findings))
		}
		lines = append(lines, ansiBold+ansiOrange+hdrLbl+ansiReset)
		for _, f := range det.Findings {
			badge, bCol := sevBadge(f.Severity)
			ovTag := ""
			if f.Overridden {
				ovTag = " [overridden]"
			}
			lines = append(lines, fmt.Sprintf(" %s%s%s %s (%s)%s", bCol, badge, ansiReset, clipRunes(f.RuleName, maxInt(10, innerW-32)), sanitizeOneLine(f.RuleID), ovTag))
			if f.MatchedText != "" {
				lines = append(lines, ansiMuted+"   match: "+clipRunes(f.MatchedText, maxInt(10, innerW-10))+ansiReset)
			}
			for _, mr := range f.MitreAttack {
				attLine := fmt.Sprintf("%s %s (%s) — %s", mr.ID, mr.Name, mr.Tactic, mr.URL)
				lines = append(lines, ansiMagenta+"   [ATT&CK] "+clipRunes(attLine, maxInt(10, innerW-13))+ansiReset)
			}
		}
		lines = append(lines, "")
	}

	if len(det.Nodes) > 0 {
		var ns []string
		for _, n := range det.Nodes {
			ns = append(ns, n.NodeType+":"+n.Label)
		}
		lines = append(lines, ansiBold+ansiCyan+"Linked Entities:"+ansiReset)
		for _, wl := range wrapRunes(strings.Join(ns, " · "), maxInt(10, innerW-2), 4) {
			lines = append(lines, "  "+wl)
		}
		lines = append(lines, "")
	}

	if len(det.Traces) > 0 {
		var ts []string
		for _, tr := range det.Traces {
			ts = append(ts, fmt.Sprintf("%s (%s)", tr.TraceID, tr.Title))
		}
		lines = append(lines, ansiBold+ansiMagenta+"Traces:"+ansiReset)
		for _, wl := range wrapRunes(strings.Join(ts, " · "), maxInt(10, innerW-2), 3) {
			lines = append(lines, "  "+wl)
		}
		lines = append(lines, "")
	}

	lines = append(lines, ansiBold+ansiWhite+"Full Event Text:"+ansiReset)
	for _, wl := range wrapMultiline(ev.Text, maxInt(10, innerW-2), 2000) {
		lines = append(lines, "  "+wl)
	}

	if ev.DecodedText != "" {
		lines = append(lines, "", ansiBold+ansiGreen+"Decoded Base64 Payload:"+ansiReset)
		for _, wl := range wrapMultiline(ev.DecodedText, maxInt(10, innerW-2), 2000) {
			lines = append(lines, ansiGreen+"  "+wl+ansiReset)
		}
	}

	if ev.Notes != "" {
		lines = append(lines, "", ansiBold+ansiMagenta+"Notes:"+ansiReset)
		for _, wl := range wrapMultiline(ev.Notes, maxInt(10, innerW-2), 500) {
			lines = append(lines, ansiMagenta+"  "+wl+ansiReset)
		}
	}

	vis := maxInt(3, boxH-5)
	maxScroll := maxInt(0, len(lines)-vis)
	if a.EventDetailScroll > maxScroll {
		a.EventDetailScroll = maxScroll
	}
	if a.EventDetailScroll < 0 {
		a.EventDetailScroll = 0
	}

	top := maxInt(1, (h-boxH)/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := fmt.Sprintf(" Event #%d Detail ", ev.ID)
	scrollInfo := fmt.Sprintf(" %d/%d ", a.EventDetailScroll+1, maxInt(1, len(lines)))
	dash := maxInt(0, inner-1-len([]rune(title))-len([]rune(scrollInfo)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+ansiMuted+scrollInfo+ansiReset+ansiBgBox+ansiAccent+"╮"+ansiReset)
	for r := 0; r < vis; r++ {
		idx := a.EventDetailScroll + r
		ln := ""
		if idx < len(lines) {
			ln = lines[idx]
		}
		writeAt(top+1+r, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	writeAt(top+1+vis, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiBorder+strings.Repeat("─", innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	foot := "Up/Down:scroll  y:copy  v:verify  m:marker  N:noise  e:edit  Space:pin  x:extract  Esc:close"
	writeAt(top+2+vis, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiMuted+foot+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(top+3+vis, left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

func (a *AppState) filteredMitreCatalog() []MitreCatalogItem {
	q := strings.ToLower(strings.TrimSpace(a.MitrePickerQuery))
	var matched []MitreCatalogItem
	if q == "" {
		matched = a.MitreCatalog
	} else {
		tokens := strings.Fields(q)
		for _, item := range a.MitreCatalog {
			hay := strings.ToLower(item.ID + " " + item.Name + " " + item.Tactic + " " + item.Category)
			if strings.EqualFold(item.Tactic, "Discovery") {
				hay += " enumeration enum recon"
			}
			if strings.EqualFold(item.ID, "T1518.001") {
				hay += " defense defenses av edr security"
			}
			ok := true
			for _, tok := range tokens {
				if !strings.Contains(hay, tok) {
					ok = false
					break
				}
			}
			if ok {
				matched = append(matched, item)
			}
		}
	}
	if len(a.MitrePickerChecks) == 0 {
		return matched
	}
	var checked, unchecked []MitreCatalogItem
	for _, item := range matched {
		if a.MitrePickerChecks[item.ID] {
			checked = append(checked, item)
		} else {
			unchecked = append(unchecked, item)
		}
	}
	if len(checked) == 0 {
		return matched
	}
	out := make([]MitreCatalogItem, 0, len(matched))
	out = append(out, checked...)
	out = append(out, unchecked...)
	return out
}

func renderMitrePickerModal(sb *strings.Builder, a *AppState, w, h int) {
	items := a.filteredMitreCatalog()
	boxW := minInt(w-4, 96)
	if boxW < 50 {
		boxW = 50
	}
	innerW := boxW - 4
	listH := minInt(16, maxInt(5, h-10))

	if a.MitrePickerIdx >= len(items) && len(items) > 0 {
		a.MitrePickerIdx = len(items) - 1
	}
	if a.MitrePickerIdx < 0 {
		a.MitrePickerIdx = 0
	}
	if a.MitrePickerIdx < a.MitrePickerScroll {
		a.MitrePickerScroll = a.MitrePickerIdx
	}
	if a.MitrePickerIdx >= a.MitrePickerScroll+listH {
		a.MitrePickerScroll = a.MitrePickerIdx - listH + 1
	}
	if a.MitrePickerScroll < 0 {
		a.MitrePickerScroll = 0
	}

	var checkedIDs []string
	for _, item := range a.MitreCatalog {
		if a.MitrePickerChecks[item.ID] {
			checkedIDs = append(checkedIDs, item.ID)
		}
	}
	selTxt := "highlighted row"
	if len(checkedIDs) > 0 {
		selTxt = strings.Join(checkedIDs, ", ")
	} else if a.MitrePickerDirty {
		selTxt = "NONE (Enter removes all)"
	}
	curTxt := a.MitrePickerCurrentLabel
	if curTxt == "" {
		curTxt = "none"
	}

	var lines []string
	lines = append(lines, ansiReverse+padRunes("Search: "+a.MitrePickerQuery+"_", innerW)+ansiReset)
	meta := fmt.Sprintf("Current: %s  │  Selected: %s", curTxt, selTxt)
	lines = append(lines, ansiCyan+clipRunes(meta, innerW)+ansiReset)
	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)

	if len(items) == 0 {
		lines = append(lines, ansiMuted+"No MITRE ATT&CK techniques match your search."+ansiReset)
		for len(lines) < 3+listH {
			lines = append(lines, "")
		}
	} else {
		tacW := 20
		idW := 10
		nameW := maxInt(12, innerW-tacW-idW-9)
		for r := 0; r < listH; r++ {
			idx := a.MitrePickerScroll + r
			if idx >= len(items) {
				lines = append(lines, "")
				continue
			}
			it := items[idx]
			chk := "[ ]"
			if a.MitrePickerChecks[it.ID] {
				chk = "[✓]"
			}
			nm := it.Name
			if a.MitrePickerOrigAuto[it.ID] {
				nm = "[AUTO] " + nm
			}
			raw := fmt.Sprintf(" %s %s  %s  %s", chk, padRunes(it.ID, idW), padRunes(nm, nameW), padRunes(it.Tactic, tacW))
			if idx == a.MitrePickerIdx {
				lines = append(lines, ansiBgSel+padRunes("▸"+raw[1:], innerW)+ansiReset)
			} else if a.MitrePickerChecks[it.ID] {
				lines = append(lines, ansiGreen+padRunes(raw, innerW)+ansiReset)
			} else {
				lines = append(lines, padRunes(raw, innerW))
			}
		}
	}

	boxH := len(lines) + 4
	top := maxInt(1, (h-boxH)/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := fmt.Sprintf(" Change Marker (MITRE ATT&CK) — Event #%d ", a.MitrePickerEventID)
	if len(a.MitrePickerEventIDs) > 1 {
		title = fmt.Sprintf(" Change Marker (MITRE ATT&CK) — %d selected events ", len(a.MitrePickerEventIDs))
	}
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	for i, ln := range lines {
		writeAt(top+1+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	footRow := top + 1 + len(lines)
	writeAt(footRow, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiBorder+strings.Repeat("─", innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	foot := "Type:search  Tab:toggle  Enter:apply  Ctrl+K:clear all  Ctrl+X:reset auto  Esc:cancel"
	writeAt(footRow+1, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiMuted+foot+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+2, left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

func renderIOCPickerModal(sb *strings.Builder, a *AppState, w, h int) {
	boxW := minInt(w-6, 76)
	if boxW < 46 {
		boxW = 46
	}
	innerW := boxW - 4
	hostsTxt := "ALL HOSTS"
	if len(a.FocusHosts) > 0 {
		hostsTxt = strings.Join(a.FocusHosts, ", ")
	}
	mitreTxt := "NONE"
	if a.MitreFilter != "" {
		mitreTxt = a.MitreFilter
	}
	yn := func(b bool) string {
		if b {
			return "ON"
		}
		return "OFF"
	}

	var content []string
	filterHdr := fmt.Sprintf("Hosts: %s  │  MITRE: %s", hostsTxt, mitreTxt)
	if q := strings.TrimSpace(a.EventQuery); q != "" {
		filterHdr += fmt.Sprintf("  │  Query: %s", q)
	}
	content = append(content, ansiCyan+clipRunes(filterHdr, innerW)+ansiReset)
	content = append(content, ansiBorder+strings.Repeat("─", innerW)+ansiReset)
	for i, opt := range iocPickerOptions {
		checked := a.IOCPickerChecks[opt.key]
		chk := "[ ]"
		if checked {
			chk = "[✓]"
		}
		raw := fmt.Sprintf(" %s %s", chk, opt.label)
		if i == a.IOCPickerIdx && !a.IOCPickerEditingPath {
			content = append(content, ansiBgSel+padRunes("▸"+raw[1:], innerW)+ansiReset)
		} else if checked {
			content = append(content, ansiGreen+padRunes(raw, innerW)+ansiReset)
		} else {
			content = append(content, padRunes(raw, innerW))
		}
	}
	content = append(content, ansiBorder+strings.Repeat("─", innerW)+ansiReset)
	if a.IOCPickerEditingPath {
		pfx := "▸ Output CSV: "
		avail := maxInt(8, innerW-visibleRuneLen(pfx))
		content = append(content, ansiAccent+pfx+ansiReset+ansiBgBox+renderEditableText(a.IOCPickerPath, a.IOCPickerPathCursor, avail, true))
	} else {
		pathLine := fmt.Sprintf("Output CSV: %s", a.IOCPickerPath)
		content = append(content, ansiWhite+clipRunes(pathLine+"  (e:edit)", innerW)+ansiReset)
	}
	iocSchema := a.activeCSVSchemaForIOC()
	iocCols, iocColsCustom := a.selectedCSVColumns(iocSchema)
	iocDefs := defaultCSVColumnsForSchema(iocSchema)
	colLine := fmt.Sprintf("CSV Columns: All %d default cols  (c:select & order)", len(iocDefs))
	if iocColsCustom {
		colLine = fmt.Sprintf("CSV Columns: %d/%d custom  (c:select & order)", len(iocCols), len(iocDefs))
	}
	content = append(content, ansiCyan+clipRunes(colLine, innerW)+ansiReset)
	optsLine := fmt.Sprintf("u:Unique[%s] f:FindingsOnly[%s] v:VerifiedOnly[%s] b:DecodeB64[%s]", yn(a.IOCPickerUnique), yn(a.IOCPickerFindingsOnly), yn(a.IOCPickerVerifiedOnly), yn(a.IOCPickerDecodeB64))
	content = append(content, ansiYellow+clipRunes(optsLine, innerW)+ansiReset)
	content = append(content, "", ansiMuted+clipRunes("Space:toggle  a:all  e:path  c:cols  u/f/v/b:opts  Enter:extract CSV  Esc:cancel", innerW)+ansiReset)

	boxH := len(content) + 4
	top := maxInt(2, (h-boxH)/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := " Extract Evidence / IOCs to CSV "
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	writeAt(top+1, left, ansiBgBox+ansiAccent+"│"+ansiReset+ansiBgBox+strings.Repeat(" ", inner)+ansiAccent+"│"+ansiReset)
	for i, ln := range content {
		writeAt(top+2+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	writeAt(top+2+len(content), left, ansiBgBox+ansiAccent+"│"+ansiReset+ansiBgBox+strings.Repeat(" ", inner)+ansiAccent+"│"+ansiReset)
	writeAt(top+3+len(content), left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

func renderRebuildModal(sb *strings.Builder, a *AppState, w, h int) {
	boxW := minInt(w-4, 114)
	if boxW < 52 {
		boxW = 52
	}
	boxH := minInt(h-2, maxInt(16, h-4))
	innerW := boxW - 4
	listH := minInt(8, maxInt(3, (boxH-8)/2))
	prevH := maxInt(3, boxH-8-listH)

	if a.RebuildIdx < a.RebuildScroll {
		a.RebuildScroll = a.RebuildIdx
	}
	if a.RebuildIdx >= a.RebuildScroll+listH {
		a.RebuildScroll = a.RebuildIdx - listH + 1
	}
	if a.RebuildScroll < 0 {
		a.RebuildScroll = 0
	}

	selCount := 0
	for _, rf := range a.RebuiltFiles {
		if a.RebuildChecks[rf.Key] {
			selCount++
		}
	}

	var lines []string
	hdr := fmt.Sprintf("Reconstructed: %d file(s)  │  Selected: %d  │  Out: %s", len(a.RebuiltFiles), selCount, a.RebuildOutDir)
	if a.RebuildEditingDir {
		pfx := "▸ Out Dir: "
		avail := maxInt(8, innerW-visibleRuneLen(pfx))
		lines = append(lines, ansiAccent+pfx+ansiReset+ansiBgBox+renderEditableText(a.RebuildOutDir, a.RebuildDirCursor, avail, true))
	} else {
		lines = append(lines, ansiCyan+clipRunes(hdr, innerW)+ansiReset)
	}
	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)

	if len(a.RebuiltFiles) == 0 {
		lines = append(lines, ansiMuted+"No file writes detected (echo/printf/base64 -d/xxd -r/heredoc/PowerShell)."+ansiReset)
		for len(lines) < 2+listH {
			lines = append(lines, "")
		}
	} else {
		for r := 0; r < listH; r++ {
			idx := a.RebuildScroll + r
			if idx >= len(a.RebuiltFiles) {
				lines = append(lines, "")
				continue
			}
			rf := a.RebuiltFiles[idx]
			chk := "[ ]"
			if a.RebuildChecks[rf.Key] {
				chk = "[✓]"
			}
			binTag := ""
			if rf.IsBinary {
				binTag = " BIN"
			}
			meta := fmt.Sprintf("%dB · %dw%s · %s", rf.SizeBytes, rf.WriteCount, binTag, strings.Join(rf.Methods, ","))
			nameW := maxInt(12, innerW-len(meta)-8)
			rowTxt := fmt.Sprintf(" %s %s %s", chk, padRunes(rf.Host+":"+rf.Path, nameW), meta)
			if idx == a.RebuildIdx && !a.RebuildEditingDir {
				lines = append(lines, ansiBgSel+padRunes("▸"+rowTxt[1:], innerW)+ansiReset)
			} else if a.RebuildChecks[rf.Key] {
				lines = append(lines, ansiGreen+padRunes(rowTxt, innerW)+ansiReset)
			} else {
				lines = append(lines, padRunes(rowTxt, innerW))
			}
		}
	}

	lines = append(lines, ansiBorder+strings.Repeat("─", innerW)+ansiReset)
	var prevLines []string
	if len(a.RebuiltFiles) > 0 && a.RebuildIdx >= 0 && a.RebuildIdx < len(a.RebuiltFiles) {
		sel := a.RebuiltFiles[a.RebuildIdx]
		prevLines = append(prevLines, ansiMuted+clipRunes(fmt.Sprintf("SHA256: %s  │  %s .. %s", sel.SHA256, emptyDash(sel.FirstSeen), emptyDash(sel.LastSeen)), innerW)+ansiReset)
		if sel.MitreTechniques != "" {
			prevLines = append(prevLines, ansiMagenta+clipRunes("[ATT&CK] "+sel.MitreTechniques, innerW)+ansiReset)
		}
		for _, wl := range wrapMultiline(sel.Preview, maxInt(10, innerW-2), 2000) {
			prevLines = append(prevLines, ansiWhite+" "+wl+ansiReset)
		}
	} else {
		prevLines = append(prevLines, ansiMuted+"No file selected."+ansiReset)
	}
	maxPrevScroll := maxInt(0, len(prevLines)-prevH)
	if a.RebuildPreviewScroll > maxPrevScroll {
		a.RebuildPreviewScroll = maxPrevScroll
	}
	if a.RebuildPreviewScroll < 0 {
		a.RebuildPreviewScroll = 0
	}
	for r := 0; r < prevH; r++ {
		pIdx := a.RebuildPreviewScroll + r
		if pIdx < len(prevLines) {
			lines = append(lines, prevLines[pIdx])
		} else {
			lines = append(lines, "")
		}
	}

	top := maxInt(1, (h-boxH)/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := " Rebuild & Export Files from Logs "
	dash := maxInt(0, inner-1-len([]rune(title)))

	writeAt := func(row, col int, s string) {
		sb.WriteString(fmt.Sprintf("\x1b[%d;%dH%s", row, col, s))
	}
	writeAt(top, left, ansiBgBox+ansiAccent+"╭─"+ansiBold+title+ansiReset+ansiBgBox+ansiAccent+strings.Repeat("─", dash)+"╮"+ansiReset)
	for i, ln := range lines {
		writeAt(top+1+i, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ln, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	}
	footRow := top + 1 + len(lines)
	writeAt(footRow, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiBorder+strings.Repeat("─", innerW)+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	foot := "Space:toggle  a:all  PgUp/PgDn:preview  e:out dir  Enter:export (0644)  Esc:close"
	writeAt(footRow+1, left, ansiBgBox+ansiAccent+"│ "+ansiReset+ansiBgBox+padVisible(ansiMuted+foot+ansiReset, innerW)+ansiBgBox+ansiAccent+" │"+ansiReset)
	writeAt(footRow+2, left, ansiBgBox+ansiAccent+"╰"+strings.Repeat("─", inner)+"╯"+ansiReset)
}

func hostOSBadge(osType, osSource string) (string, string) {
	isManual := strings.EqualFold(osSource, "manual")
	switch strings.ToLower(strings.TrimSpace(osType)) {
	case "linux":
		if isManual {
			return "[LIN*]", ansiBold + ansiCyan
		}
		return "[LIN ]", ansiCyan
	case "windows":
		if isManual {
			return "[WIN*]", ansiBold + ansiYellow
		}
		return "[WIN ]", ansiYellow
	case "macos":
		if isManual {
			return "[MAC*]", ansiBold + ansiMagenta
		}
		return "[MAC ]", ansiMagenta
	case "other":
		if isManual {
			return "[OTH*]", ansiBold + ansiWhite
		}
		return "[OTH ]", ansiMuted
	default:
		return "[auto]", ansiMuted
	}
}

func renderHostPickerModal(sb *strings.Builder, a *AppState, w, h int) {
	boxW := minInt(w-4, 78)
	if boxW < 46 {
		boxW = 46
	}
	vis := minInt(14, maxInt(4, h-10))
	if a.HostPickerIdx < a.HostPickerScroll {
		a.HostPickerScroll = a.HostPickerIdx
	}
	if a.HostPickerIdx >= a.HostPickerScroll+vis {
		a.HostPickerScroll = a.HostPickerIdx - vis + 1
	}
	if a.HostPickerScroll < 0 {
		a.HostPickerScroll = 0
	}

	selectedCount := 0
	for _, hs := range a.AvailableHosts {
		if a.HostPickerDraft[strings.ToLower(hs.Host)] {
			selectedCount++
		}
	}

	var content []string
	selSummary := fmt.Sprintf("Selected: %d/%d host(s)  (0 or all = ALL HOSTS)", selectedCount, len(a.AvailableHosts))
	content = append(content, ansiCyan+clipRunes(selSummary, boxW-4)+ansiReset)
	content = append(content, ansiBorder+strings.Repeat("─", boxW-4)+ansiReset)
	if len(a.AvailableHosts) == 0 {
		content = append(content, ansiMuted+"No named hosts found in DB."+ansiReset)
	} else {
		hostW := maxInt(10, boxW-43)
		for r := 0; r < vis; r++ {
			idx := a.HostPickerScroll + r
			if idx >= len(a.AvailableHosts) {
				break
			}
			hs := a.AvailableHosts[idx]
			checked := a.HostPickerDraft[strings.ToLower(hs.Host)]
			chk := "[ ]"
			if checked {
				chk = "[✓]"
			}
			osBadge, osCol := hostOSBadge(hs.OSType, hs.OSSource)
			meta := fmt.Sprintf("%4d ev · %3d find · %dC %dH", hs.Events, hs.Findings, hs.Critical, hs.High)
			if idx == a.HostPickerIdx {
				raw := fmt.Sprintf("▸%s %s %s %s", chk, padRunes(hs.Host, hostW), osBadge, meta)
				content = append(content, ansiBgSel+padRunes(raw, boxW-4)+ansiReset)
			} else if checked {
				raw := fmt.Sprintf(" %s %s ", chk, padRunes(hs.Host, hostW))
				content = append(content, ansiGreen+raw+ansiReset+ansiBgBox+osCol+osBadge+ansiReset+ansiBgBox+ansiGreen+" "+meta+ansiReset)
			} else {
				raw := fmt.Sprintf(" %s %s ", chk, padRunes(hs.Host, hostW))
				content = append(content, raw+osCol+osBadge+ansiReset+ansiBgBox+" "+meta)
			}
		}
	}
	content = append(content, "", ansiMuted+clipRunes("Space:focus  o:set OS (*=manual)  a:all/clear  Enter:apply  Esc:cancel", boxW-4)+ansiReset)

	boxH := len(content) + 4
	top := maxInt(2, (h-boxH)/2)
	left := maxInt(2, (w-boxW)/2)
	inner := boxW - 2
	title := " Focus Hosts & OS "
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
