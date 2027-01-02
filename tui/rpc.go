package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
)

type GraphSummary struct {
	DBPath        string         `json:"db_path"`
	Events        int            `json:"events"`
	NoiseCount    int            `json:"noise_count"`
	VerifiedCount int            `json:"verified_count"`
	Findings      int            `json:"findings"`
	Nodes         int            `json:"nodes"`
	Edges         int            `json:"edges"`
	Traces        int            `json:"traces"`
	ManualNodes   int            `json:"manual_nodes"`
	ManualEdges   int            `json:"manual_edges"`
	NodeTypes     map[string]int `json:"node_types"`
	HostsCount    int            `json:"hosts_count"`
	TotalHosts    int            `json:"total_hosts"`
	SevCounts     map[string]int `json:"sev_counts"`
	Sparkline     []int          `json:"sparkline"`
	TimeStart     string         `json:"time_start"`
	TimeEnd       string         `json:"time_end"`
}

type HostStat struct {
	Host      string `json:"host"`
	Events    int    `json:"events"`
	Findings  int    `json:"findings"`
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	OSType    string `json:"os_type"`
	OSSource  string `json:"os_source"`
}

type MitreRef struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
	URL    string `json:"url"`
}

type MitreTacticStat struct {
	Tactic         string `json:"tactic"`
	Findings       int    `json:"findings"`
	Events         int    `json:"events"`
	VerifiedEvents int    `json:"verified_events"`
	Techniques     int    `json:"techniques"`
	Hosts          int    `json:"hosts"`
	MaxSeverity    string `json:"max_severity"`
}

type MitreTechStat struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Tactic         string   `json:"tactic"`
	URL            string   `json:"url"`
	Findings       int      `json:"findings"`
	Events         int      `json:"events"`
	VerifiedEvents int      `json:"verified_events"`
	Hosts          []string `json:"hosts"`
	MaxSeverity    string   `json:"max_severity"`
}

type MitreBreakdown struct {
	TotalFindings   int               `json:"total_findings"`
	TotalTechniques int               `json:"total_techniques"`
	TotalTactics    int               `json:"total_tactics"`
	Tactics         []MitreTacticStat `json:"tactics"`
	Techniques      []MitreTechStat   `json:"techniques"`
}

type NetEnumSummary struct {
	TotalItems       int `json:"total_items"`
	TotalLoops       int `json:"total_loops"`
	TotalConnections int `json:"total_connections"`
	TotalEnum        int `json:"total_enum"`
	UniqueTargets    int `json:"unique_targets"`
	InternalTargets  int `json:"internal_targets"`
	InternetTargets  int `json:"internet_targets"`
	LinuxKerberos    int `json:"linux_kerberos"`
	LinuxADAlerts    int `json:"linux_ad_alerts"`
}

type NetEnumCategory struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Count       int    `json:"count"`
	LoopCount   int    `json:"loop_count"`
	MaxSeverity string `json:"max_severity"`
}

type NetEnumTarget struct {
	Target        string   `json:"target"`
	IPScope       string   `json:"ip_scope"`
	Protocols     []string `json:"protocols"`
	Ports         []string `json:"ports"`
	SourceHosts   []string `json:"source_hosts"`
	HitCount      int      `json:"hit_count"`
	ViaLoop       bool     `json:"via_loop"`
	MaxSeverity   string   `json:"max_severity"`
	FirstSeen     string   `json:"first_seen"`
	LastSeen      string   `json:"last_seen"`
	EventIDs      []int    `json:"event_ids"`
	SampleCommand string   `json:"sample_command"`
}

type NetEnumItem struct {
	EventID            int      `json:"event_id"`
	TS                 string   `json:"ts"`
	SourceHost         string   `json:"source_host"`
	User               string   `json:"user"`
	OriginOS           string   `json:"origin_os"`
	OriginOSSource     string   `json:"origin_os_source"`
	LinuxADAlert       bool     `json:"linux_ad_alert"`
	AlertTag           string   `json:"alert_tag"`
	Kind               string   `json:"kind"`
	Category           string   `json:"category"`
	Protocol           string   `json:"protocol"`
	IsLoop             bool     `json:"is_loop"`
	LoopKind           string   `json:"loop_kind"`
	TargetSummary      string   `json:"target_summary"`
	ContactedEndpoints []string `json:"contacted_endpoints"`
	Ports              string   `json:"ports"`
	IPScope            string   `json:"ip_scope"`
	EstimatedTargets   int      `json:"estimated_targets"`
	Severity           string   `json:"severity"`
	Verified           bool     `json:"verified"`
	FromDecoded        bool     `json:"from_decoded"`
	MitreTechniques    string   `json:"mitre_techniques"`
	Snippet            string   `json:"snippet"`
	LoopDetail         string   `json:"loop_detail"`
	CommandUsed        string   `json:"command_used"`
	Credentials        string   `json:"credentials"`
}

type NetEnumBreakdown struct {
	Summary    NetEnumSummary    `json:"summary"`
	Categories []NetEnumCategory `json:"categories"`
	Targets    []NetEnumTarget   `json:"targets"`
	Items      []NetEnumItem     `json:"items"`
}

type DBQuerySummary struct {
	TotalQueries     int `json:"total_queries"`
	TotalConcat      int `json:"total_concat"`
	TotalInterpreter int `json:"total_interpreter"`
	TotalSQLSyntax   int `json:"total_sql_syntax"`
	TotalRCE         int `json:"total_rce"`
	TotalWithCreds   int `json:"total_with_creds"`
	UniqueTables     int `json:"unique_tables"`
	UniqueDBs        int `json:"unique_dbs"`
	UniqueDBHosts    int `json:"unique_db_hosts"`
}

type DBQueryCategory struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Count       int    `json:"count"`
	ConcatCount int    `json:"concat_count"`
	MaxSeverity string `json:"max_severity"`
}

type DBQueryTarget struct {
	Target      string   `json:"target"`
	Kind        string   `json:"kind"`
	Engines     []string `json:"engines"`
	Operations  []string `json:"operations"`
	SourceHosts []string `json:"source_hosts"`
	DBUsers     []string `json:"db_users"`
	Creds       []string `json:"creds"`
	HitCount    int      `json:"hit_count"`
	ViaConcat   bool     `json:"via_concat"`
	MaxSeverity string   `json:"max_severity"`
	FirstSeen   string   `json:"first_seen"`
	LastSeen    string   `json:"last_seen"`
	EventIDs    []int    `json:"event_ids"`
}

type DBQueryItem struct {
	EventID            int      `json:"event_id"`
	EventIDs           []int    `json:"event_ids"`
	TS                 string   `json:"ts"`
	Host               string   `json:"host"`
	User               string   `json:"user"`
	Engine             string   `json:"engine"`
	Interpreter        string   `json:"interpreter"`
	Category           string   `json:"category"`
	Operation          string   `json:"operation"`
	DetectVia          string   `json:"detect_via"`
	DBHost             string   `json:"db_host"`
	DBPort             string   `json:"db_port"`
	DBName             string   `json:"db_name"`
	DBUser             string   `json:"db_user"`
	DBCreds            []string `json:"db_creds"`
	Tables             []string `json:"tables"`
	IsConcatenated     bool     `json:"is_concatenated"`
	ConcatMethod       string   `json:"concat_method"`
	FragmentCount      int      `json:"fragment_count"`
	FromDecoded        bool     `json:"from_decoded"`
	Severity           string   `json:"severity"`
	Verified           bool     `json:"verified"`
	MitreTechniques    string   `json:"mitre_techniques"`
	Snippet            string   `json:"snippet"`
	ReconstructedQuery string   `json:"reconstructed_query"`
}

type DBQueryBreakdown struct {
	Summary    DBQuerySummary    `json:"summary"`
	Categories []DBQueryCategory `json:"categories"`
	Targets    []DBQueryTarget   `json:"targets"`
	Items      []DBQueryItem     `json:"items"`
}

type EventListItem struct {
	ID               int        `json:"id"`
	TS               string     `json:"ts"`
	Host             string     `json:"host"`
	User             string     `json:"user"`
	Source           string     `json:"source"`
	File             string     `json:"file"`
	LineNo           int        `json:"line_no"`
	Text             string     `json:"text"`
	DecodedText      string     `json:"decoded_text"`
	Notes            string     `json:"notes"`
	Manual           int        `json:"manual"`
	TriageStatus     string     `json:"triage_status"`
	SeverityOverride string     `json:"severity_override"`
	MitreOverride    string     `json:"mitre_override"`
	Verified         bool       `json:"verified"`
	VerifiedAt       string     `json:"verified_at"`
	Severity         string     `json:"severity"`
	RuleName         string     `json:"rule_name"`
	Category         string     `json:"category"`
	TraceCount       int        `json:"trace_count"`
	MitreTechniques  string     `json:"mitre_techniques"`
	MitreTactics     string     `json:"mitre_tactics"`
	MitreURLs        string     `json:"mitre_urls"`
	MitreAttack      []MitreRef `json:"mitre_attack"`
}

type EventListResult struct {
	Events []EventListItem `json:"events"`
	Total  int             `json:"total"`
}

type LeadupStep struct {
	StepIndex        int        `json:"step_index"`
	EventID          int        `json:"event_id"`
	Priority         int        `json:"priority"`
	Stage            string     `json:"stage"`
	Reason           string     `json:"reason"`
	IsTarget         bool       `json:"is_target"`
	TS               string     `json:"ts"`
	Host             string     `json:"host"`
	User             string     `json:"user"`
	Source           string     `json:"source"`
	File             string     `json:"file"`
	LineNo           int        `json:"line_no"`
	Text             string     `json:"text"`
	DecodedText      string     `json:"decoded_text"`
	Notes            string     `json:"notes"`
	TriageStatus     string     `json:"triage_status"`
	SeverityOverride string     `json:"severity_override"`
	MitreOverride    string     `json:"mitre_override"`
	Verified         bool       `json:"verified"`
	VerifiedAt       string     `json:"verified_at"`
	Severity         string     `json:"severity"`
	RuleName         string     `json:"rule_name"`
	Category         string     `json:"category"`
	Entities         string     `json:"entities"`
	MitreTechniques  string     `json:"mitre_techniques"`
	MitreTactics     string     `json:"mitre_tactics"`
	MitreURLs        string     `json:"mitre_urls"`
	MitreAttack      []MitreRef `json:"mitre_attack"`
}

type EventLeadup struct {
	Target      EventListItem `json:"target"`
	LinkedNodes []Node        `json:"linked_nodes"`
	Steps       []LeadupStep  `json:"steps"`
}

type MitreCatalogItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Tactic   string `json:"tactic"`
	Category string `json:"category"`
	URL      string `json:"url"`
}

type EventFindingDetail struct {
	FindingCode string     `json:"finding_code"`
	RuleID      string     `json:"rule_id"`
	RuleName    string     `json:"rule_name"`
	Category    string     `json:"category"`
	Severity    string     `json:"severity"`
	MatchedText string     `json:"matched_text"`
	MitreAttack []MitreRef `json:"mitre_attack"`
	ChainIDs    []string   `json:"chain_ids"`
	Overridden  bool       `json:"overridden"`
}

type EventTraceRef struct {
	TraceID  string `json:"trace_id"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
}

type EventDetail struct {
	Event    EventListItem        `json:"event"`
	Findings []EventFindingDetail `json:"findings"`
	Nodes    []Node               `json:"nodes"`
	Traces   []EventTraceRef      `json:"traces"`
}

type RebuiltFileItem struct {
	Key                 string   `json:"key"`
	Host                string   `json:"host"`
	Path                string   `json:"path"`
	SizeBytes           int      `json:"size_bytes"`
	SHA256              string   `json:"sha256"`
	IsBinary            bool     `json:"is_binary"`
	WriteCount          int      `json:"write_count"`
	OverwrittenVersions int      `json:"overwritten_versions"`
	FirstSeen           string   `json:"first_seen"`
	LastSeen            string   `json:"last_seen"`
	Methods             []string `json:"methods"`
	MitreTactics        string   `json:"mitre_tactics"`
	MitreTechniques     string   `json:"mitre_techniques"`
	MitreURLs           string   `json:"mitre_urls"`
	Preview             string   `json:"preview"`
	EventIDs            []int    `json:"event_ids"`
}

type RebuildExportResult struct {
	OutDir      string `json:"out_dir"`
	Count       int    `json:"count"`
	ManifestCSV string `json:"manifest_csv"`
}

type ExtractResult struct {
	Path   string `json:"path"`
	Format string `json:"format"`
	Scope  string `json:"scope"`
	Count  int    `json:"count"`
}

type IOCExtractResult struct {
	Path     string   `json:"path"`
	Count    int      `json:"count"`
	IOCTypes []string `json:"ioc_types"`
	Unique   bool     `json:"unique"`
}

type Node struct {
	ID         int    `json:"id"`
	NodeKey    string `json:"node_key"`
	NodeType   string `json:"node_type"`
	Label      string `json:"label"`
	Severity   string `json:"severity"`
	Notes      string `json:"notes"`
	Manual     int    `json:"manual"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
	InDegree   int    `json:"in_degree"`
	OutDegree  int    `json:"out_degree"`
	EventCount int    `json:"event_count"`
	TraceCount int    `json:"trace_count"`
}

type Edge struct {
	ID        int    `json:"id"`
	SrcNodeID int    `json:"src_node_id"`
	RelType   string `json:"rel_type"`
	DstNodeID int    `json:"dst_node_id"`
	EventID   *int   `json:"event_id"`
	TraceDBID *int   `json:"trace_db_id"`
	TS        string `json:"ts"`
	Severity  string `json:"severity"`
	Notes     string `json:"notes"`
	Manual    int    `json:"manual"`
	SrcType   string `json:"src_type"`
	SrcLabel  string `json:"src_label"`
	DstType   string `json:"dst_type"`
	DstLabel  string `json:"dst_label"`
	EventText string `json:"event_text"`
	TraceCode string `json:"trace_code"`
}

type EventItem struct {
	ID          int    `json:"id"`
	TS          string `json:"ts"`
	Host        string `json:"host"`
	User        string `json:"user"`
	Source      string `json:"source"`
	File        string `json:"file"`
	LineNo      int    `json:"line_no"`
	Text        string `json:"text"`
	DecodedText string `json:"decoded_text"`
	Manual      int    `json:"manual"`
	Notes       string `json:"notes"`
	Role        string `json:"role"`
}

type TraceStep struct {
	StepIndex       int        `json:"step_index"`
	Stage           string     `json:"stage"`
	RuleID          string     `json:"rule_id"`
	Severity        string     `json:"severity"`
	Summary         string     `json:"summary"`
	EventTS         string     `json:"event_ts"`
	EventText       string     `json:"event_text"`
	EventDecoded    string     `json:"event_decoded"`
	EventHost       string     `json:"event_host"`
	EventUser       string     `json:"event_user"`
	MitreTechniques string     `json:"mitre_techniques"`
	MitreTactics    string     `json:"mitre_tactics"`
	MitreURLs       string     `json:"mitre_urls"`
	MitreAttack     []MitreRef `json:"mitre_attack"`
}

type TraceItem struct {
	ID          int         `json:"id"`
	TraceID     string      `json:"trace_id"`
	Kind        string      `json:"kind"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Severity    string      `json:"severity"`
	Host        string      `json:"host"`
	Target      string      `json:"target"`
	Manual      int         `json:"manual"`
	Steps       []TraceStep `json:"steps"`
}

type NodeDetail struct {
	Node          Node        `json:"node"`
	InboundEdges  []Edge      `json:"inbound_edges"`
	OutboundEdges []Edge      `json:"outbound_edges"`
	TotalInbound  int         `json:"total_inbound"`
	TotalOutbound int         `json:"total_outbound"`
	TotalEvents   int         `json:"total_events"`
	Events        []EventItem `json:"events"`
	Traces        []TraceItem `json:"traces"`
}

type PathResult struct {
	Hops          int    `json:"hops"`
	Src           string `json:"src"`
	Dst           string `json:"dst"`
	Chronological bool   `json:"chronological"`
	Edges         []Edge `json:"edges"`
}

type rpcRequest struct {
	ID     int            `json:"id"`
	Method string         `json:"method"`
	Params map[string]any `json:"params,omitempty"`
}

type rpcResponse struct {
	ID     int             `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

type RPCClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	mu     sync.Mutex
	nextID int
}

func StartRPC(pythonBin, pythonPath, dbPath string) (*RPCClient, error) {
	if pythonBin == "" {
		pythonBin = "python3"
	}
	cmd := exec.Command(pythonBin, "-B", "-m", "motlhala", "trace", "--db", dbPath, "--_rpc")
	env := os.Environ()
	if pythonPath != "" {
		env = append(env, "PYTHONPATH="+pythonPath)
	}
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &RPCClient{
		cmd:    cmd,
		stdin:  stdin,
		reader: bufio.NewReaderSize(stdout, 256*1024),
		nextID: 1,
	}
	if err := c.callInto("ping", nil, nil); err != nil {
		c.Close()
		return nil, fmt.Errorf("rpc ping failed: %w", err)
	}
	return c, nil
}

func (c *RPCClient) Close() {
	if c == nil {
		return
	}
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Wait()
	}
}

func (c *RPCClient) callInto(method string, params map[string]any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.nextID
	c.nextID++
	req := rpcRequest{ID: id, Method: method, Params: params}
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := c.stdin.Write(append(raw, '\n')); err != nil {
		return err
	}
	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		return err
	}
	var resp rpcResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("bad rpc json: %w", err)
	}
	if !resp.OK {
		if resp.Error == "" {
			return errors.New("rpc error")
		}
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Result) > 0 && string(resp.Result) != "null" {
		return json.Unmarshal(resp.Result, out)
	}
	return nil
}

func (c *RPCClient) ListHosts() ([]HostStat, error) {
	var hs []HostStat
	err := c.callInto("list_hosts", nil, &hs)
	return hs, err
}

func (c *RPCClient) SetHostOS(host, osType string, includeNoise bool) ([]HostStat, error) {
	var res struct {
		Hosts []HostStat `json:"hosts"`
	}
	err := c.callInto("set_host_os", map[string]any{
		"host":          host,
		"os_type":       osType,
		"include_noise": includeNoise,
	}, &res)
	return res.Hosts, err
}

func (c *RPCClient) Summary(hosts []string) (GraphSummary, error) {
	var params map[string]any
	if len(hosts) > 0 {
		params = map[string]any{"hosts": hosts}
	}
	var s GraphSummary
	err := c.callInto("summary", params, &s)
	return s, err
}

func (c *RPCClient) ListNodes(nodeType, query string, hosts []string, limit int) ([]Node, error) {
	params := map[string]any{"node_type": nodeType, "query": query}
	if len(hosts) > 0 {
		params["hosts"] = hosts
	}
	if limit > 0 {
		params["limit"] = limit
	}
	var nodes []Node
	err := c.callInto("list_nodes", params, &nodes)
	return nodes, err
}

func (c *RPCClient) NodeDetail(nodeID int) (*NodeDetail, error) {
	var d NodeDetail
	err := c.callInto("node_detail", map[string]any{"node_id": nodeID}, &d)
	if err != nil {
		return nil, err
	}
	if d.Node.ID == 0 {
		return nil, nil
	}
	return &d, nil
}

func (c *RPCClient) FindPaths(src, dst string, maxDepth int, chronological bool) ([]PathResult, error) {
	var paths []PathResult
	err := c.callInto("find_paths", map[string]any{
		"src":           src,
		"dst":           dst,
		"max_depth":     maxDepth,
		"chronological": chronological,
	}, &paths)
	return paths, err
}

func (c *RPCClient) AddNode(nodeType, label, severity, notes string) (Node, error) {
	var n Node
	err := c.callInto("add_node", map[string]any{
		"node_type": nodeType,
		"label":     label,
		"severity":  severity,
		"notes":     notes,
	}, &n)
	return n, err
}

func (c *RPCClient) AddEdge(src, relType, dst, eventText, traceID, severity, notes string) (Edge, error) {
	var e Edge
	err := c.callInto("add_edge", map[string]any{
		"src":        src,
		"rel_type":   relType,
		"dst":        dst,
		"event_text": eventText,
		"trace_id":   traceID,
		"severity":   severity,
		"notes":      notes,
	}, &e)
	return e, err
}

func (c *RPCClient) AddEvent(text, ts, traceID, stage string, nodeSpecs []string, severity string) error {
	return c.callInto("add_event", map[string]any{
		"text":       text,
		"ts":         ts,
		"trace_id":   traceID,
		"stage":      stage,
		"node_specs": nodeSpecs,
		"severity":   severity,
	}, nil)
}

func (c *RPCClient) AddToTrace(traceID, title, stage, summary string, nodeID int, severity string) error {
	return c.callInto("add_to_trace", map[string]any{
		"trace_id": traceID,
		"title":    title,
		"stage":    stage,
		"summary":  summary,
		"node_id":  nodeID,
		"severity": severity,
	}, nil)
}

func (c *RPCClient) UpdateNote(nodeID int, notes string) error {
	return c.callInto("update_note", map[string]any{"node_id": nodeID, "notes": notes}, nil)
}

func (c *RPCClient) DeleteEdge(edgeID int) error {
	return c.callInto("delete_edge", map[string]any{"edge_id": edgeID}, nil)
}

func (c *RPCClient) ConnectionsEnum(hosts []string, includeNoise, verifiedOnly bool) (NetEnumBreakdown, error) {
	params := map[string]any{
		"include_noise": includeNoise,
		"verified_only": verifiedOnly,
	}
	if len(hosts) > 0 {
		params["hosts"] = hosts
	}
	var out NetEnumBreakdown
	err := c.callInto("connections_enum", params, &out)
	return out, err
}

func (c *RPCClient) DBQueries(hosts []string, includeNoise, verifiedOnly bool) (DBQueryBreakdown, error) {
	params := map[string]any{
		"include_noise": includeNoise,
		"verified_only": verifiedOnly,
	}
	if len(hosts) > 0 {
		params["hosts"] = hosts
	}
	var out DBQueryBreakdown
	err := c.callInto("db_queries", params, &out)
	return out, err
}

func (c *RPCClient) DeleteNode(nodeID int) error {
	return c.callInto("delete_node", map[string]any{"node_id": nodeID}, nil)
}

func (c *RPCClient) ListEvents(query, host string, hosts []string, mitreFilter string, findingsOnly, includeNoise, verifiedOnly bool, limit, offset int) (EventListResult, error) {
	var res EventListResult
	params := map[string]any{
		"query":         query,
		"host":          host,
		"findings_only": findingsOnly,
		"include_noise": includeNoise,
		"verified_only": verifiedOnly,
		"limit":         limit,
		"offset":        offset,
	}
	if len(hosts) > 0 {
		params["hosts"] = hosts
	}
	if mitreFilter != "" {
		params["mitre_filter"] = mitreFilter
	}
	err := c.callInto("list_events", params, &res)
	return res, err
}

func (c *RPCClient) MitreBreakdown(hosts []string) (MitreBreakdown, error) {
	var params map[string]any
	if len(hosts) > 0 {
		params = map[string]any{"hosts": hosts}
	}
	var mb MitreBreakdown
	err := c.callInto("mitre_breakdown", params, &mb)
	return mb, err
}

func (c *RPCClient) EventLeadup(eventID int, includeNoise bool) (*EventLeadup, error) {
	var lu EventLeadup
	err := c.callInto("event_leadup", map[string]any{"event_id": eventID, "include_noise": includeNoise}, &lu)
	if err != nil {
		return nil, err
	}
	if lu.Target.ID == 0 {
		return nil, nil
	}
	return &lu, nil
}

func (c *RPCClient) MitreCatalog() ([]MitreCatalogItem, error) {
	var out []MitreCatalogItem
	err := c.callInto("mitre_catalog", nil, &out)
	return out, err
}

func (c *RPCClient) UpdateEvent(eventID int, triageStatus, severityOverride, mitreOverride string, verified bool, notes string) (*EventDetail, error) {
	var det EventDetail
	err := c.callInto("update_event", map[string]any{
		"event_id":          eventID,
		"triage_status":     triageStatus,
		"severity_override": severityOverride,
		"mitre_override":    mitreOverride,
		"verified":          verified,
		"notes":             notes,
	}, &det)
	if err != nil {
		return nil, err
	}
	if det.Event.ID == 0 {
		return nil, nil
	}
	return &det, nil
}

func (c *RPCClient) UpdateEventMitre(eventID int, mitreOverride string) (*EventDetail, error) {
	var det EventDetail
	err := c.callInto("update_event", map[string]any{
		"event_id":       eventID,
		"mitre_override": mitreOverride,
	}, &det)
	if err != nil {
		return nil, err
	}
	if det.Event.ID == 0 {
		return nil, nil
	}
	return &det, nil
}

func (c *RPCClient) SetEventsTriage(eventIDs []int, triageStatus string) (int, error) {
	var res struct {
		Updated int `json:"updated"`
	}
	err := c.callInto("set_events_triage", map[string]any{
		"event_ids":     eventIDs,
		"triage_status": triageStatus,
	}, &res)
	return res.Updated, err
}

func (c *RPCClient) SetEventsVerified(eventIDs []int, verified bool) (int, error) {
	var res struct {
		Updated int `json:"updated"`
	}
	err := c.callInto("set_events_verified", map[string]any{
		"event_ids": eventIDs,
		"verified":  verified,
	}, &res)
	return res.Updated, err
}

func (c *RPCClient) UpdateEventsBulk(eventIDs []int, triageStatus, severityOverride, mitreOverride *string, verified *bool, notes *string) (int, error) {
	params := map[string]any{
		"event_ids": eventIDs,
	}
	if triageStatus != nil {
		params["triage_status"] = *triageStatus
	}
	if severityOverride != nil {
		params["severity_override"] = *severityOverride
	}
	if mitreOverride != nil {
		params["mitre_override"] = *mitreOverride
	}
	if verified != nil {
		params["verified"] = *verified
	}
	if notes != nil {
		params["notes"] = *notes
	}
	var res struct {
		Updated int `json:"updated"`
	}
	err := c.callInto("update_events_bulk", params, &res)
	return res.Updated, err
}

func (c *RPCClient) DeleteEvents(eventIDs []int) (int, error) {
	var res struct {
		Deleted int `json:"deleted"`
	}
	err := c.callInto("delete_events", map[string]any{
		"event_ids": eventIDs,
	}, &res)
	return res.Deleted, err
}

func (c *RPCClient) EventDetail(eventID int) (*EventDetail, error) {
	var det EventDetail
	err := c.callInto("event_detail", map[string]any{"event_id": eventID}, &det)
	if err != nil {
		return nil, err
	}
	if det.Event.ID == 0 {
		return nil, nil
	}
	return &det, nil
}

func (c *RPCClient) ListRebuiltFiles(hosts []string) ([]RebuiltFileItem, error) {
	var params map[string]any
	if len(hosts) > 0 {
		params = map[string]any{"hosts": hosts}
	}
	var out []RebuiltFileItem
	err := c.callInto("list_rebuilt_files", params, &out)
	return out, err
}

func (c *RPCClient) ExportRebuiltFiles(outDir string, hosts, selectedKeys []string) (RebuildExportResult, error) {
	params := map[string]any{"out_dir": outDir}
	if len(hosts) > 0 {
		params["hosts"] = hosts
	}
	if len(selectedKeys) > 0 {
		params["selected_keys"] = selectedKeys
	}
	var res RebuildExportResult
	err := c.callInto("export_rebuilt_files", params, &res)
	return res, err
}

type ExtractOptions struct {
	Scope          string
	Format         string
	Path           string
	Title          string
	EventID        int
	EventIDs       []int
	NodeID         int
	Hosts          []string
	IncludeDecoded bool
	IncludeCards   bool
	IncludeTable   bool
	IncludeMitre   bool
	IncludeNotes   bool
	VerifiedOnly   bool
	CSVColumns     []string
}

func (c *RPCClient) ExportExtract(opts ExtractOptions) (ExtractResult, error) {
	params := map[string]any{
		"scope":           opts.Scope,
		"format":          opts.Format,
		"path":            opts.Path,
		"title":           opts.Title,
		"include_decoded": opts.IncludeDecoded,
		"include_cards":   opts.IncludeCards,
		"include_table":   opts.IncludeTable,
		"include_mitre":   opts.IncludeMitre,
		"include_notes":   opts.IncludeNotes,
		"verified_only":   opts.VerifiedOnly,
	}
	if opts.EventID > 0 {
		params["event_id"] = opts.EventID
	}
	if opts.NodeID > 0 {
		params["node_id"] = opts.NodeID
	}
	if len(opts.EventIDs) > 0 {
		params["event_ids"] = opts.EventIDs
	}
	if len(opts.Hosts) > 0 {
		params["hosts"] = opts.Hosts
	}
	if len(opts.CSVColumns) > 0 {
		params["csv_columns"] = opts.CSVColumns
	}
	var res ExtractResult
	err := c.callInto("export_extract", params, &res)
	return res, err
}

func (c *RPCClient) ExportIOCs(iocTypes, path string, unique, findingsOnly, verifiedOnly bool, mitreFilter, query string, hosts []string, includeDecoded bool, csvColumns []string) (IOCExtractResult, error) {
	params := map[string]any{
		"ioc_types":       iocTypes,
		"path":            path,
		"unique":          unique,
		"findings_only":   findingsOnly,
		"verified_only":   verifiedOnly,
		"include_decoded": includeDecoded,
	}
	if mitreFilter != "" {
		params["mitre_filter"] = mitreFilter
	}
	if query != "" {
		params["query"] = query
	}
	if len(hosts) > 0 {
		params["hosts"] = hosts
	}
	if len(csvColumns) > 0 {
		params["csv_columns"] = csvColumns
	}
	var res IOCExtractResult
	err := c.callInto("export_iocs", params, &res)
	return res, err
}

func (c *RPCClient) ExportOutputs(format, path string) (string, error) {
	var res struct {
		Path string `json:"path"`
	}
	err := c.callInto("export_outputs", map[string]any{"format": format, "path": path}, &res)
	return res.Path, err
}
