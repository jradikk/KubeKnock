// Package ocsf writes connection events as OCSF Network Activity. The field list
// is fixed: there is no free-form field, and "unmapped" is never written.
package ocsf

import (
	"encoding/json"
	"io"
	"net/netip"
	"path"
	"sync"
	"time"
)

// Version is the pinned OCSF release. The matching schema is in testdata.
const Version = "1.10.0"

// Case is the kind of connection event, one per row of the table in the spec.
type Case int

const (
	Allowed Case = iota
	Denied
	Held
	Observed // permissive mode let it pass; restrictive mode would not have
)

var cases = map[Case]struct {
	activityID    int
	activity      string
	actionID      int
	action        string
	dispositionID int
	disposition   string
	severityID    int
	severity      string
}{
	Allowed:  {1, "Open", 1, "Allowed", 1, "Allowed", 1, "Informational"},
	Denied:   {5, "Refuse", 2, "Denied", 2, "Blocked", 2, "Low"},
	Held:     {99, "Held", 99, "Held", 14, "Delayed", 1, "Informational"},
	Observed: {1, "Open", 3, "Observed", 17, "Logged", 1, "Informational"},
}

// Endpoint is one side of a connection.
type Endpoint struct {
	Addr      netip.AddrPort
	Hostnames []string
	Workload  string // namespace/Kind/name, if known
	Service   string // namespace/name, if known
	PodUID    string
}

// Process is the client process, if attribution knows it.
type Process struct {
	PID  int
	Path string
}

// Event is one connection, or a summary of Count equal ones.
type Event struct {
	Case               Case
	Time               time.Time
	Src, Dst           Endpoint
	Ingress            bool
	Protocol           uint8
	FlowID             string
	RuleID, RuleName   string
	Process            *Process
	Mode, WouldBe      string
	AgentMode, Cluster string
	Count              int       // 0 and 1 both mean a single connection
	Start              time.Time // of the period that a summary covers
}

type endpointJSON struct {
	IP       string `json:"ip"`
	Port     uint16 `json:"port"`
	Hostname string `json:"hostname,omitempty"`
	Name     string `json:"name,omitempty"`
	SvcName  string `json:"svc_name,omitempty"`
	UID      string `json:"uid,omitempty"`
}

type nameUID struct {
	Name string `json:"name,omitempty"`
	UID  string `json:"uid,omitempty"`
}

type fileJSON struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	TypeID int    `json:"type_id"`
}

type processJSON struct {
	PID  int       `json:"pid"`
	Name string    `json:"name,omitempty"`
	File *fileJSON `json:"file,omitempty"`
}

type actorJSON struct {
	Process processJSON `json:"process"`
}

type observableJSON struct {
	Name   string `json:"name"`
	TypeID int    `json:"type_id"`
	Value  string `json:"value"`
}

type connectionJSON struct {
	DirectionID int    `json:"direction_id"`
	Direction   string `json:"direction"`
	ProtocolNum uint8  `json:"protocol_num"`
	Protocol    string `json:"protocol_name,omitempty"`
	UID         string `json:"uid,omitempty"`
}

type metadataJSON struct {
	Version  string   `json:"version"`
	Product  nameUID  `json:"product"`
	Profiles []string `json:"profiles"`
	Labels   []string `json:"labels"`
}

type eventJSON struct {
	ActivityID    int              `json:"activity_id"`
	ActivityName  string           `json:"activity_name"`
	CategoryUID   int              `json:"category_uid"`
	CategoryName  string           `json:"category_name"`
	ClassUID      int              `json:"class_uid"`
	ClassName     string           `json:"class_name"`
	TypeUID       int              `json:"type_uid"`
	SeverityID    int              `json:"severity_id"`
	Severity      string           `json:"severity"`
	Time          int64            `json:"time"`
	StartTime     int64            `json:"start_time,omitempty"`
	EndTime       int64            `json:"end_time,omitempty"`
	Count         int              `json:"count,omitempty"`
	ActionID      int              `json:"action_id"`
	Action        string           `json:"action"`
	DispositionID int              `json:"disposition_id"`
	Disposition   string           `json:"disposition"`
	Src           endpointJSON     `json:"src_endpoint"`
	Dst           endpointJSON     `json:"dst_endpoint"`
	Connection    connectionJSON   `json:"connection_info"`
	Rule          *nameUID         `json:"firewall_rule,omitempty"`
	Actor         *actorJSON       `json:"actor,omitempty"`
	Observables   []observableJSON `json:"observables,omitempty"`
	Metadata      metadataJSON     `json:"metadata"`
}

const hostnameObservable = 1

func endpoint(e *Endpoint) endpointJSON {
	j := endpointJSON{IP: e.Addr.Addr().Unmap().String(), Port: e.Addr.Port(), Name: e.Workload, SvcName: e.Service, UID: e.PodUID}
	if len(e.Hostnames) > 0 {
		j.Hostname = e.Hostnames[0]
	}
	return j
}

// Marshal encodes the event as one JSON object without a line break.
func Marshal(product string, e *Event) ([]byte, error) {
	c := cases[e.Case]
	j := eventJSON{
		ActivityID: c.activityID, ActivityName: c.activity, ActionID: c.actionID, Action: c.action,
		DispositionID: c.dispositionID, Disposition: c.disposition, SeverityID: c.severityID, Severity: c.severity,
		CategoryUID: 4, CategoryName: "Network Activity", ClassUID: 4001, ClassName: "Network Activity", TypeUID: 400100 + c.activityID,
		Time: e.Time.UnixMilli(), Src: endpoint(&e.Src), Dst: endpoint(&e.Dst),
		Connection: connectionJSON{DirectionID: 2, Direction: "Outbound", ProtocolNum: e.Protocol, UID: e.FlowID},
		Metadata: metadataJSON{Version: Version, Product: nameUID{Name: product}, Profiles: []string{"security_control", "host"},
			Labels: []string{"mode:" + e.Mode, "would_be_verdict:" + e.WouldBe, "agent_mode:" + e.AgentMode, "cluster:" + e.Cluster}},
	}
	if e.Ingress {
		j.Connection.DirectionID, j.Connection.Direction = 1, "Inbound"
	}
	j.Connection.Protocol = map[uint8]string{6: "tcp", 17: "udp"}[e.Protocol]
	if e.Count > 1 {
		j.Count, j.StartTime, j.EndTime = e.Count, e.Start.UnixMilli(), e.Time.UnixMilli()
	}
	if e.RuleID != "" || e.RuleName != "" {
		j.Rule = &nameUID{Name: e.RuleName, UID: e.RuleID}
	}
	if p := e.Process; p != nil {
		j.Actor = &actorJSON{processJSON{PID: p.PID}}
		if p.Path != "" {
			base := path.Base(p.Path)
			j.Actor.Process.Name, j.Actor.Process.File = base, &fileJSON{Name: base, Path: p.Path, TypeID: 1}
		}
	}
	// An endpoint has room for one name; every name is listed here.
	for _, s := range []struct {
		field string
		names []string
	}{{"src_endpoint.hostname", e.Src.Hostnames}, {"dst_endpoint.hostname", e.Dst.Hostnames}} {
		for _, h := range s.names {
			j.Observables = append(j.Observables, observableJSON{s.field, hostnameObservable, h})
		}
	}
	return json.Marshal(j)
}

// Writer writes events as JSON lines. It is safe for concurrent use.
type Writer struct {
	Product string
	Out     io.Writer
	mu      sync.Mutex
}

// Write writes one event with a single call to the underlying writer.
func (w *Writer) Write(e *Event) error {
	b, err := Marshal(w.Product, e)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.Out.Write(append(b, '\n'))
	return err
}
