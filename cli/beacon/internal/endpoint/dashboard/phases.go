package dashboard

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/wazuh"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// RecordPhase is what a record ReadEvents lists says beyond its event: the action the phase is
// part of, the call it is part of or decides, how a call ended, and every capture path's report of
// it.
type RecordPhase struct {
	ActionID string `json:"action_id,omitempty"`
	Kind     string `json:"kind,omitempty"`
	// CallKey names, within the session, the tool call the phase is part of or the approval decides
	// (asymptoteobserve.PhaseCallKey): a denial and the call it blocked share it.
	CallKey string `json:"call_key,omitempty"`
	// Outcome is how a tool call ended (asymptoteobserve.Outcome), empty for anything else.
	Outcome string `json:"outcome,omitempty"`
	// Reports are the phase's reports in the order they were written; the first is the record's
	// own line.
	Reports []PhaseReport `json:"reports"`
}

// PhaseReport is one report of a phase: its line's record ID and what the line says of itself.
type PhaseReport struct {
	ID string `json:"id"`
	asymptoteobserve.ReportRef
}

// Methods are the capture paths that reported the phase, each once (asymptoteobserve.RefMethods).
func (p *RecordPhase) Methods() []string {
	return asymptoteobserve.RefMethods(p.refs())
}

// refs are the phase's reports as the action layer names them.
func (p *RecordPhase) refs() []asymptoteobserve.ReportRef {
	refs := make([]asymptoteobserve.ReportRef, len(p.Reports))
	for i, report := range p.Reports {
		refs[i] = report.ReportRef
	}
	return refs
}

// recordOutcome is how the call a record shows ended (asymptoteobserve.Outcome): its phase's, merged
// from every capture path's report, or for a single report read alone, what that report says. It is
// the one answer to whether a call failed that the summary, the review filter, the Wazuh level and
// the trace projection all read.
func recordOutcome(record EventRecord) string {
	if record.Phase != nil {
		return record.Phase.Outcome
	}
	return reportOutcome(record.Event)
}

// reportOutcome is how the call one report tells of ended, by that report alone.
func reportOutcome(event schema.Event) string {
	kind := ""
	if action := asymptoteobserve.LineAction(event); action.Valid() {
		kind = action.Kind
	}
	return asymptoteobserve.Outcome(kind, []schema.Event{event})
}

// ReadEvents reads the log's phases (asymptoteobserve.ProjectPhases): one record per line that
// starts a phase, under that line's ID, Line and Raw, with its Event merged from every capture
// path's report of the phase and Phase naming those reports. A text-less export of a prompt written
// before the hook's copy is listed with the hook's text, and a command with the hook's exit code
// beside the export's duration.
//
// A filter matches the merged event, so a phase is counted and listed once with what every path
// said of it. q matches when the merged event or any one report matches it: a term only one
// path's line holds still finds the phase.
func ReadEvents(path string, query EventQuery) (EventResult, error) {
	result, _, err := readPhases(path, query)
	return result, err
}

// readPhases is ReadEvents, and every report of the phases it read, in the order they were
// written: what reads each report rather than each phase (token usage, the rules) takes these.
func readPhases(path string, query EventQuery) (EventResult, []EventRecord, error) {
	limit := normalizeLimit(query.Limit)
	query, err := resolveSessionState(path, query)
	if err != nil {
		return EventResult{}, nil, err
	}
	result := EventResult{Limit: limit, Query: strings.TrimSpace(query.Q), Filters: activeFilters(query)}
	// Every report of a phase shares its session and its runtime, so a line outside the queried
	// ones belongs to no phase the query can match, and is left out before grouping.
	var records []EventRecord
	result.MalformedLines, err = scanRecords(path, func(record EventRecord) error {
		if query.Session != "" && (record.Event.Session == nil || !containsFold(record.Event.Session.ID, query.Session)) {
			return nil
		}
		if query.Harness != "" && !strings.EqualFold(asymptoteobserve.EventHarness(&record.Event), asymptoteobserve.NormalizeHarnessName(query.Harness)) {
			return nil
		}
		records = append(records, record)
		return nil
	})
	if err != nil {
		return EventResult{}, nil, err
	}
	filters, freeText := query, query.Q
	filters.Q = ""
	eachPhase(records, func(record EventRecord, reports []int) {
		if !matchesQuery(record, filters) || (freeText != "" && !phaseMatchesFreeText(record, records, reports, freeText)) {
			return
		}
		result.TotalMatched++
		if query.NoLimit {
			result.Events = append(result.Events, record)
		} else {
			result.Events = insertEventRecord(result.Events, record, limit)
		}
	})
	sortNewestFirst(result.Events)
	result.Returned = len(result.Events)
	result.Truncated = result.TotalMatched > len(result.Events)
	return result, records, nil
}

// eachPhase projects records, reports in the order they were written, into phases
// (asymptoteobserve.ProjectPhases) and gives fn each phase as ReadEvents lists it (phaseRecord),
// with the positions of its reports among records.
func eachPhase(records []EventRecord, fn func(phase EventRecord, reports []int)) {
	events := make([]schema.Event, len(records))
	for i := range records {
		events[i] = records[i].Event
	}
	for _, view := range asymptoteobserve.ProjectPhases(events) {
		ids := make([]string, len(view.Indexes))
		for k, i := range view.Indexes {
			ids[k] = records[i].ID
		}
		fn(phaseRecord(records[view.Indexes[0]], view, ids), view.Indexes)
	}
}

// phaseRecord is a phase as ReadEvents lists it: head, the record of its first report, with its
// event merged from every report (view) and Phase naming each report under its record ID (ids;
// one the reader does not know is empty). The history store builds its phases with it too.
func phaseRecord(head EventRecord, view asymptoteobserve.PhaseView, ids []string) EventRecord {
	head.Event = view.Event
	head.Parsed, _ = asymptoteobserve.ParseTimestamp(view.Event.Timestamp)
	head.WazuhLevel = wazuh.Level(view.Event.Event.Action, view.Outcome == asymptoteobserve.OutcomeFailed)
	phase := &RecordPhase{ActionID: view.ActionID, Kind: view.Kind, CallKey: view.CallKey, Outcome: view.Outcome, Reports: make([]PhaseReport, len(view.Reports))}
	for k, report := range view.Reports {
		phase.Reports[k].ReportRef = asymptoteobserve.RefOf(report)
		if k < len(ids) {
			phase.Reports[k].ID = ids[k]
		}
	}
	head.Phase = phase
	return head
}

// phaseMatchesFreeText reports whether q matches the merged record or any one report of its phase.
func phaseMatchesFreeText(merged EventRecord, records []EventRecord, reports []int, q string) bool {
	if matchesFreeText(merged, q) {
		return true
	}
	for _, i := range reports {
		if matchesFreeText(records[i], q) {
			return true
		}
	}
	return false
}

// FindPhase returns the phase a report belongs to, by the report's record ID (line-12,
// archive-1-line-4) or the event.id of any of its reports. It reads the log as ReadEvents does,
// within the session of the report a record ID names.
func FindPhase(path, id string) (EventRecord, bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return EventRecord{}, false, nil
	}
	query := EventQuery{NoLimit: true}
	if report, ok, err := FindEvent(path, id); err != nil {
		return EventRecord{}, false, err
	} else if ok && report.Event.Session != nil && report.Event.Session.ID != "" {
		query.Session = report.Event.Session.ID
	}
	result, err := ReadEvents(path, query)
	if err != nil {
		return EventRecord{}, false, err
	}
	for _, record := range result.Events {
		for _, report := range record.Phase.Reports {
			if report.ID == id || report.EventID == id {
				return record, true, nil
			}
		}
	}
	return EventRecord{}, false, nil
}
