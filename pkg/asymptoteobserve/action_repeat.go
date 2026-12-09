package asymptoteobserve

import "strings"

// repeatFilter is how a PhaseProjector tells which reports repeat one it has already placed:
// another capture path's report of the same prompt, or of the same phase of the same tool call --
// the hook's, the export's and the transcript's prompt.submitted of one prompt, or the hook's and
// the transcript's command.executed of one Bash call. A repeat joins the phase its first report
// started; every other report starts one.
//
// Writers append every report, so the action layer can merge what each path saw (Project). A
// reader that shows one line per phase reads the log's phases (ProjectPhases), or places its
// lines in append order (PhaseProjector) and lists the ones that start a phase: the first
// written.
//
// A line is compared by its repeat key: the action it reports (as ActionGrouper names it), its
// event.action, its session.id, its file.path, and, for an action that names either phase of a
// call, whether it carries the result (reportsResult) -- one key per prompt, per phase of an
// approval, and per phase and per file a call touched. It repeats when a line from another capture
// path had its key first. A second line from the same path is a report of its own (a runtime's
// next call under a reused id is told apart by its uid or by the grouper; a prompt or call its
// runtime names no action for has no key, and neither does an approval under a reused call id that
// no uid names, which the grouper cannot tell apart). The packs that forward the log off-device
// compare the same fields of the stamped action.id (report-once.toml in the CLI's siempack), and
// differ only where they cannot follow a log in order: they fold a path's own second line, and
// leave every tool call and approval line of a runtime whose call ids are reused that no uid
// names, which writers do not stamp.
type repeatFilter struct {
	grouper *ActionGrouper
	// state holds, per repeat key, the capture path that reported it first.
	state PhaseState
}

// newRepeatFilter is a filter that remembers what it was given in state, shared with its grouper.
func newRepeatFilter(state PhaseState) *repeatFilter {
	return &repeatFilter{grouper: newActionGrouper(state), state: state}
}

// check is the repeat key event is compared under ("" for a line the filter does not compare), the
// action the line reports (ActionGrouper), and whether it repeats a report already given: a repeat
// and the report it repeats share the key. Give it every line of the log, oldest first.
func (f *repeatFilter) check(event Event) (key string, name actionName, repeat bool) {
	if _, compared := repeatScope(event); !compared {
		return "", actionName{}, false
	}
	name = f.grouper.named(event)
	if name.kind != ActionKindToolCall && name.kind != ActionKindPrompt && name.kind != ActionKindApproval {
		return "", actionName{}, false
	}
	var session, path string
	if event.Session != nil {
		session = jsonFieldString(event.Session.ID)
	}
	if event.File != nil {
		path = jsonFieldString(event.File.Path)
	}
	key = name.id + "\x00" + strings.ToLower(jsonFieldString(event.Event.Action)) + "\x00" + session + "\x00" + path
	if reportsResult(toolReportOf(event)) {
		key += "\x00result"
	}
	method := event.Harness.CollectionMethod
	first, seen := f.state.RepeatFirst(key)
	if !seen {
		f.state.SetRepeatFirst(key, method)
	}
	return key, name, seen && first != method
}

// repeatScope is the partition a repeatFilter compares event's line within, and false for a line it
// never compares: one that reports neither a prompt nor a phase of a tool call or an approval,
// names no id for it, or is an approval under a call id its runtime reuses that no uid names
// (callNeedsOccurrence). The filter compares a line only with lines of the same prompt id or the same
// call id -- every action a key names is named by one.
func repeatScope(event Event) (string, bool) {
	if strings.EqualFold(jsonFieldString(event.Event.Action), "prompt.submitted") {
		if event.Prompt == nil {
			return "", false
		}
		id := jsonFieldString(event.Prompt.ID)
		return "prompt\x00" + id, id != ""
	}
	phase, ok := phaseOf(event.Event.Action)
	if !ok {
		return "", false
	}
	if phase.kind == ActionKindApproval && callNeedsOccurrence(&event) {
		return "", false
	}
	id := jsonFieldString(ToolCallID(&event))
	return id, id != ""
}

// reportsResult reports a line whose event.action names either phase of a call (dualPhase) that
// carries what only a finished call has. Every other action names one phase by itself, so it
// splits no key: paths differ in which of a result's parts they carry (a diff, an exit code), not
// in its phase.
func reportsResult(r toolReport) bool {
	return r.dualPhase() && r.evidence()
}
