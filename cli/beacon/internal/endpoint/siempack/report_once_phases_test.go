package siempack_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The forwarder packs run in Vector and in Sentinel's KQL and cannot read the action layer's table,
// so the actions they list as naming either phase of a call are pinned to it: a spelling the table
// gives either phase and a pack does not would be compared as an invocation whatever it carried,
// and a finished call's report folded with its invocation.
func TestPacksListEveryActionThatNamesEitherPhase(t *testing.T) {
	for _, tc := range []struct{ path, open, close string }{
		{"report-once.toml", "either_phase = includes([", "]"},
		{"../sentinel/pack/queries.kql", `| extend Result = trim(@"\s+", Phase) in (`, ")"},
	} {
		data, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		start := strings.Index(text, tc.open)
		if start < 0 {
			t.Fatalf("%s holds no %q list", tc.path, tc.open)
		}
		list := text[start+len(tc.open):]
		list = list[:strings.Index(list, tc.close)]
		var got []string
		for _, field := range strings.Split(list, ",") {
			if action := strings.Trim(strings.TrimSpace(field), `"`); action != "" {
				got = append(got, action)
			}
		}
		slices.Sort(got)
		if want := asymptoteobserve.ToolDualPhaseActions(); !slices.Equal(got, want) {
			t.Errorf("%s either-phase actions = %v, want the action layer's %v", tc.path, got, want)
		}
	}
}
