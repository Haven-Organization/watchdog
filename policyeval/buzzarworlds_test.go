package policyeval

import (
	"encoding/json"
	"slices"
	"testing"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/meowlnir/bot"
)

func stateEvent(t *testing.T, evtType event.Type, key string, sender id.UserID, content string) *event.Event {
	t.Helper()
	evt := &event.Event{Type: evtType, StateKey: &key, Sender: sender}
	if err := json.Unmarshal([]byte(content), &evt.Content); err != nil {
		t.Fatal(err)
	}
	_ = evt.Content.ParseRaw(evtType)
	return evt
}

func stateMap(evts ...*event.Event) map[event.Type]map[string]*event.Event {
	state := make(map[event.Type]map[string]*event.Event)
	for _, evt := range evts {
		if state[evt.Type] == nil {
			state[evt.Type] = make(map[string]*event.Event)
		}
		state[evt.Type][*evt.StateKey] = evt
	}
	return state
}

func testBuzzarEvaluator() *PolicyEvaluator {
	return &PolicyEvaluator{Bot: &bot.Bot{Client: &mautrix.Client{UserID: "@watchdog:two.example"}}}
}

func TestBuzzarCopyKeyMatchesBuzzarBot(t *testing.T) {
	// Reference values computed with the Buzzar bot's own algorithm (Node crypto, base64url).
	cases := []struct {
		list, kind, entity, want string
	}{
		{"#list:example.org", "user", "@spam:bad.example", "copy:wGTO_TdtLTV_Hmh_hfoNni_Flqkx-TcL"},
		{"!abc:example.org", "server", "*.bad.example", "copy:GbgL86W3LmHY18ivJ7JxSM4ZDiJhoj6p"},
	}
	for _, c := range cases {
		got := buzzarCopyKey(c.list, &buzzarRule{Kind: c.kind, Entity: c.entity})
		if got != c.want {
			t.Errorf("copy key for %s %s %s = %s, want %s", c.list, c.kind, c.entity, got, c.want)
		}
	}
}

func TestBuzzarParsePolicyRooms(t *testing.T) {
	var content map[string]any
	_ = json.Unmarshal([]byte(`{"policy_rooms": [
		"#a:example.org", "!b:example.org", "!v12roomid", "#a:example.org", "not a room", 5, "#nocolon", "@user:example.org"
	]}`), &content)
	got := buzzarParsePolicyRooms(content)
	want := []string{"#a:example.org", "!b:example.org", "!v12roomid"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	var many []any
	for i := 0; i < 30; i++ {
		many = append(many, "#list"+string(rune('a'+i))+":example.org")
	}
	if n := len(buzzarParsePolicyRooms(map[string]any{"policy_rooms": many})); n != buzzarMaxPolicyRooms {
		t.Errorf("expected at most %d lists, got %d", buzzarMaxPolicyRooms, n)
	}
	if got := buzzarParsePolicyRooms(nil); len(got) != 0 {
		t.Errorf("expected nothing from missing content, got %v", got)
	}
}

func TestBuzzarParseRules(t *testing.T) {
	state := stateMap(
		stateEvent(t, event.StatePolicyUser, "rule:1", "", `{"entity": "@spam:bad.example", "recommendation": "m.ban", "reason": "spam"}`),
		stateEvent(t, event.StateUnstablePolicyUser, "rule:2", "", `{"entity": "@old:bad.example", "recommendation": "org.matrix.mjolnir.ban"}`),
		stateEvent(t, event.StatePolicyUser, "rule:3", "", `{"entity": "@muted:bad.example", "recommendation": "m.mute"}`),
		stateEvent(t, event.StatePolicyUser, "rule:4", "", `{}`),
		stateEvent(t, event.StatePolicyServer, "rule:5", "", `{"entity": "*.bad.example", "recommendation": "m.ban"}`),
	)
	rules := buzzarParseRules(state)
	var got []string
	for _, rule := range rules {
		got = append(got, rule.Kind+" "+rule.Entity)
	}
	want := []string{"user @spam:bad.example", "user @old:bad.example", "server *.bad.example"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if rules[0].Reason != "spam" {
		t.Errorf("reason = %q", rules[0].Reason)
	}
}

func TestBuzzarRuleHoldsBack(t *testing.T) {
	rules := buzzarParseRules(stateMap(
		stateEvent(t, event.StatePolicyUser, "a", "", `{"entity": "@spam*:bad.example", "recommendation": "m.ban"}`),
		stateEvent(t, event.StatePolicyServer, "b", "", `{"entity": "*.bad.example", "recommendation": "m.ban"}`),
	))
	user, server := rules[0], rules[1]
	if !user.holdsBack("@spammer:bad.example") || user.holdsBack("@friend:bad.example") {
		t.Error("user glob matched wrongly")
	}
	if !server.holdsBack("@anyone:sub.bad.example") || server.holdsBack("@anyone:bad.example") {
		t.Error("server glob matched wrongly")
	}
}

func TestBuzzarProtectedUsers(t *testing.T) {
	pe := testBuzzarEvaluator()
	state := stateMap(
		stateEvent(t, event.StateCreate, "", "@creator:one.example",
			`{"room_version": "12", "additional_creators": ["@cocreator:one.example"]}`),
		stateEvent(t, event.StatePowerLevels, "", "@creator:one.example",
			`{"users_default": 0, "users": {"@mod:remote.example": 50, "@plain:remote.example": 0, "@watchdog:two.example": 100}}`),
	)
	got := pe.buzzarProtectedUsers(state)
	for _, userID := range []id.UserID{"@watchdog:two.example", "@creator:one.example", "@cocreator:one.example", "@mod:remote.example"} {
		if !slices.Contains(got, userID) {
			t.Errorf("%s should be protected", userID)
		}
	}
	if slices.Contains(got, "@plain:remote.example") {
		t.Error("a user at users_default must not be protected")
	}
}

func TestBuzzarCanSend(t *testing.T) {
	pe := testBuzzarEvaluator()
	state := stateMap(stateEvent(t, event.StatePowerLevels, "", "",
		`{"state_default": 50, "events": {"m.policy.rule.server": 100}, "users": {"@watchdog:two.example": 50}}`))
	if !pe.buzzarCanSend(state, event.StatePolicyUser) {
		t.Error("moderator should be able to send user rules at state_default")
	}
	if pe.buzzarCanSend(state, event.StatePolicyUser, event.StatePolicyServer) {
		t.Error("server rules need 100 here")
	}
	if pe.buzzarCanSend(stateMap(), event.StatePolicyUser) {
		t.Error("no power levels means no permission")
	}
}

func TestBuzzarSameContent(t *testing.T) {
	var a map[string]any
	_ = json.Unmarshal([]byte(`{"reason": "x", "entity": "@a:b", "recommendation": "m.ban"}`), &a)
	b := map[string]any{"entity": "@a:b", "recommendation": "m.ban", "reason": "x"}
	if !buzzarSameContent(a, b) {
		t.Error("key order must not matter")
	}
	b["reason"] = "y"
	if buzzarSameContent(a, b) {
		t.Error("different content compared equal")
	}
}
