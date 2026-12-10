package policyeval

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/meowlnir/bot"
	"go.mau.fi/meowlnir/policylist"
)

const readerListID = id.RoomID("!list:list.example")

func ruleJSON(eventID, stateKey, entity string) string {
	return `{"type": "m.policy.rule.server", "state_key": "` + stateKey + `", "sender": "@owner:list.example",
		"event_id": "` + eventID + `", "origin_server_ts": 2,
		"content": {"entity": "` + entity + `", "recommendation": "m.ban"}}`
}

// fakeReaderHomeserver serves a list room that the reader account has to join first, with state that the
// test can change.
type fakeReaderHomeserver struct {
	*httptest.Server
	joined atomic.Bool
	joins  atomic.Int32
	lock   sync.Mutex
	rules  []string
}

func newFakeReaderHomeserver(t *testing.T, rules ...string) *fakeReaderHomeserver {
	t.Helper()
	hs := &fakeReaderHomeserver{rules: rules}
	hs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/directory/room/"):
			_, _ = w.Write([]byte(`{"room_id": "` + readerListID.String() + `", "servers": ["list.example"]}`))
		case strings.Contains(r.URL.Path, "/join/"):
			hs.joins.Add(1)
			hs.joined.Store(true)
			_, _ = w.Write([]byte(`{"room_id": "` + readerListID.String() + `"}`))
		case strings.HasSuffix(r.URL.Path, "/state"):
			if !hs.joined.Load() {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"errcode": "M_FORBIDDEN", "error": "not in room"}`))
				return
			}
			hs.lock.Lock()
			body := "[" + strings.Join(hs.rules, ",") + "]"
			hs.lock.Unlock()
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(hs.Close)
	return hs
}

func (hs *fakeReaderHomeserver) setRules(rules ...string) {
	hs.lock.Lock()
	hs.rules = rules
	hs.lock.Unlock()
}

func newTestListReader(t *testing.T, hsURL string, entries ...string) *ListReader {
	t.Helper()
	client, err := mautrix.NewClient(hsURL, "@reader:other.example", "token")
	if err != nil {
		t.Fatal(err)
	}
	client.DefaultHTTPRetries = 0
	lr := &ListReader{Client: client, PollInterval: 50 * time.Millisecond, Entries: entries}
	old := ListReaders
	ListReaders = []*ListReader{lr}
	t.Cleanup(func() { ListReaders = old })
	return lr
}

func TestListReaderJoinsAndReads(t *testing.T) {
	hs := newFakeReaderHomeserver(t, ruleJSON("$a", "rule:a", "spam.example"))
	lr := newTestListReader(t, hs.URL, "#list:list.example")
	ctx := context.Background()
	if pending := lr.Resolve(ctx); pending != 0 {
		t.Fatalf("%d entries left unresolved", pending)
	}
	if listReaderFor(readerListID) != lr {
		t.Fatal("the resolved list should be read through the reader")
	}
	if listReaderFor("!other:list.example") != nil {
		t.Fatal("other rooms must not use the reader")
	}

	// The bot's client points nowhere: the list must be read through the reader.
	botClient, _ := mautrix.NewClient("http://127.0.0.1:1", "@watchdog:two.example", "token")
	pe := &PolicyEvaluator{Bot: &bot.Bot{Client: botClient, Log: zerolog.Nop()}, Store: policylist.NewStore()}
	if !pe.loadListState(ctx, readerListID, "List") {
		t.Fatal("list should load through the reader")
	}
	if hs.joins.Load() != 1 {
		t.Errorf("reader joined %d times, want 1", hs.joins.Load())
	}
	if pe.Store.MatchServer([]id.RoomID{readerListID}, "spam.example") == nil {
		t.Error("server ban from the list should match")
	}
}

func TestChangedPolicies(t *testing.T) {
	parse := func(rules ...string) map[policyStateKey]*event.Event {
		var evts []*event.Event
		if err := json.Unmarshal([]byte("["+strings.Join(rules, ",")+"]"), &evts); err != nil {
			t.Fatal(err)
		}
		state := make(map[event.Type]map[string]*event.Event)
		for _, evt := range evts {
			evt.Type.Class = event.StateEventType
			if state[evt.Type] == nil {
				state[evt.Type] = make(map[string]*event.Event)
			}
			state[evt.Type][*evt.StateKey] = evt
		}
		return policySnapshot(state)
	}
	old := parse(ruleJSON("$a", "rule:a", "a.example"), ruleJSON("$b", "rule:b", "b.example"), ruleJSON("$c", "rule:c", "c.example"))
	current := parse(ruleJSON("$a", "rule:a", "a.example"), ruleJSON("$b2", "rule:b", "b2.example"), ruleJSON("$d", "rule:d", "d.example"))
	changes := changedPolicies(readerListID, old, current)
	got := map[string]string{}
	for _, evt := range changes {
		got[*evt.StateKey] = evt.ID.String()
	}
	if len(changes) != 3 || got["rule:b"] != "$b2" || got["rule:d"] != "$d" || got["rule:c"] == "" {
		t.Errorf("unexpected changes: %v", got)
	}
	for _, evt := range changes {
		if *evt.StateKey == "rule:c" {
			if content, ok := evt.Content.Parsed.(*event.ModPolicyContent); !ok || content.Entity != "" {
				t.Error("a disappeared policy must be passed on as an empty (removed) policy")
			}
		}
	}
}

func TestListReaderPollsChanges(t *testing.T) {
	hs := newFakeReaderHomeserver(t, ruleJSON("$a", "rule:a", "a.example"))
	hs.joined.Store(true)
	lr := newTestListReader(t, hs.URL, readerListID.String())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lr.Resolve(ctx)
	store := policylist.NewStore()
	state, err := lr.Fetch(ctx, readerListID)
	if err != nil {
		t.Fatal(err)
	}
	store.Add(readerListID, state)

	handled := make(chan *event.Event, 10)
	go lr.Run(ctx, func(_ context.Context, evt *event.Event) {
		store.Update(evt)
		handled <- evt
	})
	hs.setRules(ruleJSON("$a2", "rule:a", ""), ruleJSON("$b", "rule:b", "b.example"))
	seen := map[string]bool{}
	timeout := time.After(3 * time.Second)
	for len(seen) < 2 {
		select {
		case evt := <-handled:
			seen[evt.ID.String()] = true
		case <-timeout:
			t.Fatalf("only saw %v", seen)
		}
	}
	if store.MatchServer([]id.RoomID{readerListID}, "a.example") != nil {
		t.Error("lifted ban should no longer match")
	}
	if store.MatchServer([]id.RoomID{readerListID}, "b.example") == nil {
		t.Error("new ban should match")
	}
}
