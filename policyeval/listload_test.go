package policyeval

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/meowlnir/bot"
	"go.mau.fi/meowlnir/config"
	"go.mau.fi/meowlnir/policylist"
)

const slowListState = `[
	{"type": "m.room.create", "state_key": "", "sender": "@owner:list.example", "event_id": "$create",
	 "room_id": "!list:list.example", "origin_server_ts": 1, "content": {"room_version": "11"}},
	{"type": "m.policy.rule.server", "state_key": "rule:1", "sender": "@owner:list.example", "event_id": "$rule",
	 "room_id": "!list:list.example", "origin_server_ts": 2,
	 "content": {"entity": "spam.example", "recommendation": "m.ban", "reason": "open registration"}}
]`

// fakeSlowHomeserver holds requests for the list's state until ready is closed, like a homeserver still
// fetching the full state of a room it just joined.
func fakeSlowHomeserver(t *testing.T, ready <-chan struct{}) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var notices atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/state"):
			select {
			case <-ready:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(slowListState))
			case <-r.Context().Done():
			}
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/send/m.room.message/"):
			notices.Add(1)
			_, _ = w.Write([]byte(`{"event_id": "$notice"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, &notices
}

func slowListEvaluator(t *testing.T, serverURL string, listID id.RoomID) *PolicyEvaluator {
	t.Helper()
	client, err := mautrix.NewClient(serverURL, "@watchdog:two.example", "token")
	if err != nil {
		t.Fatal(err)
	}
	client.DefaultHTTPRetries = 0
	return &PolicyEvaluator{
		Bot:                  &bot.Bot{Client: client, Log: zerolog.Nop()},
		Store:                policylist.NewStore(),
		ManagementRoom:       "!management:two.example",
		watchedListsMap:      map[id.RoomID]*config.WatchedPolicyList{listID: {RoomID: listID, Name: "Slow list"}},
		watchedListsForACLs:  []id.RoomID{listID},
		protectedRooms:       make(map[id.RoomID]*protectedRoomMeta),
		protectedRoomMembers: make(map[id.UserID][]id.RoomID),
	}
}

func shortListTimeouts(t *testing.T) {
	t.Helper()
	oldLoad, oldFirst, oldAttempt := ListLoadTimeout, listRetryFirstDelay, listRetryAttemptTimeout
	ListLoadTimeout, listRetryFirstDelay, listRetryAttemptTimeout = 200*time.Millisecond, 50*time.Millisecond, 5*time.Second
	t.Cleanup(func() {
		ListLoadTimeout, listRetryFirstDelay, listRetryAttemptTimeout = oldLoad, oldFirst, oldAttempt
	})
}

func TestSlowListLoadsInBackground(t *testing.T) {
	shortListTimeouts(t)
	ready := make(chan struct{})
	server, notices := fakeSlowHomeserver(t, ready)
	listID := id.RoomID("!list:list.example")
	pe := slowListEvaluator(t, server.URL, listID)

	start := time.Now()
	if pe.loadListState(context.Background(), listID, "Slow list") {
		t.Fatal("a list whose state isn't ready must not count as loaded")
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("loading a slow list held things up for %s", waited)
	}
	if pe.Store.Contains(listID) {
		t.Fatal("list must not be in the store yet")
	}

	close(ready)
	deadline := time.Now().Add(5 * time.Second)
	for !pe.Store.Contains(listID) {
		if time.Now().After(deadline) {
			t.Fatal("list was never loaded in the background")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if match := pe.Store.MatchServer([]id.RoomID{listID}, "spam.example"); match == nil {
		t.Error("the loaded list's server ban should match")
	}
	acl, _ := pe.CompileACL()
	if len(acl.Deny) != 1 || acl.Deny[0] != "spam.example" {
		t.Errorf("ACL deny = %v, want [spam.example]", acl.Deny)
	}
	// One notice that it's loading, one that it loaded.
	deadline = time.Now().Add(2 * time.Second)
	for notices.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := notices.Load(); n != 2 {
		t.Errorf("sent %d management room notices, want 2", n)
	}
}

func TestBackgroundLoadStopsWhenUnsubscribed(t *testing.T) {
	shortListTimeouts(t)
	ready := make(chan struct{})
	server, _ := fakeSlowHomeserver(t, ready)
	listID := id.RoomID("!list:list.example")
	pe := slowListEvaluator(t, server.URL, listID)

	pe.loadListState(context.Background(), listID, "Slow list")
	pe.watchedListsLock.Lock()
	pe.watchedListsMap = map[id.RoomID]*config.WatchedPolicyList{}
	pe.watchedListsLock.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, running := listRetries.Load(listRetryKey{pe, listID}); !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background load kept running after the list was unsubscribed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(ready)
	if pe.Store.Contains(listID) {
		t.Error("an unsubscribed list must not be loaded")
	}
}

func TestFastListLoadsDirectly(t *testing.T) {
	shortListTimeouts(t)
	ready := make(chan struct{})
	close(ready)
	server, notices := fakeSlowHomeserver(t, ready)
	listID := id.RoomID("!list:list.example")
	pe := slowListEvaluator(t, server.URL, listID)

	if !pe.loadListState(context.Background(), listID, "Slow list") {
		t.Fatal("a list that answers quickly should load directly")
	}
	if !pe.Store.Contains(listID) {
		t.Error("list should be in the store")
	}
	if n := notices.Load(); n != 0 {
		t.Errorf("sent %d notices for a list that loaded normally", n)
	}
}
