package policyeval

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/meowlnir/bot"
	"go.mau.fi/meowlnir/config"
	"go.mau.fi/meowlnir/policylist"
)

func TestACLNotSentWhileListUnloaded(t *testing.T) {
	var aclSends, notices atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/state/m.room.server_acl"):
			aclSends.Add(1)
		case strings.Contains(r.URL.Path, "/send/m.room.message/"):
			notices.Add(1)
		}
		_, _ = w.Write([]byte(`{"event_id": "$x"}`))
	}))
	defer server.Close()
	client, _ := mautrix.NewClient(server.URL, "@watchdog:two.example", "token")
	client.DefaultHTTPRetries = 0
	listID := id.RoomID("!list:list.example")
	pe := &PolicyEvaluator{
		Bot:                 &bot.Bot{Client: client, Log: zerolog.Nop()},
		Store:               policylist.NewStore(),
		ManagementRoom:      "!management:two.example",
		watchedListsMap:     map[id.RoomID]*config.WatchedPolicyList{listID: {RoomID: listID, Name: "Big list"}},
		watchedListsForACLs: []id.RoomID{listID},
		protectedRooms: map[id.RoomID]*protectedRoomMeta{
			"!world:two.example": {ApplyACL: true, ACL: &event.ServerACLEventContent{Allow: []string{"*"}, Deny: []string{"spam.example"}}},
		},
	}
	defer aclHeldBack.Delete(pe)
	ctx := context.Background()

	pe.UpdateACL(ctx)
	pe.UpdateACL(ctx)
	if n := aclSends.Load(); n != 0 {
		t.Fatalf("sent %d ACLs while the list wasn't loaded; the existing bans would be wiped", n)
	}
	if n := notices.Load(); n != 1 {
		t.Errorf("sent %d notices, want exactly 1 for the same missing list", n)
	}

	// Once the list loads, ACLs are updated again.
	pe.Store.Add(listID, map[event.Type]map[string]*event.Event{})
	pe.UpdateACL(ctx)
	if n := aclSends.Load(); n != 1 {
		t.Errorf("sent %d ACLs after the list loaded, want 1", n)
	}
}
