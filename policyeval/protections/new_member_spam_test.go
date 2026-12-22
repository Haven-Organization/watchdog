//go:build goexperiment.jsonv2 || go1.27

package protections

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/meowlnir/bot"
	"go.mau.fi/meowlnir/policyeval"
)

const testSpamConfig = `{
	"join_window": 3600,
	"rules": {
		"telegram link": ["\\bt\\.me/", "\\btelegram\\.me/"],
		"selling": ["\\bselling\\s+videos\\b"]
	}
}`

func newTestSpam(t *testing.T) *NewMemberSpam {
	t.Helper()
	var n NewMemberSpam
	if err := json.Unmarshal([]byte(testSpamConfig), &n); err != nil {
		t.Fatal(err)
	}
	return &n
}

func TestNewMemberSpamMatch(t *testing.T) {
	n := newTestSpam(t)
	cases := []struct {
		content event.MessageEventContent
		want    string
	}{
		{event.MessageEventContent{Body: "For contact Telegram : http://T.ME/someone"}, "telegram link"},
		{event.MessageEventContent{Body: "hello", Format: event.FormatHTML, FormattedBody: `<a href="x">telegram.me/x</a>`}, "telegram link"},
		{event.MessageEventContent{Body: "* fixed", NewContent: &event.MessageEventContent{Body: "Selling   videos here"}}, "selling"},
		{event.MessageEventContent{Body: "the meeting is at noon"}, ""},
		{event.MessageEventContent{Body: "visit mt.measurement/ now"}, ""},
	}
	for _, c := range cases {
		if got := n.match(&c.content); got != c.want {
			t.Errorf("match(%q) = %q, want %q", c.content.Body, got, c.want)
		}
	}
	var bad NewMemberSpam
	if err := json.Unmarshal([]byte(`{"rules": {"x": ["("]}}`), &bad); err == nil {
		t.Error("invalid pattern was accepted")
	}
}

// fakeRoomServer serves membership history and records bans, redactions and notices.
type fakeRoomServer struct {
	lock       sync.Mutex
	members    map[string]*event.Event // by "room|user" for current state
	events     map[id.EventID]*event.Event
	bans       []string // "room|user|reason"
	redactions []string
	notices    []string
}

func (f *fakeRoomServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.lock.Lock()
	defer f.lock.Unlock()
	path := r.URL.Path
	parts := strings.Split(path, "/")
	switch {
	case strings.Contains(path, "/state/m.room.member/"):
		room, user := parts[5], parts[8]
		if evt, ok := f.members[room+"|"+user]; ok {
			_ = json.MarshalWrite(w, evt)
			return
		}
	case strings.Contains(path, "/event/"):
		if evt, ok := f.events[id.EventID(parts[7])]; ok {
			_ = json.MarshalWrite(w, evt)
			return
		}
	case strings.HasSuffix(path, "/ban"):
		var req mautrix.ReqBanUser
		_ = json.UnmarshalRead(r.Body, &req)
		f.bans = append(f.bans, fmt.Sprintf("%s|%s|%s", parts[5], req.UserID, req.Reason))
		_, _ = w.Write([]byte(`{}`))
		return
	case strings.Contains(path, "/redact/"):
		f.redactions = append(f.redactions, parts[7])
		_, _ = w.Write([]byte(`{"event_id": "$redaction"}`))
		return
	case strings.Contains(path, "/send/m.room.message/"):
		var content map[string]any
		_ = json.UnmarshalRead(r.Body, &content)
		f.notices = append(f.notices, fmt.Sprint(content["body"]))
		_, _ = w.Write([]byte(`{"event_id": "$notice"}`))
		return
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"errcode": "M_NOT_FOUND", "error": "not found"}`))
}

func memberEvent(eventID id.EventID, user id.UserID, membership event.Membership, ts time.Time, prev *event.Event) *event.Event {
	evt := &event.Event{
		ID:        eventID,
		Type:      event.StateMember,
		Sender:    user,
		StateKey:  new(user.String()),
		Timestamp: ts.UnixMilli(),
		Content:   event.Content{Raw: map[string]any{"membership": string(membership)}},
	}
	if prev != nil {
		evt.Unsigned.ReplacesState = prev.ID
		evt.Unsigned.PrevContent = &event.Content{Raw: prev.Content.Raw}
	}
	return evt
}

func TestNewMemberSpamExecute(t *testing.T) {
	const room = id.RoomID("!world:two.example")
	newUser, oldUser, renamed := id.UserID("@new:spam.example"), id.UserID("@old:two.example"), id.UserID("@renamed:two.example")
	now := time.Now()
	oldJoin := memberEvent("$oldjoin", renamed, event.MembershipJoin, now.Add(-48*time.Hour), nil)
	fake := &fakeRoomServer{
		members: map[string]*event.Event{
			string(room) + "|" + string(newUser): memberEvent("$newjoin", newUser, event.MembershipJoin, now.Add(-7*time.Minute), nil),
			string(room) + "|" + string(oldUser): memberEvent("$oldmember", oldUser, event.MembershipJoin, now.Add(-48*time.Hour), nil),
			// A display name change a minute ago doesn't make a two-day-old member new.
			string(room) + "|" + string(renamed): memberEvent("$rename", renamed, event.MembershipJoin, now.Add(-time.Minute), oldJoin),
		},
		events: map[id.EventID]*event.Event{"$oldjoin": oldJoin},
	}
	server := httptest.NewServer(fake)
	defer server.Close()
	client, _ := mautrix.NewClient(server.URL, "@watchdog:two.example", "token")
	client.DefaultHTTPRetries = 0
	pe := &policyeval.PolicyEvaluator{
		Bot:            &bot.Bot{Client: client, Log: zerolog.Nop()},
		ManagementRoom: "!management:two.example",
	}
	var redactAllFor []id.UserID
	var redactAllLock sync.Mutex
	newMemberSpamRedactAll = func(ctx context.Context, pe *policyeval.PolicyEvaluator, userID id.UserID, reason string) {
		redactAllLock.Lock()
		redactAllFor = append(redactAllFor, userID)
		redactAllLock.Unlock()
	}
	n := newTestSpam(t)
	ctx := context.Background()
	msg := func(eventID id.EventID, sender id.UserID, body string) policyeval.ProtectionParams {
		return policyeval.ProtectionParams{Eval: pe, Evt: &event.Event{
			ID: eventID, RoomID: room, Sender: sender, Type: event.EventMessage, Timestamp: now.UnixMilli(),
			Content: event.Content{Parsed: &event.MessageEventContent{MsgType: event.MsgText, Body: body}},
		}}
	}

	for _, c := range []struct {
		p    policyeval.ProtectionParams
		want bool
	}{
		{msg("$1", oldUser, "my telegram is t.me/old"), false},
		{msg("$2", renamed, "join t.me/renamed"), false},
		{msg("$3", newUser, "hello everyone"), false},
		{msg("$4", newUser, "For contact Telegram : http://t.me/spam"), true},
		{msg("$5", newUser, "again t.me/spam"), true},
	} {
		hit, err := n.Execute(ctx, c.p)
		if err != nil || hit != c.want {
			t.Errorf("%s from %s: hit=%v err=%v, want hit=%v", c.p.Evt.ID, c.p.Evt.Sender, hit, err, c.want)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		redactAllLock.Lock()
		done := len(redactAllFor) > 0
		redactAllLock.Unlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	fake.lock.Lock()
	defer fake.lock.Unlock()
	wantBan := string(room) + "|" + string(newUser) + "|spam (telegram link)"
	if len(fake.bans) != 1 || fake.bans[0] != wantBan {
		t.Errorf("bans = %v, want exactly [%s] (the second message must not ban again)", fake.bans, wantBan)
	}
	if len(fake.redactions) != 1 || fake.redactions[0] != "$4" {
		t.Errorf("redactions = %v, want [$4]", fake.redactions)
	}
	if len(redactAllFor) != 1 || redactAllFor[0] != newUser {
		t.Errorf("cleanup ran for %v, want [%s]", redactAllFor, newUser)
	}
	if len(fake.notices) != 1 || !strings.Contains(fake.notices[0], "telegram link") {
		t.Errorf("notices = %q, want one naming the rule", fake.notices)
	}
}
