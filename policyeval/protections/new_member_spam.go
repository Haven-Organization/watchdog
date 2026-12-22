//go:build goexperiment.jsonv2 || go1.27

package protections

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/util/jsontime"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/format"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/meowlnir/policyeval"
)

// NewMemberSpam bans users who post a message matching one of the rules soon after joining the room: the message
// is redacted, the user is banned from every protected room they're in, and their other messages in protected
// rooms are redacted. Each rule is a named list of patterns (case-insensitive regexes); any pattern of any rule
// is enough. Moderators (anyone who can kick) are never checked.
type NewMemberSpam struct {
	// JoinWindow is how long after joining a message counts. Defaults to one hour.
	JoinWindow jsontime.Seconds `json:"join_window,omitzero"`
	// Rules maps a rule name, shown in notices and ban reasons, to its patterns.
	Rules map[string][]string `json:"rules"`
	// Reason is the ban reason; the rule name is appended. Defaults to "spam".
	Reason string `json:"reason,omitempty"`

	compiled []compiledSpamRule
	lock     sync.Mutex
	actioned map[id.UserID]time.Time
}

type compiledSpamRule struct {
	name     string
	patterns []*regexp.Regexp
}

const (
	defaultJoinWindow = time.Hour
	// maxMemberHistory caps how many earlier membership events are followed to find the actual join.
	maxMemberHistory = 10
	// actionedMemory is how long a banned user's further messages are ignored (they're redacted by the ban).
	actionedMemory = 10 * time.Minute
)

// newMemberSpamRedactAll redacts the user's messages in all protected rooms; replaced in tests.
var newMemberSpamRedactAll = func(ctx context.Context, pe *policyeval.PolicyEvaluator, userID id.UserID, reason string) {
	pe.RedactUser(ctx, userID, reason, true)
}

type umNewMemberSpam NewMemberSpam

func (n *NewMemberSpam) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var alias umNewMemberSpam
	if err := json.UnmarshalDecode(dec, &alias); err != nil {
		return err
	}
	*n = NewMemberSpam{JoinWindow: alias.JoinWindow, Rules: alias.Rules, Reason: alias.Reason}
	names := make([]string, 0, len(n.Rules))
	for name := range n.Rules {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		rule := compiledSpamRule{name: name}
		for _, pattern := range n.Rules[name] {
			if !strings.HasPrefix(pattern, "(?i)") {
				pattern = "(?i)" + pattern
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("failed to compile new_member_spam pattern %q in rule %q: %w", pattern, name, err)
			}
			rule.patterns = append(rule.patterns, re)
		}
		if len(rule.patterns) > 0 {
			n.compiled = append(n.compiled, rule)
		}
	}
	return nil
}

func (n *NewMemberSpam) window() time.Duration {
	if n.JoinWindow.Duration > 0 {
		return n.JoinWindow.Duration
	}
	return defaultJoinWindow
}

// messageTexts returns the plain and HTML-converted text of a message, including the new content of edits.
func messageTexts(content *event.MessageEventContent) []string {
	var texts []string
	add := func(c *event.MessageEventContent) {
		if c == nil {
			return
		}
		texts = append(texts, c.Body)
		if c.Format == event.FormatHTML && c.FormattedBody != "" {
			texts = append(texts, format.HTMLToText(c.FormattedBody))
		}
	}
	add(content)
	add(content.NewContent)
	return texts
}

// match returns the name of the first rule that matches the message, or "".
func (n *NewMemberSpam) match(content *event.MessageEventContent) string {
	texts := messageTexts(content)
	for _, rule := range n.compiled {
		for _, pattern := range rule.patterns {
			for _, text := range texts {
				if pattern.MatchString(text) {
					return rule.name
				}
			}
		}
	}
	return ""
}

// joinedAt finds when the user last joined the room, following earlier membership events past profile changes
// (a join replacing a join). ok is false if the user isn't joined or the join can't be found.
func joinedAt(ctx context.Context, cli *mautrix.Client, roomID id.RoomID, userID id.UserID) (ts time.Time, ok bool) {
	evt, err := cli.FullStateEvent(ctx, roomID, event.StateMember, userID.String())
	for range maxMemberHistory {
		if err != nil || evt == nil {
			if err != nil {
				zerolog.Ctx(ctx).Warn().Err(err).Stringer("user_id", userID).Stringer("room_id", roomID).
					Msg("new_member_spam: failed to get membership event")
			}
			return time.Time{}, false
		}
		_ = evt.Content.ParseRaw(event.StateMember)
		if evt.Content.AsMember().Membership != event.MembershipJoin {
			return time.Time{}, false
		}
		prev := evt.Unsigned.PrevContent
		if prev == nil || evt.Unsigned.ReplacesState == "" {
			return time.UnixMilli(evt.Timestamp), true
		}
		_ = prev.ParseRaw(event.StateMember)
		if prev.AsMember().Membership != event.MembershipJoin {
			return time.UnixMilli(evt.Timestamp), true
		}
		evt, err = cli.GetEvent(ctx, roomID, evt.Unsigned.ReplacesState)
	}
	return time.Time{}, false
}

func (n *NewMemberSpam) alreadyActioned(userID id.UserID) bool {
	n.lock.Lock()
	defer n.lock.Unlock()
	now := time.Now()
	for user, at := range n.actioned {
		if now.Sub(at) > actionedMemory {
			delete(n.actioned, user)
		}
	}
	if _, ok := n.actioned[userID]; ok {
		return true
	}
	if n.actioned == nil {
		n.actioned = make(map[id.UserID]time.Time)
	}
	n.actioned[userID] = now
	return false
}

func (n *NewMemberSpam) Execute(ctx context.Context, p policyeval.ProtectionParams) (bool, error) {
	if len(n.compiled) == 0 || p.Evt.Type != event.EventMessage {
		return false, nil
	}
	_ = p.Evt.Content.ParseRaw(event.EventMessage)
	content := p.Evt.Content.AsMessage()
	rule := n.match(content)
	if rule == "" {
		return false, nil
	}
	joined, ok := joinedAt(ctx, p.Eval.Bot.Client, p.Evt.RoomID, p.Evt.Sender)
	sent := time.UnixMilli(p.Evt.Timestamp)
	if !useOrigin(true, sent) {
		sent = time.Now()
	}
	since := sent.Sub(joined)
	log := zerolog.Ctx(ctx).With().
		Str("protection", "new_member_spam").
		Str("rule", rule).
		Stringer("sender", p.Evt.Sender).
		Stringer("room_id", p.Evt.RoomID).
		Stringer("event_id", p.Evt.ID).
		Logger()
	if !ok || since > n.window() {
		log.Debug().Bool("join_found", ok).Dur("since_join", since).Msg("Message matched, but not from a new member")
		return false, nil
	}
	log.Info().Dur("since_join", since).Msg("New member posted a message matching a spam rule")
	if p.Policy || n.alreadyActioned(p.Evt.Sender) {
		return true, nil
	}
	go n.act(context.WithoutCancel(ctx), p, rule, since)
	return true, nil
}

func (n *NewMemberSpam) act(ctx context.Context, p policyeval.ProtectionParams, rule string, since time.Duration) {
	log := zerolog.Ctx(ctx)
	reason := n.Reason
	if reason == "" {
		reason = "spam"
	}
	reason = fmt.Sprintf("%s (%s)", reason, rule)
	rooms := p.Eval.ProtectedRoomsWithMember(p.Evt.Sender)
	if !slices.Contains(rooms, p.Evt.RoomID) {
		rooms = append([]id.RoomID{p.Evt.RoomID}, rooms...)
	}
	if p.Eval.DryRun {
		p.SendNotice(ctx, "%s", fmt.Sprintf("Dry run: would ban %s from %d rooms (%s): posted [a message](%s) in %s %s after joining",
			format.MarkdownMention(p.Evt.Sender), len(rooms), rule, p.Evt.RoomID.EventURI(p.Evt.ID),
			format.MarkdownMentionRoomID("", p.Evt.RoomID), since.Round(time.Second)))
		return
	}
	if _, err := p.Eval.Bot.RedactEvent(ctx, p.Evt.RoomID, p.Evt.ID, mautrix.ReqRedact{Reason: reason}); err != nil {
		log.Err(err).Stringer("event_id", p.Evt.ID).Msg("new_member_spam: failed to redact message")
	}
	var banned int
	var failed []string
	for _, roomID := range rooms {
		_, err := p.Eval.Bot.BanUser(ctx, roomID, &mautrix.ReqBanUser{
			Reason:              reason,
			UserID:              p.Evt.Sender,
			MSC4293RedactEvents: true,
		})
		if err != nil {
			log.Err(err).Stringer("room_id", roomID).Stringer("user_id", p.Evt.Sender).Msg("new_member_spam: failed to ban")
			failed = append(failed, fmt.Sprintf("* Failed to ban in %s: %v", format.MarkdownMentionRoomID("", roomID), err))
		} else {
			banned++
		}
	}
	notice := fmt.Sprintf("Banned ||%s|| from %d/%d rooms for %s: posted a matching message in %s %s after joining",
		format.MarkdownMention(p.Evt.Sender), banned, len(rooms), rule,
		format.MarkdownMentionRoomID("", p.Evt.RoomID), since.Round(time.Second))
	if len(failed) > 0 {
		notice += "\n\n" + strings.Join(failed, "\n")
	}
	p.SendNotice(ctx, "%s", notice)
	newMemberSpamRedactAll(ctx, p.Eval, p.Evt.Sender, reason)
}

func init() {
	policyeval.RegisterProtection[NewMemberSpam]("new_member_spam", false, 10)
}
