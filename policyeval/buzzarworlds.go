package policyeval

// Buzzar world support: each Buzzar world room names the ban lists it follows, and every visitor's Buzzar client
// holds back anyone banned by a rule in the world room itself or in a followed list the visitor can read. Most big
// lists can only be read by joining them, so for those this copies the relevant bans into the world room:
//
//   - every server ban;
//   - a user ban once someone it matches is in the world (joined, invited or knocking), and from then on for as
//     long as the list keeps it. Big lists hold thousands of user bans, and copying them all would make the world
//     room heavy to load for every visitor.
//
// A rule that would hold back the bot, the world's creators or anyone with a raised power level is never copied.
// Copies use their own state keys and are marked with software.haven.copied_from, so bans moderators made by hand
// are never touched. A copy is removed when the list lifts the ban or the world stops following the list, and a
// list that can't be read right now keeps its copies. The bot reports what it did in a state event that Buzzar's
// world settings show.
//
// This matches the formats used by the Buzzar client and its standalone moderation bot.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/util/glob"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

// BuzzarWorlds enables copying bans from the lists a Buzzar world follows into the world room, for protected rooms
// that are Buzzar worlds.
var BuzzarWorlds bool

var (
	StateBuzzarWorld           = event.Type{Type: "org.matrix.msc3815.world", Class: event.StateEventType}
	StateBuzzarWorldModeration = event.Type{Type: "software.haven.world.moderation", Class: event.StateEventType}
	StateBuzzarBotStatus       = event.Type{Type: "software.haven.world.moderation_bot", Class: event.StateEventType}
)

const (
	buzzarCopiedFrom      = "software.haven.copied_from"
	buzzarMaxPolicyRooms  = 20
	buzzarMaxCopies       = 2000
	buzzarSettleDelay     = 2 * time.Second
	buzzarRecheckInterval = 10 * time.Minute
	// Unchanged reports are rewritten this often, so Buzzar can tell the bot is still running.
	buzzarReportRefresh = 6 * time.Hour
)

var (
	buzzarUserRuleTypes = []event.Type{
		event.StatePolicyUser, event.StateLegacyPolicyUser, event.StateUnstablePolicyUser,
	}
	buzzarServerRuleTypes = []event.Type{
		event.StatePolicyServer, event.StateLegacyPolicyServer, event.StateUnstablePolicyServer,
	}
	buzzarRoomIDOrAlias = regexp.MustCompile(`^(?:#[^:\s]+:\S+|![^\s:]+(?::\S+)?)$`)
)

type buzzarRule struct {
	Kind   string // "user" or "server"
	Entity string
	Reason string
	glob   glob.Glob
}

func (r *buzzarRule) holdsBack(userID id.UserID) bool {
	if r.glob == nil {
		return false
	}
	if r.Kind == "user" {
		return r.glob.Match(string(userID))
	}
	return r.glob.Match(userID.Homeserver())
}

type buzzarList struct {
	rules    []*buzzarRule
	readable bool
}

type buzzarWorlds struct {
	lock      sync.Mutex
	started   bool
	pending   map[id.RoomID]*time.Timer
	running   map[id.RoomID]bool
	again     map[id.RoomID]bool
	followers map[id.RoomID]map[id.RoomID]struct{} // list room → worlds following it
}

// buzzarParsePolicyRooms reads a world's followed lists from its software.haven.world.moderation content.
func buzzarParsePolicyRooms(content map[string]any) []string {
	raw, _ := content["policy_rooms"].([]any)
	var rooms []string
	for _, item := range raw {
		entry, ok := item.(string)
		if !ok || len(entry) > 255 || !buzzarRoomIDOrAlias.MatchString(entry) || slices.Contains(rooms, entry) {
			continue
		}
		rooms = append(rooms, entry)
		if len(rooms) == buzzarMaxPolicyRooms {
			break
		}
	}
	return rooms
}

// buzzarParseRules returns the ban rules in a policy room's state. Other recommendations and removed rules are
// skipped.
func buzzarParseRules(state map[event.Type]map[string]*event.Event) []*buzzarRule {
	var rules []*buzzarRule
	add := func(types []event.Type, kind string) {
		for _, evtType := range types {
			for _, key := range slices.Sorted(maps.Keys(state[evtType])) {
				content := state[evtType][key].Content.Raw
				entity, _ := content["entity"].(string)
				recommendation, _ := content["recommendation"].(string)
				if entity == "" || len(entity) > 512 ||
					(recommendation != "m.ban" && recommendation != "org.matrix.mjolnir.ban") {
					continue
				}
				reason, _ := content["reason"].(string)
				if runes := []rune(reason); len(runes) > 500 {
					reason = string(runes[:500])
				}
				rules = append(rules, &buzzarRule{Kind: kind, Entity: entity, Reason: reason, glob: glob.Compile(entity)})
			}
		}
	}
	add(buzzarUserRuleTypes, "user")
	add(buzzarServerRuleTypes, "server")
	return rules
}

// buzzarCopyKey is the state key a copy of a rule uses: stable, short, and never one a moderator's own ban uses.
func buzzarCopyKey(listEntry string, rule *buzzarRule) string {
	hash := sha256.Sum256([]byte(listEntry + "\n" + rule.Kind + "\n" + rule.Entity))
	return "copy:" + base64.RawURLEncoding.EncodeToString(hash[:])[:32]
}

// buzzarSameContent compares event contents as canonical JSON (encoding/json sorts map keys).
func buzzarSameContent(a, b map[string]any) bool {
	aj, errA := json.Marshal(a)
	bj, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(aj) == string(bj)
}

func buzzarIsWorld(state map[event.Type]map[string]*event.Event) bool {
	_, isWorld := state[StateBuzzarWorld][""]
	_, hasModeration := state[StateBuzzarWorldModeration][""]
	return isWorld || hasModeration
}

// buzzarProtectedUsers are never held back by a copied rule: the bot, the world's creators and anyone whose power
// level is above users_default.
func (pe *PolicyEvaluator) buzzarProtectedUsers(state map[event.Type]map[string]*event.Event) []id.UserID {
	users := []id.UserID{pe.Bot.UserID}
	if create, ok := state[event.StateCreate][""]; ok {
		users = append(users, create.Sender)
		users = append(users, create.Content.AsCreate().AdditionalCreators...)
	}
	if plEvt, ok := state[event.StatePowerLevels][""]; ok {
		pls := plEvt.Content.AsPowerLevels()
		for userID, level := range pls.Users {
			if level > pls.UsersDefault {
				users = append(users, userID)
			}
		}
	}
	return users
}

func (pe *PolicyEvaluator) buzzarCanSend(state map[event.Type]map[string]*event.Event, types ...event.Type) bool {
	plEvt, ok := state[event.StatePowerLevels][""]
	if !ok {
		return false
	}
	pls := plEvt.Content.AsPowerLevels()
	level := pls.GetUserLevel(pe.Bot.UserID)
	for _, evtType := range types {
		if level < pls.GetEventLevel(evtType) {
			return false
		}
	}
	return true
}

func (pe *PolicyEvaluator) buzzarContext() context.Context {
	log := pe.Bot.Log.With().Str("component", "buzzar_worlds").Logger()
	return log.WithContext(context.Background())
}

// startBuzzarWorlds checks every protected world now and every buzzarRecheckInterval after.
func (pe *PolicyEvaluator) startBuzzarWorlds() {
	if !BuzzarWorlds {
		return
	}
	bw := &pe.buzzar
	bw.lock.Lock()
	if bw.started {
		bw.lock.Unlock()
		pe.buzzarScheduleAll()
		return
	}
	bw.started = true
	bw.lock.Unlock()
	pe.buzzarScheduleAll()
	go func() {
		ticker := time.NewTicker(buzzarRecheckInterval)
		defer ticker.Stop()
		for range ticker.C {
			pe.buzzarScheduleAll()
		}
	}()
}

func (pe *PolicyEvaluator) buzzarScheduleAll() {
	if !BuzzarWorlds {
		return
	}
	for _, roomID := range pe.GetProtectedRooms() {
		pe.buzzarSchedule(roomID)
	}
}

// buzzarSchedule checks a world shortly, so a burst of changes is handled once.
func (pe *PolicyEvaluator) buzzarSchedule(roomID id.RoomID) {
	if !BuzzarWorlds {
		return
	}
	bw := &pe.buzzar
	bw.lock.Lock()
	defer bw.lock.Unlock()
	if !bw.started {
		// Not loaded yet: the first full check covers it.
		return
	}
	if bw.pending == nil {
		bw.pending = make(map[id.RoomID]*time.Timer)
		bw.running = make(map[id.RoomID]bool)
		bw.again = make(map[id.RoomID]bool)
	}
	if timer, ok := bw.pending[roomID]; ok {
		timer.Stop()
	}
	bw.pending[roomID] = time.AfterFunc(buzzarSettleDelay, func() { pe.buzzarRun(roomID) })
}

func (pe *PolicyEvaluator) buzzarRun(roomID id.RoomID) {
	bw := &pe.buzzar
	bw.lock.Lock()
	delete(bw.pending, roomID)
	if bw.running[roomID] {
		bw.again[roomID] = true
		bw.lock.Unlock()
		return
	}
	bw.running[roomID] = true
	bw.lock.Unlock()

	ctx := pe.buzzarContext()
	if err := pe.buzzarUpdateWorld(ctx, roomID); err != nil {
		zerolog.Ctx(ctx).Warn().Err(err).Stringer("room_id", roomID).Msg("Failed to update Buzzar world")
	}

	bw.lock.Lock()
	delete(bw.running, roomID)
	again := bw.again[roomID]
	delete(bw.again, roomID)
	bw.lock.Unlock()
	if again {
		pe.buzzarSchedule(roomID)
	}
}

// BuzzarWorldChanged is called for state changes in protected rooms that may affect a world's copies.
func (pe *PolicyEvaluator) BuzzarWorldChanged(roomID id.RoomID) {
	if pe.IsProtectedRoom(roomID) {
		pe.buzzarSchedule(roomID)
	}
}

// BuzzarListChanged is called when a room's ban rules or visibility change: the worlds following it are checked.
func (pe *PolicyEvaluator) BuzzarListChanged(listID id.RoomID) {
	if !BuzzarWorlds {
		return
	}
	bw := &pe.buzzar
	bw.lock.Lock()
	worlds := slices.Collect(maps.Keys(bw.followers[listID]))
	bw.lock.Unlock()
	for _, worldID := range worlds {
		pe.buzzarSchedule(worldID)
	}
}

func (pe *PolicyEvaluator) buzzarSetFollowers(worldID id.RoomID, lists []id.RoomID) {
	bw := &pe.buzzar
	bw.lock.Lock()
	defer bw.lock.Unlock()
	if bw.followers == nil {
		bw.followers = make(map[id.RoomID]map[id.RoomID]struct{})
	}
	for listID, worlds := range bw.followers {
		delete(worlds, worldID)
		if len(worlds) == 0 {
			delete(bw.followers, listID)
		}
	}
	for _, listID := range lists {
		if bw.followers[listID] == nil {
			bw.followers[listID] = make(map[id.RoomID]struct{})
		}
		bw.followers[listID][worldID] = struct{}{}
	}
}

// buzzarReadList resolves a followed list, joins it if needed, and reads its ban rules.
func (pe *PolicyEvaluator) buzzarReadList(ctx context.Context, entry string) (id.RoomID, *buzzarList, error) {
	var roomID id.RoomID
	var via []string
	if strings.HasPrefix(entry, "#") {
		resp, err := pe.Bot.ResolveAlias(ctx, id.RoomAlias(entry))
		if err != nil {
			return "", nil, err
		}
		roomID, via = resp.RoomID, preferRoomServers(id.RoomAlias(entry), resp.RoomID, resp.Servers)
	} else {
		roomID = id.RoomID(entry)
	}
	if lr := listReaderFor(roomID); lr != nil {
		state, err := lr.Fetch(ctx, roomID)
		if err != nil {
			return roomID, nil, err
		}
		return roomID, buzzarListFromState(state), nil
	}
	state, err := pe.Bot.State(ctx, roomID)
	if err != nil {
		if via == nil {
			via = preferRoomServers("", roomID, nil)
		}
		if _, joinErr := pe.Bot.JoinRoom(ctx, roomID.String(), &mautrix.ReqJoinRoom{Via: via}); joinErr != nil {
			return roomID, nil, joinErr
		}
		zerolog.Ctx(ctx).Info().Str("list", entry).Stringer("room_id", roomID).Msg("Joined Buzzar world ban list")
		if state, err = pe.Bot.State(ctx, roomID); err != nil {
			return roomID, nil, err
		}
	}
	return roomID, buzzarListFromState(state), nil
}

func buzzarListFromState(state map[event.Type]map[string]*event.Event) *buzzarList {
	list := &buzzarList{rules: buzzarParseRules(state)}
	if hv, ok := state[event.StateHistoryVisibility][""]; ok {
		list.readable = hv.Content.AsHistoryVisibility().HistoryVisibility == event.HistoryVisibilityWorldReadable
	}
	return list
}

func buzzarListError(err error) string {
	switch {
	case errors.Is(err, mautrix.MNotFound):
		return "There's no room at that address."
	case errors.Is(err, mautrix.MForbidden):
		return "The bot can't join this list (it may be invite-only)."
	default:
		var httpErr mautrix.HTTPError
		if errors.As(err, &httpErr) && httpErr.RespError != nil && httpErr.RespError.Err != "" {
			return httpErr.RespError.Err
		}
		return err.Error()
	}
}

type buzzarCopy struct {
	Type    event.Type
	Content map[string]any
}

// buzzarUpdateWorld brings one world's copied bans up to date and reports how that went in the world room.
func (pe *PolicyEvaluator) buzzarUpdateWorld(ctx context.Context, worldID id.RoomID) error {
	if !pe.IsProtectedRoom(worldID) {
		pe.buzzarSetFollowers(worldID, nil)
		return nil
	}
	state, err := pe.Bot.State(ctx, worldID)
	if err != nil {
		return fmt.Errorf("failed to get world state: %w", err)
	}
	if !buzzarIsWorld(state) {
		pe.buzzarSetFollowers(worldID, nil)
		return nil
	}
	log := zerolog.Ctx(ctx).With().Stringer("room_id", worldID).Logger()
	var policyRooms []string
	if evt, ok := state[StateBuzzarWorldModeration][""]; ok {
		policyRooms = buzzarParsePolicyRooms(evt.Content.Raw)
	}

	var people []id.UserID
	for key, evt := range state[event.StateMember] {
		switch evt.Content.AsMember().Membership {
		case event.MembershipJoin, event.MembershipInvite, event.MembershipKnock:
			people = append(people, id.UserID(key))
		}
	}
	keep := pe.buzzarProtectedUsers(state)

	existing := make(map[string]buzzarCopy)
	for _, evtType := range []event.Type{event.StatePolicyUser, event.StatePolicyServer} {
		for key, evt := range state[evtType] {
			if _, ok := evt.Content.Raw[buzzarCopiedFrom].(string); ok && strings.HasPrefix(key, "copy:") {
				existing[key] = buzzarCopy{Type: evtType, Content: evt.Content.Raw}
			}
		}
	}

	wanted := make(map[string]buzzarCopy)
	var lists []map[string]any
	var followed []id.RoomID
	skippedForSpace := 0
	for _, entry := range policyRooms {
		listID, list, err := pe.buzzarReadList(ctx, entry)
		if listID != "" {
			followed = append(followed, listID)
		}
		if err != nil {
			// Keep the copies from a list that can't be read right now: a network blip shouldn't unban anyone.
			kept := 0
			for key, cp := range existing {
				if cp.Content[buzzarCopiedFrom] == entry {
					wanted[key] = cp
					kept++
				}
			}
			msg := buzzarListError(err)
			lists = append(lists, map[string]any{"room": entry, "copied": kept, "rules": 0, "error": msg})
			log.Debug().Err(err).Str("list", entry).Msg("Can't read Buzzar world ban list")
			continue
		}
		if list.readable {
			// Visitors read this one themselves.
			lists = append(lists, map[string]any{"room": entry, "copied": 0, "rules": len(list.rules), "readable": true})
			continue
		}
		copied := 0
		for _, rule := range list.rules {
			if slices.ContainsFunc(keep, rule.holdsBack) {
				continue
			}
			key := buzzarCopyKey(entry, rule)
			_, alreadyCopied := existing[key]
			if rule.Kind != "server" && !alreadyCopied && !slices.ContainsFunc(people, rule.holdsBack) {
				continue
			}
			if len(wanted) >= buzzarMaxCopies && !alreadyCopied {
				skippedForSpace++
				continue
			}
			content := map[string]any{
				"entity":         rule.Entity,
				"recommendation": "m.ban",
				buzzarCopiedFrom: entry,
			}
			if rule.Reason != "" {
				content["reason"] = rule.Reason
			}
			evtType := event.StatePolicyUser
			if rule.Kind == "server" {
				evtType = event.StatePolicyServer
			}
			wanted[key] = buzzarCopy{Type: evtType, Content: content}
			copied++
		}
		lists = append(lists, map[string]any{"room": entry, "copied": copied, "rules": len(list.rules)})
	}
	pe.buzzarSetFollowers(worldID, followed)

	type change struct {
		key string
		buzzarCopy
	}
	var changes []change
	for _, key := range slices.Sorted(maps.Keys(wanted)) {
		cp := wanted[key]
		old, ok := existing[key]
		if !ok || old.Type != cp.Type || !buzzarSameContent(old.Content, cp.Content) {
			changes = append(changes, change{key, cp})
		}
	}
	for _, key := range slices.Sorted(maps.Keys(existing)) {
		if _, ok := wanted[key]; !ok {
			changes = append(changes, change{key, buzzarCopy{Type: existing[key].Type, Content: map[string]any{}}})
		}
	}

	var worldError string
	canBan := pe.buzzarCanSend(state, event.StatePolicyUser, event.StatePolicyServer)
	if !canBan {
		worldError = "The bot needs permission to change ban rules here (make it a Moderator)."
	} else if skippedForSpace > 0 {
		worldError = fmt.Sprintf("%d more bans weren't copied: a world holds at most %d copies.", skippedForSpace, buzzarMaxCopies)
	}
	if canBan && len(changes) > 0 {
		added := 0
		for _, ch := range changes {
			if len(ch.Content) > 0 {
				added++
			}
		}
		log.Info().Int("copying", added).Int("removing", len(changes)-added).Bool("dry_run", pe.DryRun).
			Msg("Updating copied bans in Buzzar world")
		if !pe.DryRun {
			for _, ch := range changes {
				if _, err = pe.Bot.SendStateEvent(ctx, worldID, ch.Type, ch.key, ch.Content); err != nil {
					log.Warn().Err(err).Str("state_key", ch.key).Msg("Failed to update copied ban in Buzzar world")
					worldError = "Couldn't update some copied bans: " + buzzarListError(err)
					break
				}
			}
		}
	}

	// A world that follows no lists and has no copies hears nothing from the bot.
	oldReport, hasReport := state[StateBuzzarBotStatus][pe.Bot.UserID.String()]
	if len(policyRooms) == 0 && len(existing) == 0 && !hasReport {
		return nil
	}
	if lists == nil {
		lists = []map[string]any{}
	}
	report := map[string]any{"lists": lists, "checked_ts": time.Now().UnixMilli()}
	if worldError != "" {
		report["error"] = worldError
	}
	return pe.buzzarReport(ctx, worldID, state, report, oldReport)
}

// buzzarReport writes the bot's status to the world room when it changed, or now and then when it didn't.
func (pe *PolicyEvaluator) buzzarReport(
	ctx context.Context, worldID id.RoomID, state map[event.Type]map[string]*event.Event,
	report map[string]any, old *event.Event,
) error {
	if !pe.buzzarCanSend(state, StateBuzzarBotStatus) {
		return nil
	}
	if old != nil {
		// Round-trip through JSON so both sides compare with the same number types.
		var current map[string]any
		if data, err := json.Marshal(report); err == nil && json.Unmarshal(data, &current) == nil {
			previous := maps.Clone(old.Content.Raw)
			if previous == nil {
				previous = make(map[string]any)
			}
			oldTS, _ := previous["checked_ts"].(float64)
			previous["checked_ts"], current["checked_ts"] = 0, 0
			fresh := time.Since(time.UnixMilli(int64(oldTS))) < buzzarReportRefresh
			if fresh && buzzarSameContent(previous, current) {
				return nil
			}
		}
	}
	if pe.DryRun {
		return nil
	}
	_, err := pe.Bot.SendStateEvent(ctx, worldID, StateBuzzarBotStatus, pe.Bot.UserID.String(), report)
	if err != nil {
		return fmt.Errorf("failed to send report: %w", err)
	}
	return nil
}
