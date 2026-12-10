package policyeval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

// A ListReader reads watched policy lists through another Matrix account (on any homeserver) instead of the
// bot. This is for lists the bot's own homeserver can't load, for example when its join to the list's room
// isn't accepted by the room's other servers. The reader joins the list's room if needed, and since it gets no
// live events, re-reads the list every PollInterval and passes changed policies on like live events.
type ListReader struct {
	Client       *mautrix.Client
	PollInterval time.Duration
	// Rooms as configured: room IDs or aliases.
	Entries []string
	// Via lists servers to join room ID entries through.
	Via []string

	lock     sync.Mutex
	roomIDs  map[id.RoomID]string                          // resolved room ID → entry
	policies map[id.RoomID]map[policyStateKey]*event.Event // last policy events read per room
}

type policyStateKey struct {
	Type     event.Type
	StateKey string
}

// ListReaders are the configured list readers. A room is read by the first reader that lists it.
var ListReaders []*ListReader

var policyEventTypes = []event.Type{
	event.StatePolicyUser, event.StateLegacyPolicyUser, event.StateUnstablePolicyUser,
	event.StatePolicyRoom, event.StateLegacyPolicyRoom, event.StateUnstablePolicyRoom,
	event.StatePolicyServer, event.StateLegacyPolicyServer, event.StateUnstablePolicyServer,
}

func listReaderFor(roomID id.RoomID) *ListReader {
	for _, lr := range ListReaders {
		lr.lock.Lock()
		_, ok := lr.roomIDs[roomID]
		lr.lock.Unlock()
		if ok {
			return lr
		}
	}
	return nil
}

// fetchListState reads a watched list's state through its list reader if it has one, or as the bot.
func (pe *PolicyEvaluator) fetchListState(ctx context.Context, roomID id.RoomID) (map[event.Type]map[string]*event.Event, error) {
	if lr := listReaderFor(roomID); lr != nil {
		return lr.Fetch(ctx, roomID)
	}
	return pe.Bot.State(ctx, roomID)
}

// Resolve maps the configured entries to room IDs, retrying aliases that can't be resolved yet.
func (lr *ListReader) Resolve(ctx context.Context) (pending int) {
	lr.lock.Lock()
	if lr.roomIDs == nil {
		lr.roomIDs = make(map[id.RoomID]string)
		lr.policies = make(map[id.RoomID]map[policyStateKey]*event.Event)
	}
	resolved := make(map[string]bool, len(lr.roomIDs))
	for _, entry := range lr.roomIDs {
		resolved[entry] = true
	}
	lr.lock.Unlock()
	for _, entry := range lr.Entries {
		if resolved[entry] {
			continue
		}
		roomID := id.RoomID(entry)
		if strings.HasPrefix(entry, "#") {
			resp, err := lr.Client.ResolveAlias(ctx, id.RoomAlias(entry))
			if err != nil {
				zerolog.Ctx(ctx).Warn().Err(err).Str("alias", entry).Msg("List reader couldn't resolve alias, will retry")
				pending++
				continue
			}
			roomID = resp.RoomID
		}
		lr.lock.Lock()
		lr.roomIDs[roomID] = entry
		lr.lock.Unlock()
	}
	return pending
}

// Fetch reads a list's full state, joining the room first if the reader isn't in it yet.
func (lr *ListReader) Fetch(ctx context.Context, roomID id.RoomID) (map[event.Type]map[string]*event.Event, error) {
	state, err := lr.Client.State(ctx, roomID)
	if errors.Is(err, mautrix.MForbidden) {
		lr.lock.Lock()
		entry := lr.roomIDs[roomID]
		lr.lock.Unlock()
		if entry == "" {
			entry = roomID.String()
		}
		var via []string
		if !strings.HasPrefix(entry, "#") {
			via = lr.Via
		}
		zerolog.Ctx(ctx).Info().Str("list", entry).Stringer("reader", lr.Client.UserID).Msg("List reader joining list")
		if _, joinErr := lr.Client.JoinRoom(ctx, entry, &mautrix.ReqJoinRoom{Via: via}); joinErr != nil {
			return nil, fmt.Errorf("list reader %s couldn't join: %w", lr.Client.UserID, joinErr)
		}
		state, err = lr.Client.State(ctx, roomID)
	}
	if err != nil {
		return nil, fmt.Errorf("list reader %s couldn't read the list: %w", lr.Client.UserID, err)
	}
	for _, evts := range state {
		for _, evt := range evts {
			evt.RoomID = roomID
		}
	}
	lr.lock.Lock()
	lr.policies[roomID] = policySnapshot(state)
	lr.lock.Unlock()
	return state, nil
}

func policySnapshot(state map[event.Type]map[string]*event.Event) map[policyStateKey]*event.Event {
	snapshot := make(map[policyStateKey]*event.Event)
	for _, evtType := range policyEventTypes {
		for key, evt := range state[evtType] {
			snapshot[policyStateKey{evtType, key}] = evt
		}
	}
	return snapshot
}

// changedPolicies compares two snapshots and returns the policy events to apply, as if they had arrived live:
// new and replaced events, and empty events for policies that disappeared.
func changedPolicies(roomID id.RoomID, old, current map[policyStateKey]*event.Event) []*event.Event {
	var changes []*event.Event
	for key, evt := range current {
		if prev, ok := old[key]; !ok || prev.ID != evt.ID {
			changes = append(changes, evt)
		}
	}
	for key, prev := range old {
		if _, ok := current[key]; !ok {
			stateKey := key.StateKey
			removal := &event.Event{
				Type:     key.Type,
				StateKey: &stateKey,
				RoomID:   roomID,
				Sender:   prev.Sender,
				ID:       id.EventID(fmt.Sprintf("%s:removed", prev.ID)),
			}
			removal.Content.Parsed = &event.ModPolicyContent{}
			changes = append(changes, removal)
		}
	}
	return changes
}

// Run resolves the reader's rooms, then re-reads every list it has already read once and passes changed
// policies to handle, until ctx is done.
func (lr *ListReader) Run(ctx context.Context, handle func(ctx context.Context, evt *event.Event)) {
	log := zerolog.Ctx(ctx)
	for lr.Resolve(ctx) > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
	ticker := time.NewTicker(lr.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		lr.lock.Lock()
		var rooms []id.RoomID
		for roomID := range lr.policies {
			rooms = append(rooms, roomID)
		}
		lr.lock.Unlock()
		for _, roomID := range rooms {
			lr.lock.Lock()
			old := lr.policies[roomID]
			lr.lock.Unlock()
			pollCtx, cancel := context.WithTimeout(ctx, listRetryAttemptTimeout)
			state, err := lr.Fetch(pollCtx, roomID)
			cancel()
			if err != nil {
				log.Warn().Err(err).Stringer("room_id", roomID).Msg("List reader couldn't re-read list")
				continue
			}
			changes := changedPolicies(roomID, old, policySnapshot(state))
			if len(changes) > 0 {
				log.Info().Stringer("room_id", roomID).Int("changes", len(changes)).Msg("List reader found policy changes")
			}
			for _, evt := range changes {
				handle(ctx, evt)
			}
		}
	}
}
