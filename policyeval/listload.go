package policyeval

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix/format"
	"maunium.net/go/mautrix/id"
)

// A watched list that was just joined over federation can take a long time to load: the homeserver holds
// requests for its state until it has fetched the room's full state from other servers, which can take many
// minutes for a big room. Rather than holding up the management room (and startup) while that happens, a list
// that doesn't load quickly is loaded in the background and applied once it's ready.

var (
	// ListLoadTimeout is how long loading a watched list may hold up the management room.
	ListLoadTimeout = 30 * time.Second
	// Each background attempt waits this long for the homeserver to answer.
	listRetryAttemptTimeout = 10 * time.Minute
	listRetryFirstDelay     = 30 * time.Second
	listRetryMaxDelay       = 15 * time.Minute
)

type listRetryKey struct {
	pe     *PolicyEvaluator
	roomID id.RoomID
}

var listRetries sync.Map // listRetryKey → struct{}

// loadListState loads a watched list into the store. If that doesn't finish within ListLoadTimeout, the list is
// loaded in the background instead, and false is returned.
func (pe *PolicyEvaluator) loadListState(ctx context.Context, roomID id.RoomID, name string) bool {
	loadCtx, cancel := context.WithTimeout(ctx, ListLoadTimeout)
	defer cancel()
	state, err := pe.fetchListState(loadCtx, roomID)
	if err == nil {
		pe.Store.Add(roomID, state)
		return true
	}
	zerolog.Ctx(ctx).Warn().Err(err).Stringer("room_id", roomID).
		Msg("Watched list didn't load in time, loading it in the background")
	pe.loadListInBackground(roomID, name, err)
	return false
}

func (pe *PolicyEvaluator) loadListInBackground(roomID id.RoomID, name string, firstErr error) {
	key := listRetryKey{pe, roomID}
	if _, alreadyRunning := listRetries.LoadOrStore(key, struct{}{}); alreadyRunning {
		return
	}
	log := pe.Bot.Log.With().Str("action", "load watched list").Stringer("room_id", roomID).Logger()
	ctx := log.WithContext(context.Background())
	reason := "it's taking a while to load"
	if !errors.Is(firstErr, context.DeadlineExceeded) {
		reason = "it failed to load: " + firstErr.Error()
	}
	pe.sendNotice(ctx, "⏳ %s isn't loaded yet (%s). Its policies will be applied once it loads.",
		format.MarkdownMentionRoomID(name, roomID), reason)
	go func() {
		defer listRetries.Delete(key)
		delay := listRetryFirstDelay
		for attempt := 1; ; attempt++ {
			time.Sleep(delay)
			if pe.GetWatchedListMetaEvenIfNotInRoom(roomID) == nil {
				log.Debug().Msg("List is no longer watched, not loading it")
				return
			}
			var err error
			loaded := false
			pe.Store.WithLoadLock(roomID, func() {
				if pe.Store.Contains(roomID) {
					loaded = true
					return
				}
				attemptCtx, cancel := context.WithTimeout(ctx, listRetryAttemptTimeout)
				defer cancel()
				state, stateErr := pe.fetchListState(attemptCtx, roomID)
				if stateErr != nil {
					err = stateErr
					return
				}
				pe.Store.Add(roomID, state)
				loaded = true
			})
			if loaded {
				log.Info().Int("attempts", attempt).Msg("Loaded watched list in the background")
				pe.sendNotice(ctx, "✅ %s has loaded, applying its policies now.", format.MarkdownMentionRoomID(name, roomID))
				pe.EvaluateAll(ctx) // also updates server ACLs
				pe.BuzzarListChanged(roomID)
				return
			}
			log.Debug().Err(err).Int("attempt", attempt).Msg("Watched list still not loaded")
			delay = min(delay*2, listRetryMaxDelay)
		}
	}()
}
