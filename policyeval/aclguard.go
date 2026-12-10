package policyeval

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix/format"
	"maunium.net/go/mautrix/id"
)

// Server ACLs are compiled from every watched list that applies them. If one of those lists isn't loaded (a
// reader's token stopped working, or the list's room can't be read), the compiled ACL would silently lose all
// of that list's bans. So ACLs are left as they are until every such list has loaded.

var aclHeldBack sync.Map // *PolicyEvaluator → string: the unloaded lists last reported

func (pe *PolicyEvaluator) unloadedACLLists() []id.RoomID {
	var missing []id.RoomID
	for _, listID := range pe.GetWatchedListsForACLs() {
		if !pe.Store.Contains(listID) {
			missing = append(missing, listID)
		}
	}
	slices.Sort(missing)
	return missing
}

// holdBackACL reports whether server ACL updates must wait because a list that applies them isn't loaded.
// The management room is told once each time the set of missing lists changes.
func (pe *PolicyEvaluator) holdBackACL(ctx context.Context) bool {
	missing := pe.unloadedACLLists()
	if len(missing) == 0 {
		if _, wasHeld := aclHeldBack.LoadAndDelete(pe); wasHeld {
			zerolog.Ctx(ctx).Info().Msg("All ACL lists loaded, updating server ACLs again")
		}
		return false
	}
	names := make([]string, len(missing))
	for i, listID := range missing {
		name := ""
		if meta := pe.GetWatchedListMetaEvenIfNotInRoom(listID); meta != nil {
			name = meta.Name
		}
		names[i] = format.MarkdownMentionRoomID(name, listID)
	}
	key := strings.Join(names, ", ")
	if prev, _ := aclHeldBack.Swap(pe, key); prev != key {
		zerolog.Ctx(ctx).Warn().Any("unloaded_lists", missing).Msg("Not updating server ACLs while a list isn't loaded")
		pe.sendNotice(ctx, "⚠️ Not updating server ACLs: %s isn't loaded, so the ACLs would lose its bans. "+
			"The current ACLs stay in place until it loads.", key)
	}
	return true
}
