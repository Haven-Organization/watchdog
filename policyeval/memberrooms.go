package policyeval

import (
	"slices"

	"maunium.net/go/mautrix/id"
)

// ProtectedRoomsWithMember returns the protected rooms the user is currently joined to, invited to or knocking on.
func (pe *PolicyEvaluator) ProtectedRoomsWithMember(userID id.UserID) []id.RoomID {
	pe.protectedRoomsLock.RLock()
	defer pe.protectedRoomsLock.RUnlock()
	return slices.Clone(pe.protectedRoomMembers[userID])
}
