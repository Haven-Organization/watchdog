package policyeval

import (
	"slices"
	"strings"

	"maunium.net/go/mautrix/id"
)

// maxJoinVia is how many servers a join is attempted through.
const maxJoinVia = 5

// preferRoomServers puts the room's own servers first in a list of servers to join through: the alias's server
// and the server in the room ID (room versions before 12). A join is only accepted by the room's other servers
// once it reaches them, and joining through a server that doesn't pass it on leaves the joining server unable to
// load the room. The room's own server is the most likely to be well connected to the rest of the room.
func preferRoomServers(alias id.RoomAlias, roomID id.RoomID, servers []string) []string {
	var preferred []string
	if _, server, ok := strings.Cut(string(alias), ":"); ok && server != "" {
		preferred = append(preferred, server)
	}
	if _, server, ok := strings.Cut(string(roomID), ":"); ok && server != "" {
		preferred = append(preferred, server)
	}
	out := make([]string, 0, maxJoinVia)
	for _, server := range append(preferred, servers...) {
		if server != "" && !slices.Contains(out, server) {
			out = append(out, server)
			if len(out) == maxJoinVia {
				break
			}
		}
	}
	return out
}
