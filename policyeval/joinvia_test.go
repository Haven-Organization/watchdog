package policyeval

import (
	"slices"
	"testing"

	"maunium.net/go/mautrix/id"
)

func TestPreferRoomServers(t *testing.T) {
	cases := []struct {
		name    string
		alias   id.RoomAlias
		roomID  id.RoomID
		servers []string
		want    []string
	}{
		{"alias server goes first", "#list:origin.example", "!v12roomid",
			[]string{"a.example", "b.example", "origin.example"},
			[]string{"origin.example", "a.example", "b.example"}},
		{"room ID server after alias server", "#list:alias.example", "!abc:origin.example",
			[]string{"a.example"},
			[]string{"alias.example", "origin.example", "a.example"}},
		{"capped at five", "#list:origin.example", "!v12",
			[]string{"a", "b", "c", "d", "e", "f"},
			[]string{"origin.example", "a", "b", "c", "d"}},
		{"room ID alone", "", "!abc:origin.example", nil, []string{"origin.example"}},
		{"v12 room ID alone", "", "!v12roomid", nil, []string{}},
	}
	for _, c := range cases {
		if got := preferRoomServers(c.alias, c.roomID, c.servers); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
