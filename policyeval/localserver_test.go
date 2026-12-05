package policyeval

import (
	"testing"

	"go.mau.fi/util/glob"

	"go.mau.fi/meowlnir/bot"
)

func withExtraLocalServerNames(t *testing.T, names ...string) {
	t.Helper()
	old := ExtraLocalServerNames
	ExtraLocalServerNames = names
	t.Cleanup(func() { ExtraLocalServerNames = old })
}

func testEvaluator() *PolicyEvaluator {
	return &PolicyEvaluator{Bot: &bot.Bot{ServerName: "two.example"}}
}

func TestIsLocalServer(t *testing.T) {
	pe := testEvaluator()

	withExtraLocalServerNames(t)
	if !pe.IsLocalServer("two.example") {
		t.Error("bot's own server name must be local")
	}
	if pe.IsLocalServer("one.example") {
		t.Error("other names must not be local without local_server_names")
	}

	withExtraLocalServerNames(t, "one.example")
	for _, name := range []string{"two.example", "one.example"} {
		if !pe.IsLocalServer(name) {
			t.Errorf("%s should be local", name)
		}
	}
	for _, name := range []string{"remote.example", "", "one.example.evil", "sub.one.example"} {
		if pe.IsLocalServer(name) {
			t.Errorf("%q should not be local", name)
		}
	}
}

func TestMatchesLocalServer(t *testing.T) {
	pe := testEvaluator()
	withExtraLocalServerNames(t, "one.example")

	cases := []struct {
		pattern string
		want    bool
	}{
		{"two.example", true},
		{"one.example", true},
		{"*.example", true},
		{"one.*", true},
		{"*", true},
		{"remote.example", false},
		{"*.remote.example", false},
		{"sub.one.example", false},
	}
	for _, c := range cases {
		if got := pe.matchesLocalServer(glob.Compile(c.pattern).Match); got != c.want {
			t.Errorf("pattern %q: got %v, want %v", c.pattern, got, c.want)
		}
	}
}

func TestMatchesLocalServerWithoutExtraNames(t *testing.T) {
	pe := testEvaluator()
	withExtraLocalServerNames(t)
	if pe.matchesLocalServer(glob.Compile("one.example").Match) {
		t.Error("one.example must not be protected unless listed")
	}
	if !pe.matchesLocalServer(glob.Compile("two.example").Match) {
		t.Error("bot's own server must always be protected")
	}
}
