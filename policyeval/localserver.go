package policyeval

import (
	"slices"
)

// ExtraLocalServerNames lists further server names that belong to the same
// homeserver deployment as the bots (a homeserver serving several names).
// Users on these names are treated as local, like users on the bot's own
// server name. Set once at startup from the meowlnir.local_server_names config.
var ExtraLocalServerNames []string

// IsLocalServer reports whether the given server name is served by the same
// homeserver as this evaluator's bot.
func (pe *PolicyEvaluator) IsLocalServer(serverName string) bool {
	return serverName == pe.Bot.ServerName || slices.Contains(ExtraLocalServerNames, serverName)
}

// matchesLocalServer reports whether a server policy pattern matches the bot's
// server name or any other local server name.
func (pe *PolicyEvaluator) matchesLocalServer(match func(string) bool) bool {
	return match(pe.Bot.ServerName) || slices.ContainsFunc(ExtraLocalServerNames, match)
}

// QuietStartup suppresses the routine startup notices in management rooms.
// Load failures, initialization errors and the dry run warning are still sent.
var QuietStartup bool
