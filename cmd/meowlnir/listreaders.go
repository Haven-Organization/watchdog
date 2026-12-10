package main

import (
	"context"
	"time"

	"maunium.net/go/mautrix"

	"go.mau.fi/meowlnir/policyeval"
)

// Watchdog: list readers read some watched lists through other Matrix accounts (see policyeval.ListReader).

// initListReaders creates the configured list readers and resolves their rooms, so lists are read through them
// from the first load. Readers whose rooms can't be resolved yet keep retrying in the background.
func (m *Meowlnir) initListReaders(ctx context.Context) {
	for i, cfg := range m.Config.Meowlnir.ListReaders {
		log := m.Log.With().Int("list_reader", i).Str("homeserver", cfg.Homeserver).Logger()
		if cfg.Homeserver == "" || cfg.AccessToken == "" || len(cfg.Rooms) == 0 {
			log.Warn().Msg("List reader needs homeserver, access_token and rooms, skipping it")
			continue
		}
		client, err := mautrix.NewClient(cfg.Homeserver, "", cfg.AccessToken)
		if err != nil {
			log.Error().Err(err).Msg("Failed to create list reader client")
			continue
		}
		client.Log = log
		resp, err := client.Whoami(ctx)
		if err != nil {
			log.Error().Err(err).Msg("List reader's access token doesn't work, skipping it")
			continue
		}
		client.UserID = resp.UserID
		client.DeviceID = resp.DeviceID
		pollMinutes := cfg.PollMinutes
		if pollMinutes <= 0 {
			pollMinutes = 5
		}
		lr := &policyeval.ListReader{
			Client:       client,
			PollInterval: time.Duration(pollMinutes) * time.Minute,
			Entries:      cfg.Rooms,
			Via:          cfg.Via,
		}
		policyeval.ListReaders = append(policyeval.ListReaders, lr)
		readerCtx := log.With().Stringer("reader", resp.UserID).Logger().WithContext(ctx)
		// Resolve the reader's rooms now, so the first load of the lists already goes through it.
		resolveCtx, cancel := context.WithTimeout(readerCtx, 30*time.Second)
		lr.Resolve(resolveCtx)
		cancel()
		go lr.Run(readerCtx, m.UpdatePolicyList)
		log.Info().Stringer("reader", resp.UserID).Strs("rooms", cfg.Rooms).Msg("List reader ready")
	}
}
