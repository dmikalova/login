package store

import (
	"context"
	"errors"
	"testing"
)

func TestDiscordRoleLinks(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()

			test := DiscordGuild{ID: "100", Name: "test", Enabled: true}
			main := DiscordGuild{ID: "200", Name: "KeyChain", Enabled: true}

			for _, g := range []DiscordGuild{test, main} {
				if err := s.SaveDiscordGuild(ctx, g); err != nil {
					t.Fatal(err)
				}
			}

			test.Enabled = false
			if err := s.SaveDiscordGuild(ctx, test); err != nil {
				t.Fatal(err)
			}

			gs, err := s.DiscordGuilds(ctx)
			if err != nil {
				t.Fatal(err)
			}

			if len(gs) != 2 || gs[0].ID != "200" || gs[1].Enabled {
				t.Fatalf("guilds: %+v", gs)
			}

			judge := DiscordRoleLink{
				GuildID:         "200",
				DiscordRoleID:   "9",
				DiscordRoleName: "Judge",
				Role:            "codex-judge",
			}
			for _, l := range []DiscordRoleLink{
				judge, judge,
				{GuildID: "100", DiscordRoleID: "8", DiscordRoleName: "Tester", Role: "codex-viewer"},
			} {
				if err := s.AddDiscordRoleLink(ctx, l); err != nil {
					t.Fatal(err)
				}
			}

			err = s.AddDiscordRoleLink(
				ctx,
				DiscordRoleLink{GuildID: "300", DiscordRoleID: "1", Role: "codex-viewer"},
			)
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("link of an unknown server: %v", err)
			}

			links, err := s.DiscordRoleLinks(ctx)
			if err != nil || len(links) != 2 || links[0].GuildID != "100" {
				t.Fatalf("links: %+v %v", links, err)
			}

			if err := s.DeleteDiscordRoleLink(ctx, judge); err != nil {
				t.Fatal(err)
			}

			if err := s.DeleteDiscordGuild(ctx, "100"); err != nil {
				t.Fatal(err)
			}

			links, err = s.DiscordRoleLinks(ctx)
			if err != nil || len(links) != 0 {
				t.Fatalf("links after the deletes: %+v %v", links, err)
			}
		})
	}
}
