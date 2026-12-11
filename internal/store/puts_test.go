package store

import "context"

// The writers of an organisation's tokens, invites, grants and holds are
// the handle's; these put a row through an all-apps handle on the row's
// own organisation (or, for org "", the store's platform writer), so a
// test can seed rows of any organisation in one line.

func everyApp(s *Store, org string) *Scoped { return s.For(NewScope(org, AppSet{All: true})) }

func putToken(s *Store, ctx context.Context, t APIToken) (APIToken, error) {
	if t.OrgID == "" {
		return s.PutPlatformToken(ctx, t)
	}
	return everyApp(s, t.OrgID).PutAPIToken(ctx, t)
}

func putInvite(s *Store, ctx context.Context, inv Invite) error {
	if inv.OrgID == "" {
		return s.PutPlatformInvite(ctx, inv)
	}
	return everyApp(s, inv.OrgID).PutInvite(ctx, inv)
}

func putGrant(s *Store, ctx context.Context, g AgentGrant) error {
	return everyApp(s, g.OrgID).PutGrant(ctx, g)
}

func putHold(s *Store, ctx context.Context, h ApprovalHold) error {
	return everyApp(s, h.OrgID).PutHold(ctx, h)
}

func putHoldCapped(s *Store, ctx context.Context, h ApprovalHold, max int) (bool, error) {
	return everyApp(s, h.OrgID).PutHoldCapped(ctx, h, max)
}
