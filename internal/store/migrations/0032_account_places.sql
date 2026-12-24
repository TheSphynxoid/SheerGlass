-- account_places are where each account has signed in from (its password and
-- authenticator code, both right): a client's address as the sign-in limits
-- count it (an IPv6 address per /48 on the public listener), kept as a keyed
-- hash bound to the account, with when it was last used. An authenticator
-- code from such a place is checked at once; one from anywhere else waits its
-- turn behind the account's other code checks from new places.
CREATE TABLE account_places (
	account_id TEXT NOT NULL,
	place      TEXT NOT NULL,
	seen_at    INTEGER NOT NULL,
	PRIMARY KEY (account_id, place)
);
