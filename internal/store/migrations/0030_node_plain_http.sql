-- nodes.plain_http_at is when the node was last found polling the control
-- plane over plain HTTP from another machine (0: it uses TLS, or was never
-- found doing so): an agent that joined with a token from before the server's
-- pin, and so has none. The node's views and the operators' overview say so,
-- with the fix, until a poll over TLS clears it.
ALTER TABLE nodes ADD COLUMN plain_http_at INTEGER NOT NULL DEFAULT 0;
