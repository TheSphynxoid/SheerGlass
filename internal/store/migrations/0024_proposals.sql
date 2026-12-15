-- Restart generations (sheerglass restart) and agent proposals.
--
-- service_restarts: a service's restart generation. Compose puts it into
-- the service's containers (model.Container.Restart), so a bump changes
-- their config hash and the agent replaces them through their update
-- mode. A generation of 0 (no row) changes no hash.
CREATE TABLE service_restarts (org_id TEXT NOT NULL, app_id TEXT NOT NULL, service TEXT NOT NULL,
    gen INTEGER NOT NULL, at INTEGER NOT NULL, by_name TEXT NOT NULL, PRIMARY KEY (org_id, app_id, service));

-- agent_proposals: an agent's saved plan for one app, decided by a person.
CREATE TABLE agent_proposals (org_id TEXT NOT NULL, id TEXT NOT NULL, app_id TEXT NOT NULL, grant_id TEXT NOT NULL,
    account_id TEXT NOT NULL, label TEXT NOT NULL, client_name TEXT NOT NULL, diagnosis TEXT NOT NULL,
    state TEXT NOT NULL, basis TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    decided_at INTEGER NOT NULL DEFAULT 0, decided_by TEXT NOT NULL DEFAULT '', finished_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, id));
CREATE INDEX agent_proposals_open ON agent_proposals (state, expires_at);

-- agent_proposal_actions: a proposal's ordered actions, each a stored request.
CREATE TABLE agent_proposal_actions (org_id TEXT NOT NULL, proposal_id TEXT NOT NULL, idx INTEGER NOT NULL,
    app_id TEXT NOT NULL, method TEXT NOT NULL, pattern TEXT NOT NULL, request TEXT NOT NULL, request_hash TEXT NOT NULL,
    why TEXT NOT NULL, summary TEXT NOT NULL, risky INTEGER NOT NULL, auto_reason TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL, result TEXT NOT NULL DEFAULT '', made_id TEXT NOT NULL DEFAULT '', carried_basis TEXT NOT NULL DEFAULT '',
    started_at INTEGER NOT NULL DEFAULT 0, finished_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (org_id, proposal_id, idx));
