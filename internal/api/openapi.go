package api

// routeDoc is what the API reference (docs/openapi.json, generated from
// the route table by TestOpenAPIDoc) says of a route. The guard test reads each
// handler's source and refuses a doc whose request type, query parameters,
// answer types or statuses differ from what the handler does.
type routeDoc struct {
	// Summary is one line on what the route does.
	Summary string
	// In is the JSON request body (a zero value of its type); nil when the
	// route reads none.
	In any
	// Out are the JSON answers (zero values of their types). More than one
	// is an answer that depends on the query (Note says which).
	Out []any
	// Status is the success status; 0 is 200 with an answer, 204 without.
	// Also are further success statuses (204 for a poll with nothing new).
	Status int
	Also   []int
	// Query are the query parameters the handler reads.
	Query []queryParam
	// RawIn and RawOut are the content type of a body that is not JSON: a
	// node's upload, or a stream (logs, files).
	RawIn, RawOut string
	// Note adds what the summary leaves out.
	Note string
}

// queryParam is one query parameter: its name, its JSON Schema type
// (string, integer or boolean) and what it does.
type queryParam struct {
	Name, Type, Doc string
}

func q(name, typ, doc string) queryParam { return queryParam{Name: name, Type: typ, Doc: doc} }

var (
	qDryRun = q("dry_run", "boolean", "true: answer the plan and change nothing.")
	// The digest a secret's deletion carries.
	qDeletePlan = q("plan", "string", "The digest of the plan that was confirmed (GET .../delete).")

	qPSApp      = q("app", "string", "Only this app's containers.")
	qPSNode     = q("node", "string", "Only this node's containers.")
	qAction     = q("action", "string", "Only entries of this action.")
	qTarget     = q("target", "string", "Only entries on this target.")
	qActor      = q("actor", "string", "Only entries by this actor.")
	qSource     = q("source", "string", "Only entries from this source (cli, ui, agent...).")
	qOrder      = q("order", "string", "asc (oldest first, the default) or desc (newest first).")
	qAfter      = q("after", "integer", "The number of the last entry the caller knows (0: none).")
	qEntries    = q("entries", "string", "1 adds each entry's text and salt.")
	qLimit      = q("limit", "integer", "At most this many entries (and never more than 500 at once: more says there are more).")
	qCapRoll    = q(rollingCapability, "string", "1: the agent can roll a service (start the new container before stopping the old).")
	qCapRename  = q(renameCapability, "string", "1: the agent can rename a running container.")
	qCapStats   = q(statsCapability, "string", "1: the agent measures its containers and sends the figures to VictoriaMetrics itself.")
	qCapVerify  = q(verifyCapability, "string", "1: the agent runs the verifier, which checks the tokens of an expose.allow list.")
	qCapTailnet = q(tailnetCapability, "string", "1: the agent decides a tailnet entry by WhoIs on sg-tailnet and applies what the tailnet pair needs.")
	qAlive      = q(aliveMark, "string", "1: the agent goes on polling while it applies an assignment; applying: it is applying one now.")
	qCapSeal    = q(sealCapability, "string", "1: the agent opens answers sealed to its key.")
)
