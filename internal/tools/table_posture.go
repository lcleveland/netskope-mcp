package tools

// SaaS posture and AI inventory: read-only views over what the tenant has
// discovered. Opt-in, since each needs its own license and API scope.

var postureResources = []Resource{
	{
		Name:       "netskope_spm",
		Group:      "spm",
		Title:      "SaaS security posture",
		Collection: "/api/v2/spm",
		ItemPath:   subPath("/api/v2/spm"),
		Actions:    []Action{ActionGet},
		Description: "SaaS Security Posture Management: connected SaaS apps, their posture rules " +
			"and the tenant's posture score. Endpoint: /api/v2/spm/{path}.\n\n" +
			"`id` is the path below /api/v2/spm: `apps` (connected app instances), `apps/<name>` " +
			"(one app), `saas_posture_score`, `policy/rules`. Read-only.",
	},
	{
		Name:       "netskope_ai_inventory",
		Group:      "aicc",
		Title:      "AI inventory",
		Collection: "/api/v2/aicc/inventory",
		ItemPath:   subPath("/api/v2/aicc/inventory"),
		Actions:    []Action{ActionGet},
		Description: "AI usage Netskope has discovered on this tenant: AI applications, agents, MCP " +
			"servers, models, browser extensions and the identities using them. " +
			"Endpoint: /api/v2/aicc/inventory/{path}.\n\n" +
			"`id` is the path below /api/v2/aicc/inventory: one of `ai-applications`, `agents`, " +
			"`mcp-servers`, `models`, `identities` to list, `<kind>/<name>` for one item (e.g. " +
			"`mcp-servers/github`), or `<kind>/<name>/deployments`, `/identities`, `/violations` " +
			"(ai-applications and mcp-servers), `/status` (ai-applications), `/traffic-trend` " +
			"(agents). `extensions/<name>` works per item. Filters go in `query`. Needs the AI " +
			"Security Discovery read scope; a 404 usually means the feature is not licensed.",
	},
}
