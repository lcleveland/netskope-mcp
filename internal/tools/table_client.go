package tools

// Netskope client configuration: per-group settings pushed to every enrolled
// client. Opt-in, because each write reaches endpoints immediately.

var clientResources = []Resource{
	{
		Name:         "netskope_client_configs",
		Group:        "client",
		Title:        "Client configurations",
		Collection:   "/api/v2/clientconfiguration/client/config",
		Actions:      crud,
		UpdateMethod: "PATCH",
		Description: "Netskope client configurations: the settings (tunnel, fail-close, upgrade " +
			"policy, one-time disable and so on) each enrolled client receives. " +
			"Endpoint: /api/v2/clientconfiguration/client/config.\n\n" +
			"`list` supports name search, paging and filtering by target. `update` sends only " +
			"the fields you give (PATCH). Writes reach every client the configuration targets " +
			"immediately, with no pending stage, so read the configuration first. " +
			"Related reads through netskope_api: GET /api/v2/clientconfiguration/client/versions " +
			"(versions for update policies), /client/platforms and /client/gslbpops. Bulk delete " +
			"is deliberately not exposed.",
	},
	{
		Name:         "netskope_swg_global_attributes",
		Group:        "client",
		Title:        "Internet Security global attributes",
		Collection:   "/api/v2/clientconfiguration/client/config/swgglobalattributes",
		Singleton:    true,
		Actions:      []Action{ActionGet, ActionUpdate},
		UpdateMethod: "PATCH",
		Description: "Tenant-wide Internet Security (SWG) attributes for the Netskope client, each " +
			"on or off. Endpoint: /api/v2/clientconfiguration/client/config/swgglobalattributes.\n\n" +
			"`update` turns the attributes you name on or off; it applies to every client " +
			"immediately. Read the current state first.",
	},
}
