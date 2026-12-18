package tools

// Device classification: the rules that label a device managed or unmanaged,
// which policy then matches on. Opt-in.

var deviceResources = []Resource{
	{
		Name:        "netskope_device_classification_rules",
		Group:       "devices",
		Title:       "Device classification rules",
		Collection:  "/api/v2/deviceclassification/rules",
		Actions:     crud,
		CreateArray: true,
		Description: "Rules that classify devices (e.g. managed vs unmanaged) from posture checks. " +
			"Endpoint: /api/v2/deviceclassification/rules.\n\n" +
			"Create bodies take `name`, `label`, `os` and `conditions`; send one rule as an " +
			"object, the tool wraps it in the array the route wants. `conditions` must nest each " +
			"check three levels deep, `{\"$and\": [{\"$or\": [{\"$and\": [{\"domain_check\": ...}]}]}]}`, " +
			"even though older rules read back with two; shallower is a 400. Create returns no object: " +
			"list with `query.label` to find the new rule. Policy rules match on the resulting " +
			"classification, so a rule change can move every device in or out of a policy at once.",
	},
	{
		Name:        "netskope_device_classification_tags",
		Group:       "devices",
		Title:       "Device classification labels",
		Collection:  "/api/v2/deviceclassification/tags",
		Actions:     crud,
		CreateArray: true,
		Description: "The labels device classification rules assign. " +
			"Endpoint: /api/v2/deviceclassification/tags.\n\n" +
			"Create bodies take `name`; send one label as an object, the tool wraps it in the " +
			"array the route wants. Label priority is changed by a separate PATCH " +
			"this tool does not send; use the UI to reorder.",
	},
	{
		Name:       "netskope_devices",
		Group:      "devices",
		Title:      "Device inventory",
		Collection: "/api/v2/steering/devices",
		Actions:    []Action{ActionList},
		Description: "Devices enrolled with the Netskope client: hostname, OS, client version, " +
			"user and steering status. Endpoint: /api/v2/steering/devices.\n\n" +
			"Page with `query.limit` and `query.offset`. Device tags are a POST lookup: " +
			"netskope_api POST /api/v2/devices/device/tags/gettags. For when a device last " +
			"changed state, netskope_event_search type `clientstatus` is the better source.",
	},
	{
		Name:       "netskope_client_steering_config",
		Group:      "devices",
		Title:      "Client steering configuration",
		Collection: "/api/v2/steering/globalconfig/clientconfiguration",
		Actions:    []Action{ActionGet},
		Probe:      "/api/v2/steering/globalconfig/clientconfiguration/npa",
		Description: "Tenant-wide steering settings for the Netskope client, by scope. " +
			"Endpoint: /api/v2/steering/globalconfig/clientconfiguration/{scope}.\n\n" +
			"`id` is the scope: `npa`, `nsc` or `ztna`. Read-only here.",
	},
}
