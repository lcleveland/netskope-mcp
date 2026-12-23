package tools

import "net/url"

// URL and cloud-app intelligence: the "why is this blocked / is this app risky"
// lookups. netskope_url_lookup is a custom tool (intel.go) because its lookup is
// a POST whose name does not start with `get`.

var intelResources = []Resource{
	{
		Name:       "netskope_url_recategorizations",
		Group:      "intel",
		Title:      "URL recategorization requests",
		Collection: "/api/v2/nsiq/url/recategorizations",
		Actions:    []Action{ActionList, ActionGet, ActionCreate},
		NoConfirm:  true, // a request for Netskope's review, not a tenant change
		// The route rejects a page larger than 10.
		MaxItems: 10,
		Description: "Requests asking Netskope to recategorize a URL it has filed under the wrong " +
			"category. Endpoint: /api/v2/nsiq/url/recategorizations.\n\n" +
			"`create` submits a request for Netskope's review; it does not change policy or " +
			"categories on this tenant, and cannot be withdrawn here. Body: `{\"email\": " +
			"\"requester@company.com\", \"recat_requests\": [{\"url\": \"https://example.com\", " +
			"\"suggested_categories\": [\"Technology\"]}], \"justification\": \"why\"}` (up to 5 " +
			"categories per URL, justification up to 2000 characters). Check the current category " +
			"with netskope_url_lookup first. Netskope refuses requests for URLs on its Verified List.\n\n" +
			"`list` covers the last 90 days, 10 per page: filter with `query.status` (received, " +
			"inprogress, completed, rejected), `query.starttime`/`query.endtime` (epoch seconds) and " +
			"page with `query.offset`. `get` takes the `task_id`.",
	},
	{
		Name:       "netskope_cci_apps",
		Group:      "intel",
		Title:      "Cloud app risk (CCI)",
		Collection: "/api/v2/services/cci/app",
		Singleton:  true,
		Actions:    []Action{ActionGet},
		Description: "Cloud Confidence Index lookup: Netskope's risk rating for a cloud app. " +
			"Endpoint: /api/v2/services/cci/app.\n\n" +
			"`query.apps` is required and must be the exact app name as Netskope indexes it " +
			"(e.g. `Dropbox`, `Box`, `Slack`); there is no listing or partial match, so try the " +
			"vendor's product name if a lookup comes back empty. Returns `cci` (0-100), `ccl` " +
			"(excellent, high, medium, low, poor), `category_name` and `organisation`. Optional " +
			"filters: `query.category`, `query.ccl`, `query.tag`, `query.discovered` (true for " +
			"shadow-IT apps seen on this tenant).",
	},
	{
		Name:       "netskope_cci_tags",
		Group:      "intel",
		Title:      "Cloud app tags (CCI)",
		Collection: "/api/v2/services/cci/tags",
		Actions:    []Action{ActionList, ActionGet},
		Description: "Tags attached to cloud apps in the Cloud Confidence Index (e.g. sanctioned). " +
			"Endpoint: /api/v2/services/cci/tags.\n\n" +
			"`list` takes `query.apps` (exact app names, comma-separated) and returns their tags; " +
			"`get` with id `all` lists every tag, or a tag id returns that tag. Read-only here.",
	},
	{
		Name:       "netskope_atp_url_scans",
		Group:      "intel",
		Title:      "Threat scan: URL",
		Collection: "/api/v2/atp/scans/urlscan",
		ItemPath:   func(id string) string { return "/api/v2/atp/scans/reports/" + url.PathEscape(id) },
		Actions:    []Action{ActionCreate, ActionGet},
		// Unlicensed ATP answers 401; a licensed one 404s on the placeholder report.
		Probe:          "/api/v2/atp/scans/reports/0",
		ProbeMissingOK: true,
		Description: "Submit a URL to Netskope's advanced threat protection for analysis, then read " +
			"the report. Endpoints: POST /api/v2/atp/scans/urlscan, GET " +
			"/api/v2/atp/scans/reports/{id}.\n\n" +
			"`create` body: `{\"data\": {\"url\": \"https://example.com/file.exe\"}}`; it " +
			"returns a job id. `get` with that id returns the report once the scan finishes; " +
			"until then, try again later. The URL is fetched by Netskope, not from here.",
	},
	{
		Name:       "netskope_atp_file_scans",
		Group:      "intel",
		Title:      "Threat scan: file",
		Collection: "/api/v2/atp/scans/filescan",
		ItemPath:   func(id string) string { return "/api/v2/atp/scans/reports/" + url.PathEscape(id) },
		Actions:    []Action{ActionCreate, ActionGet},
		// Unlicensed ATP answers 401; a licensed one 404s on the placeholder report.
		Probe:          "/api/v2/atp/scans/reports/0",
		ProbeMissingOK: true,
		Description: "Submit a file to Netskope's advanced threat protection (sandbox or real-time " +
			"engine), then read the report. Endpoints: POST /api/v2/atp/scans/filescan, GET " +
			"/api/v2/atp/scans/reports/{id}.\n\n" +
			"`create` body: `{\"data\": {\"filename\": \"x.bin\", \"content\": \"<base64>\", " +
			"\"type\": \"sandbox\"|\"realtime\"}}`. This uploads the file's contents to " +
			"Netskope, so the user approves each submission. `get` with the returned job id " +
			"reads the report once the scan finishes.",
	},
	{
		Name:       "netskope_false_positives",
		Group:      "intel",
		Title:      "Threat false positive reports",
		Collection: "/api/v2/nsiq/falsepositives",
		Actions:    []Action{ActionCreate},
		Description: "Report a URL that Netskope's threat intelligence wrongly flags as malicious. " +
			"Endpoint: POST /api/v2/nsiq/falsepositives.\n\n" +
			"Body: `{\"data\": {\"url\": \"https://example.com\", \"detection_type\": " +
			"\"malware\", \"reason\": \"why it is legitimate\"}}` (`detection_type` and " +
			"`reason` optional). It goes to Netskope's research team for review and changes " +
			"nothing on this tenant; it cannot be withdrawn here. For a wrong web category, " +
			"use netskope_url_recategorizations_write instead.",
	},
}
