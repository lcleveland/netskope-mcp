package tools

// SCIM identity. Netskope's SCIM surface is the provisioning view of users and
// groups -- what an IdP pushes in -- which is not the same population as the
// users that appear in event data.

// scimPatchHelp is the PatchOp envelope both SCIM tools share.
const scimPatchHelp = "`{\"schemas\": [\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"], " +
	"\"Operations\": [...]}`, each operation "

var scimResources = []Resource{
	{
		Name:         "netskope_scim_users",
		Group:        "scim",
		Title:        "SCIM users",
		Collection:   "/api/v2/scim/Users",
		Actions:      crud,
		LimitParam:   "count",
		UpdateMethod: "PATCH",
		Description: "Users provisioned into the tenant over SCIM. Endpoint: /api/v2/scim/Users.\n\n" +
			"This is SCIM, not Netskope's own API shape: filtering uses the SCIM syntax " +
			"(`query.filter` of `userName eq \"a@b.com\"`), paging uses `startIndex` and `count` " +
			"rather than offset and limit, and bodies follow the SCIM user schema " +
			"(`userName`, `name.givenName`, `name.familyName`, `active`, `emails`).\n\n" +
			"`update` is a SCIM PATCH, so its body is a PatchOp, not a user: " + scimPatchHelp +
			"e.g. `{\"op\": \"replace\", \"path\": \"active\", \"value\": false}`.\n\n" +
			"If an IdP is provisioning this tenant, it is the source of truth and will overwrite " +
			"changes made here on its next sync.",
	},
	{
		Name:         "netskope_scim_groups",
		Group:        "scim",
		Title:        "SCIM groups",
		Collection:   "/api/v2/scim/Groups",
		Actions:      crud,
		LimitParam:   "count",
		UpdateMethod: "PATCH",
		GetQuery:     map[string]string{"attributes": "members"},
		Description: "Groups provisioned over SCIM, which NPA and inline policy rules target. " +
			"Endpoint: /api/v2/scim/Groups.\n\n" +
			"Bodies follow the SCIM group schema (`displayName`, `members`). Netskope returns " +
			"`members` only when asked: get sends `attributes=members` by default, and list omits " +
			"members unless `query.attributes` is `members`.\n\n" +
			"`update` is a SCIM PATCH, so its body is a PatchOp, not a group: " + scimPatchHelp +
			"e.g. `{\"op\": \"add\", \"path\": \"members\", \"value\": [{\"value\": \"<user id>\"}]}` " +
			"to add members, `\"op\": \"remove\"` with the same shape to remove them, or " +
			"`{\"op\": \"replace\", \"path\": \"displayName\", \"value\": \"New name\"}`. Prefer add/remove: " +
			"`replace` on `members` swaps the whole list and silently drops everyone not named in it.",
	},
	{
		Name:       "netskope_rbac_roles",
		Group:      "scim",
		Title:      "Admin RBAC roles",
		Collection: "/api/v2/rbac/roles",
		Actions:    []Action{ActionList, ActionGet},
		Description: "Admin console roles: what each tenant administrator role may see and change. " +
			"Endpoint: /api/v2/rbac/roles. Read-only here, for access reviews.\n\n" +
			"List filters: `query.type` (`custom` or `predefined`), `query.scope` (`limited` or " +
			"`no_limit`), `query.search`. Roles come back under `roles`. Find which admins hold a " +
			"role with netskope_admins.",
	},
	{
		Name:       "netskope_admins",
		Group:      "scim",
		Title:      "Tenant administrators",
		Collection: "/api/v2/platform/administration/scim/Users",
		Actions:    []Action{ActionList, ActionGet},
		LimitParam: "count",
		Description: "Tenant administrators and service accounts: who can sign in to the admin " +
			"console or call the API, and with which role. Endpoint: " +
			"/api/v2/platform/administration/scim/Users. Read-only here, for access reviews.\n\n" +
			"These are admins, not the end users in netskope_scim_users. It is a SCIM surface: " +
			"page with `startIndex` and `count`, filter with `query.filter`, e.g. " +
			"`urn:ietf:params:scim:schemas:netskope:2.0:user[recordType eq \"SERVICE_ACCOUNT\"]`.",
	},
}
