# Architecture

How the provider is built, for reviewers and contributors. For using the
provider, read [docs/](docs/) (generated) and the [README](README.md); for the
workflow and the rules of the repository, read [CONTRIBUTING.md](CONTRIBUTING.md)
and [AGENTS.md](AGENTS.md).

## Overview

```
Terraform / OpenTofu
        |  protocol 6 (gRPC)
        v
main.go                         provider server (terraform-plugin-framework)
internal/provider/              schemas, models, CRUD, import, tests
        |  Go structs, json.RawMessage
        v
internal/client/                OPNsense REST client: HTTP, errors, item helpers
        |  HTTPS + Basic auth (API key and secret)
        v
OPNsense  /api/<module>/<controller>/<command>
```

- Built on the **Terraform Plugin Framework** only; the SDKv2 is rejected by
  the linter (depguard).
- `internal/client` has **no Terraform dependency**: it speaks JSON and returns
  Go errors. `internal/provider` translates between Terraform values and the
  client.
- One file per resource: `internal/provider/<area>_<object>_resource.go`, its
  tests in `<...>_resource_test.go`, its example in
  `examples/resources/opnsense_<area>_<object>/`.

## Provider configuration

[provider.go](internal/provider/provider.go) reads `uri`, `api_key`,
`api_secret` and `insecure`, falling back to the `OPNSENSE_URI`,
`OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET` and `OPNSENSE_INSECURE` variables
(the same names as the Ansible collection). `Configure` builds one
`client.Client` and passes it to every resource as provider data
(`clientFromProviderData` in [helpers.go](internal/provider/helpers.go)).
`Resources()` and `DataSources()` list what the provider offers.

## The REST client

[client.go](internal/client/client.go):

- `Get` and `Post` take paths without `/api/`, for example
  `firewall/alias/getItem/<uuid>`.
- **HTML entities.** OPNsense encodes its JSON with
  `htmlspecialchars(ENT_NOQUOTES)`; the client reverts `&lt;`, `&gt;` and
  `&amp;` so that `a & b` reads back as written.
- **Errors.** Non-2xx answers become an `APIError` (with hints for 401 and
  403) carrying the `errorMessage` of OPNsense. A save rejected by the model
  becomes a `ValidationError` listing each field, such as
  `route.gateway: Specify a valid gateway...`.

[items.go](internal/client/items.go) wraps the commands most model
controllers share (`ApiMutableModelControllerBase`):

| Helper | Call | Notes |
|---|---|---|
| `SearchItems` | `POST search...` with `rowCount: -1` | every row, no paging |
| `GetItem` | `GET get.../<uuid>` | unwraps the `{"<key>": {...}}` envelope; `[]` or an empty item gives `ErrNotFound` |
| `AddItem` | `POST add...` with `{"<key>": {...}}` | returns the UUID |
| `SetItem` | `POST set.../<uuid>` | |
| `DelItem` | `POST del.../<uuid>` | `not found` gives `ErrNotFound` |
| `Reconfigure` | `POST <apply path>` | anything but `"ok"` is a `ReconfigureError` |
| `ReconfigureService` | same, then `GET <enabled path>` | accepts a failure while the service is disabled (IPsec) |
| `SelectedKeys` | | reads an option list (see below) |

Every helper takes the full command path, so controllers with other command
names (`getRule`, `getroute`, `getGateway`...) work too.

## Reading OPNsense values

OPNsense does not answer `get` with the values it accepts in `set`:

- **Booleans** are `"0"` / `"1"`: `apiBool` and `boolFromAPI`. Some are
  stored inverted (`disabled` behind an `enabled` attribute).
- **Integers** are strings; an empty string means "unset". Optional integers
  use `intToAPI` / `intFromAPI`, null when empty.
- **Option fields** (single or multiple choice, interfaces, gateways...) come
  as option lists, `{"key": {"value": "Label", "selected": 1}, ...}`, but are
  sent as `"key"` or `"key1,key2"`. `SelectedKeys` returns the selected keys in
  API order. When the keys are `"0"`, `"1"`... PHP encodes the list as a JSON
  **array**; `SelectedKeys` then uses the indexes as keys (IPsec `version`).
- **Lists** of free text (alias content, IKE addresses) are option lists too.
  A set (`types.Set`) is used when the order does not matter; a list
  (`types.List`) when it does (IKE addresses).
- **Case.** Some values are lower-cased on save (protocols): `keepCase` keeps
  the configured spelling when only the case differs, to avoid a permanent diff.
- **`any`.** Some option fields store "any" as an empty value: `anyToAPI` and
  `anyFromAPI`.

Each resource has a **write struct** (the body of `add`/`set`, plain strings)
and a **read struct** (the `get` answer, with `json.RawMessage` for option
lists). The model's `toAPI` builds the first, `fromAPI` decodes the second.

## The shared resource core

Most resources are UUID-keyed items of a model controller, created, read,
updated and deleted the same way. [rule_common.go](internal/provider/rule_common.go)
implements this once:

```go
type ruleEndpoints struct {
    controller  string // "routes/routes"
    label       string // "static route", used in messages
    object      string // command suffix: "Rule" (default), "route", "Gateway"...
    key         string // envelope key: "rule" (default), "route", "gateway_item"...
    applyPath   string // default controller + "/apply"
    enabledPath string // optional: tells a disabled service apart (IPsec)
}

type ruleModel interface {        // implemented by *Model of each resource
    getID() types.String
    setID(types.String)
    toAPI(ctx) (any, diag.Diagnostics)
    fromAPI(ctx, json.RawMessage) error
}

type ruleCore[M any, P interface{ *M; ruleModel }] struct { client; ep }
```

A resource declares its endpoints, its model with `toAPI` / `fromAPI`, its
schema, and delegates `Create`, `Read`, `Update`, `Delete` and `ImportState`
to `ruleCore`:

| Step | What `ruleCore` does |
|---|---|
| Create | `add`, **saves the ID in the state at once** (the object exists even if a later call fails), `get` to fill the computed values, then apply |
| Read | `get`; a missing object is removed from the state, so Terraform plans to re-create it |
| Update | `set`, `get`, then apply |
| Delete | `del` (already gone is fine), then apply |
| Import | checks that the ID is a UUID |

After a create or update, the state is what OPNsense returns, not what was
planned: a value the firewall normalizes shows up as an error ("inconsistent
result after apply") instead of being hidden.

The firewall aliases and categories came first and have their own CRUD code;
the filter, NAT and 1:1 NAT rules, IPsec objects, static routes, gateways
and SNMP users use `ruleCore`.

### Applying changes

OPNsense saves the configuration on `add`/`set`/`del` but applies it only on
an explicit call. Each resource applies after every change: `firewall/filter/apply`,
`firewall/alias/reconfigure`, `ipsec/service/reconfigure`,
`routes/routes/reconfigure`, `routing/settings/reconfigure`... If the apply
fails, the change is saved but not active: the error says so
("The static route was created but the change was not applied").

Terraform handles independent resources in parallel, but the client
serializes the apply calls of each path: two concurrent `reconfigure` calls of
a service that restarts (snmpd) make one of the starts fail.

There is no batching: a plan touching 20 rules applies 20 times. Firewall
savepoints (automatic rollback) are not used.

## Settings objects

Some controllers hold a single settings object instead of items, such as
`netsnmp/general` (`get` / `set`, no UUID): `client.GetSettings` and
`client.SetSettings`. Their resources (`opnsense_netsnmp_general`) differ from
the items:

- every attribute is optional and computed: only the attributes set in the
  configuration are sent (`set` keeps the others), and `UseStateForUnknown`
  keeps the plan quiet for the others;
- destroying the resource only removes it from the state;
- the ID is constant (`general`) and the import accepts any ID.

## Particular cases

- **IPsec** ([ipsec_common.go](internal/provider/ipsec_common.go)). A
  connection, its local and remote authentications and its children are four
  resources of `ipsec/connections`; the children refer to the connection by
  `connection_id` (`connection` is reserved by Terraform). Deleting a connection
  on the firewall deletes its children: they are then re-created by the next
  apply. While IPsec is disabled, `reconfigure` answers `"failed"` although
  the configuration is generated; `enabledPath` makes this case succeed.
  The pre-shared key is `Sensitive` but stored in the state.
- **Gateways** ([routing_gateway_resource.go](internal/provider/routing_gateway_resource.go)).
  OPNsense refuses renaming: `name` forces a replacement. `getGateway` and
  `setGateway` only take **version 4 UUIDs**; other identifiers are read as
  names. Dynamic gateways (`WAN_DHCP`) and gateways stored with an older
  identifier cannot be updated by the API: the import resolves a name to a
  UUID and refuses these cases. The order of the gateways decides the default
  route: see the warning of the resource documentation.
- **Plugins** (`os-net-snmp`...). The plugin must be installed on the
  firewall; otherwise its API answers 404. The service controllers of the
  plugins restart the service on `reconfigure` and answer `"failed"` while it
  is disabled: `enabledPath` points to their `service/status`.
- **Static routes.** Changing the network of a route is an update: OPNsense
  removes the old route on the next apply.

## Tests

Three levels, all in `internal/provider` and `internal/client`:

1. **Unit tests** of the conversions: `Test<Resource>Model` decodes a real
   `get` answer of OPNsense 26.7 and checks the body sent back.
2. **Lifecycle tests against a fake OPNsense**: `fake_opnsense*_test.go`
   implement the controllers in memory (an `httptest` server), with the
   validations of the OPNsense models (required fields, ranges, option lists,
   uniqueness, IP protocol of gateways...). `Test<Resource>Resource` runs real
   Terraform plans against it: create, import, update, validation errors,
   destroy. They need a HashiCorp Terraform binary (`TF_ACC_TERRAFORM_PATH`)
   and are skipped without one.
3. **Acceptance tests** `TestAcc*` (`make testacc`, `TF_ACC=1`) run against
   the real firewall of the `OPNSENSE_*` variables. They create objects named
   `tfacc_<random>`, use documentation addresses (RFC 5737) and objects that
   cannot affect traffic (disabled IPsec connections, routes to `Null4`,
   disabled gateways), then delete everything. Never run them without the
   approval of the firewall owner.

When OPNsense behaves unexpectedly on a real firewall (JSON arrays instead of
objects, `"failed"` while disabled, version 4 UUIDs only), the fake is changed
to behave the same, and a test keeps it covered.

## Adding a resource

1. Read the controller and the model XML of the OPNsense version
   (`src/opnsense/mvc/app/controllers/OPNsense/<Module>/Api/` and
   `models/OPNsense/<Module>/`): commands, envelope key, fields, defaults,
   validations, apply command.
2. Write `<area>_<object>_resource.go`: endpoints, model, write and read
   structs, schema with a `MarkdownDescription` on every attribute (defaults
   as in OPNsense), `toAPI` / `fromAPI`, delegation to `ruleCore`. Register it
   in `provider.go`.
3. Extend the fake, then write the model test, the lifecycle test and the
   acceptance test.
4. Add `examples/resources/opnsense_<area>_<object>/resource.tf` and
   `import.sh`, run `make fmt generate lint test`, add a line to
   `CHANGELOG.md` and to the README table.

## Known limits

- One apply per changed object; no savepoint or rollback.
- Fields not exposed by a resource keep their value on the firewall, but a
  resource writes all the fields it knows on each update.
- No data sources yet except `opnsense_firewall_category`.
- Tested on OPNsense 26.7 only.
