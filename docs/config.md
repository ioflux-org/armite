# Configuration

Armite runs with no configuration file. To change anything, generate
the commented template and edit it:

```bash
armite config init          # writes ~/.armite/armite.yaml with every key and its default
armite config show          # the effective configuration, secrets masked, and where it came from
armite config show --secrets
armite config check         # validate the file without starting the server
armite hosts                # the /etc/hosts lines for every hostname the server answers to
armite doctor               # checks the directories, hostnames, ports and Azurite the way a client would; exit 1 on a problem
armite health               # asks the running server whether it is up: exit 0 and its answer, or exit 1; --wait 30s keeps asking
armite reset [-y]           # deletes the state (resources, assignments, secrets, blobs); the CA, keys and the Azurite copy stay
armite azurite install      # a pinned Azurite in Armite's cache, via your npm; the server finds it without PATH changes
```

With `go run`, replace `armite` by `go run ./cmd/armite`.

The server reads the file named by `ARMITE_CONFIG`, else `./armite.yaml`
in the working directory when it exists (a project's own, like a `.env`),
else `~/.armite/armite.yaml` when it exists, else it runs on the
defaults; the boot log says which. Every key is optional: delete the
ones you do not change and their defaults apply.

## Where things live

Two places, following the platform's conventions:

- **`~/.armite/`**, the home directory: the CA and its key, the leaf
  certificate and key, the token-signing key, the state key — generated
  at first boot, private to you, long-lived — and the optional
  configuration file. One identity per machine, so the server is the
  same server to every client whichever directory it was started from,
  and `~/.armite/ca.pem` is the one path to trust.
- **The data directory**, `state.dir`: the journal, the snapshot and
  Azurite's files — everything created through the API, disposable.
  `~/.local/share/armite` on Linux (`$XDG_DATA_HOME/armite` when
  set), `~/Library/Application Support/armite` on macOS,
  `%LOCALAPPDATA%\armite` on Windows. Delete it to start over; the
  CA stays and clients stay trusted.
- **The cache directory**: what `armite azurite install` downloads.
  `~/.cache/armite` on Linux (`$XDG_CACHE_HOME/armite` when set),
  `~/Library/Caches/armite` on macOS, `%LOCALAPPDATA%\armite\cache` on
  Windows; `$ARMITE_HOME/cache` when `ARMITE_HOME` is set. Safe to
  delete; `armite reset` leaves it alone.

`ARMITE_HOME` moves the home directory and, so that one variable
gives a container or a second instance a self-contained directory, puts
the data under it as `state/` (the Docker image sets `/data`).

Three rules to know:

- A list you keep (`clients`, `role_assignments`) replaces the default
  list; it does not add to it. To add a client, keep the built-in one in
  the list too.
- An unknown key stops the boot, with the line and the offending text.
  So does an invalid value; every problem in the file is reported at once.
- The environment variables from the Docker image (`ARMITE_LISTEN_ADDR`,
  `ARMITE_IMDS_ADDR`, `ARMITE_STATE_DIR`, `ARMITE_STATE_KEY`,
  `ARMITE_LOG_FORMAT`, `ARMITE_TOKEN_LIFETIME`) apply after the file;
  `ARMITE_HOME` moves the home directory and the data under it.

## Keys

| key                                                          | default                                                                 | meaning                                                                                                                                           |
| ------------------------------------------------------------ | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tenant_id`, `subscription_id`                               | `1111…`, `2222…`                                                        | the one tenant and subscription                                                                                                                   |
| `subscription_name`, `tenant_name`, `default_resource_group` | `Armite Subscription`, `Armite`, `default-rg`                           | names shown by `az account`                                                                                                                       |
| `tenant_domain`                                              | `armite.local`                                                          | the tenant's one domain, as in `ada@armite.local`; a DNS name in lower case                                                                       |
| `listener_addr`                                              | `127.0.0.1:8443`                                                        | ARM, login and every vault; the port is part of every URL                                                                                         |
| `arm_host`, `login_host`, `vault_host`                       | `management.localhost`, `login.localhost`, `vault.localhost`            | bare hostnames; vaults are `{name}.vault_host`                                                                                                    |
| `blob_host`                                                  | `blob.core.localhost`                                                   | storage accounts are `{name}.blob_host`; must start with `blob.` (see [storage.md](storage.md))                                                   |
| `graph_host`                                                 | `graph.localhost`                                                       | Microsoft Graph, the directory (az ad …): applications, service principals, users and groups                                                      |
| `arm_audience`                                               | `https://management.azure.com`                                          | the ARM token audience clients ask for                                                                                                            |
| `token_lifetime`                                             | `1h`                                                                    | how long a token lasts, from the token endpoint and IMDS alike: `90s`, `1h30m` or a number of seconds; `2s` at least                              |
| `clients[]`                                                  | one built-in principal                                                  | `id`, `secret`, `object_id`: service principals that can log in                                                                                   |
| `imds_addr`                                                  | `127.0.0.1:8081`                                                        | the managed identity endpoint                                                                                                                     |
| `managed_identity`                                           | `client_id` `5555…`, `object_id` `6666…`                                | the principal IMDS issues tokens for; it has no secret                                                                                            |
| `role_assignments[]`                                         | Owner for the client, Contributor for the identity, at the subscription | granted at boot; `principal_id` must be a client's or the identity's `object_id`; `role_definition_id` is a built-in role GUID or a full ARM path |
| `state.dir`                                                  | the data directory (see above)                                          | where resources, assignments and secrets persist; relative = from the working directory; `""` = in memory ([persistence.md](persistence.md))      |
| `state.key`                                                  | `""` (generated into `~/.armite/`)                                      | base64 32-byte key the state files are encrypted with (`openssl rand -base64 32`)                                                                 |
| `state.compact_after_mb`                                     | `8`                                                                     | journal size past which it is folded into the snapshot; `0` never                                                                                 |
| `azurite.mode`                                               | `managed`                                                               | who runs the blob store: `managed` (Armite starts `azurite-blob`), `byo` (yours) or `off`                                                         |
| `azurite.command`, `azurite.port`                            | `azurite-blob`, `10000`                                                 | managed mode: the executable (on PATH) and its loopback port                                                                                      |
| `azurite.upstream`, `azurite.accounts[]`                     |                                                                         | byo mode: your Azurite's URL, and the `name` + base64 `key` of each account it knows                                                              |
| `log.format`                                                 | `text`                                                                  | `text` for a terminal, `json` for a collector; one line per request either way (see below)                                                        |

Role GUIDs are Azure's fixed built-in ones:
`az role definition list --query "[].{name:roleName,id:name}"`.

## A common tweak

Owner carries no data-plane actions, so the demo principal cannot use a
vault until it is granted a data role. Seeding that role at boot removes
the assignment step:

```yaml
role_assignments:
  - principal_id: 44444444-4444-4444-4444-444444444444
    role_definition_id: 8e3af657-a8ff-443c-a75c-2fe8c4bcb635 # Owner
    scope: /subscriptions/22222222-2222-2222-2222-222222222222
  - principal_id: 44444444-4444-4444-4444-444444444444
    role_definition_id: b86a8fe4-44ce-4948-aee5-eccb2c155cd7 # Key Vault Secrets Officer
    scope: /subscriptions/22222222-2222-2222-2222-222222222222
```

The first entry keeps Owner, because the list replaces the defaults. If
you change a principal's `object_id`, update `role_assignments` too: a
seed naming an unknown principal is refused at boot.

## Short-lived tokens

A token lasts one hour. Code that refreshes its token, or has to cope
with an expired one, cannot be tested by waiting that long, so shorten
it:

```yaml
token_lifetime: 1m # or 90s, 1h30m, or a number of seconds: 60
```

`ARMITE_TOKEN_LIFETIME=1m` does the same with no file, which is the
short way in Docker and in CI. The token endpoint and the managed
identity endpoint both issue tokens of that length, and `expires_in`
says one second less, as Entra's does: 59.

A client that keeps its token gets this a minute later, from ARM:

```text
401 ExpiredAuthenticationToken
The access token expiry UTC time '2026-12-27T13:55:11Z' is earlier than
the current UTC time '2026-12-27T13:55:12Z'.
```

Graph, Key Vault and Storage refuse it as well, each with its own 401.
A client that asks for a new token keeps working. `az` does that by
itself: its token cache counts a token with less than five minutes
left as expired, so at `5m` or less every `az` command asks for a new
one. The JavaScript SDK has the same five-minute rule.

The least is `2s`.

## Adding a principal

Two ways, as in Azure: create one at runtime through Microsoft Graph, or
declare it in the configuration file so it is there at every boot. What
the directory serves, with az and with Terraform, is on its own page:
[Directory](./directory.md).

### At runtime, with az

```bash
az ad sp create-for-rbac -n my-app --role Reader \
  --scopes /subscriptions/22222222-2222-2222-2222-222222222222
```

prints an `appId` and a `password`, once. The new service principal
logs in at once (`az login --service-principal -u <appId>
-p <password> --tenant <tenant_id>`, or `AZURE_CLIENT_ID`,
`AZURE_CLIENT_SECRET` and `AZURE_TENANT_ID` for the SDKs) and gets
exactly what its role allows. `az ad app`, `az ad sp` and their
`credential reset` work as they do against Entra, and
`az role assignment create --assignee <appId>` finds it by that id. It
lives in the state: a restart keeps it, `armite reset` removes it.
Secrets are stored as hashes and never shown again.

### In the configuration file

A principal declared here exists at every boot, whatever happens to the
state: the way back in. There are two kinds.

A **service principal** is an entry in `clients` — the `id` it logs in
with (the client id), its `secret`, and the `object_id` RBAC knows it
by (what `Caller: oid=` in a 403 and `principalId` in a role assignment
show). Both ids are GUIDs of your choosing (`uuidgen`). The list
replaces the default, so keep the built-in entry; grant the newcomer
roles with `role_assignments` here, or later with `az role assignment
create --assignee-object-id …`:

```yaml
clients:
  - id: 33333333-3333-3333-3333-333333333333 # the built-in one
    secret: armite-secret
    object_id: 44444444-4444-4444-4444-444444444444
  - id: 7c0d9a2e-5f1b-4c6d-8e3f-1a2b3c4d5e6f
    secret: ci-secret
    object_id: 9e8d7c6b-5a4f-4e3d-2c1b-0a9f8e7d6c5b
role_assignments:
  - principal_id: 44444444-4444-4444-4444-444444444444
    role_definition_id: 8e3af657-a8ff-443c-a75c-2fe8c4bcb635 # Owner, the default kept
    scope: /subscriptions/22222222-2222-2222-2222-222222222222
  - principal_id: 9e8d7c6b-5a4f-4e3d-2c1b-0a9f8e7d6c5b
    role_definition_id: acdd72a7-3385-48ef-bd42-f606fba81ae7 # Reader
    scope: /subscriptions/22222222-2222-2222-2222-222222222222
```

It logs in as any service principal does: `az login --service-principal
-u <id> -p <secret> --tenant <tenant_id>`; `AZURE_CLIENT_ID`,
`AZURE_CLIENT_SECRET` and `AZURE_TENANT_ID` for the SDKs; `client_id`
and `client_secret` in Terraform's provider block.

The **managed identity** is the one principal without a secret:
`managed_identity` names it, and anything that can reach IMDS
(`AZURE_POD_IDENTITY_AUTHORITY_HOST=http://127.0.0.1:8081`) gets its
tokens, as a VM or a pod would in Azure. There is exactly one.

Through Graph these identities can be changed (a second password, a
new display name) but not deleted. Once changed, the state holds them,
and a secret edited in the file no longer applies until `armite reset`.

### Users and groups

`az ad user` and `az ad group` work as they do against Entra, and so
does membership: `az ad group member add`, `list`, `check` and
`remove`. A role assigned to a group reaches its members, through
groups inside groups too:

```bash
az ad group create --display-name readers --mail-nickname readers
az ad group member add --group readers --member-id 9e8d7c6b-5a4f-4e3d-2c1b-0a9f8e7d6c5b
az role assignment create --assignee "$(az ad group show --group readers --query id -o tsv)" \
  --role Reader --scope /subscriptions/22222222-2222-2222-2222-222222222222
```

Membership is read on every request: a principal added to a group is
allowed on its next call with the token it already holds, and refused
again on the call after it is removed. `az role assignment list
--assignee … --include-groups` shows what a principal has through its
groups.

Users are directory objects for now. They can be members and hold role
assignments (`--assignee ada@armite.local` finds one by name), but
there is no sign-in for them yet: `az login` is still
`--service-principal` or `--identity`.

## Logs and request ids

<video controls muted playsinline preload="metadata" style="width:100%;border-radius:8px"
  src="/demo/ops.mp4"></video>

Every response carries an `x-ms-request-id`, as Azure's do, and every
request is one log line under that id:

```text
2026/10/04 16:35:06 INFO request id=2655f423-3e08-4301-b9bf-6ed5107f0710 plane=blob method=PUT host=stdemo.blob.core.localhost:8443 path=/demo/hello.txt status=403 bytes=595 duration=182µs error=AuthorizationPermissionMismatch client_request_id=7456ec8f-…
```

`plane` is `arm`, `entra`, `vault`, `blob` or `imds`; `error` is the
`x-ms-error-code` of a refused request; `client_request_id` is the
`x-ms-client-request-id` the client sent (az and the SDKs send one per
call), echoed on the response too. A SAS signature in the query is
logged as `sig=REDACTED`.

To find the line for an error a client shows: `curl -i` prints the
header; `az --debug` prints it for management-plane calls
(`'X-Ms-Request-Id'`); storage errors carry `RequestId:` in the message,
as Azure's do. Then `grep` the id in the server's output.

`log.format: json` (or `ARMITE_LOG_FORMAT=json`) writes one JSON
object per line instead, for a log collector — every line, the boot
messages included; `duration` is then in nanoseconds:

```text
{"time":"2026-10-04T16:36:12.98+05:30","level":"INFO","msg":"request","id":"865ece34-df15-461b-8bb8-45d289b6d026","plane":"arm","method":"GET","host":"management.localhost:8443","path":"/subscriptions?api-version=2022-12-01","status":401,"bytes":154,"duration":176395,"error":"AuthenticationFailed"}
```

## What a bad file looks like

```text
config: armite.yaml:
line 12: field vault_hots not found
    12 | vault_hots: kv.local
clients[0].secret: must not be empty
```
