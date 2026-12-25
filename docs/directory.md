# Directory

Armite has a directory, as Azure has Entra ID: applications, service
principals, users and groups. It is served through the part of
Microsoft Graph that `az ad` and Terraform's azuread provider use, on
`https://graph.localhost:8443`, and it is the same directory the token
endpoint and RBAC consult: what you create here logs in at once and
holds roles like any other principal.

## With az

```bash
az ad sp create-for-rbac -n ci --role Reader \
  --scopes /subscriptions/22222222-2222-2222-2222-222222222222

az ad group create --display-name builders --mail-nickname builders
az ad group member add --group builders --member-id 9e8d7c6b-5a4f-4e3d-2c1b-0a9f8e7d6c5b
az role assignment create --assignee "$(az ad group show --group builders --query id -o tsv)" \
  --role Contributor --scope /subscriptions/22222222-2222-2222-2222-222222222222
```

The first command prints an `appId` and a `password`, once; the
principal logs in with them straight away. The role given to
`builders` reaches every member, through groups inside groups too, and
membership is read on every request: a principal added to a group is
allowed on its next call with the token it already holds.

`az` finds the Graph endpoint through the cloud registration, the
`az cloud register` line in [Client setup](./clients.md).

## With Terraform

```hcl
provider "azuread" {
  metadata_host = "management.localhost:8443"
  tenant_id     = "11111111-1111-1111-1111-111111111111"
  client_id     = "33333333-3333-3333-3333-333333333333"
  client_secret = "armite-secret"
  use_cli       = false
  use_msi       = false
}

resource "azuread_application" "app" {
  display_name = "tf-app"
}

resource "azuread_service_principal" "app" {
  client_id = azuread_application.app.client_id
}

resource "azuread_application_password" "app" {
  application_id = azuread_application.app.id
}
```

The provider reads the Graph endpoint from the same metadata document
as azurerm, so `metadata_host` is all it needs. A complete example,
with a user, a group and role assignments through azurerm, is in
[`examples/terraform-entra`](https://github.com/ioflux-org/armite/tree/main/examples/terraform-entra).
Creating a user, a group or a service principal takes about twenty
seconds each: the provider waits for a replication Armite does not
have.

The tenant's domain comes from the provider too, as against Entra.
`azuread_domains` returns the one domain Armite has: `armite.local`,
unless `tenant_domain` in [the configuration](./config.md#keys) names
another.

```hcl
data "azuread_domains" "tenant" {
  only_initial = true
}

resource "azuread_user" "ada" {
  user_principal_name = "ada@${data.azuread_domains.tenant.domains[0].domain_name}"
  display_name        = "Ada"
  mail_nickname       = "ada"
  password            = "P@ssw0rd!2026"
}
```

## What is served

| Objects            | Operations                                                                              |
| ------------------ | --------------------------------------------------------------------------------------- |
| Applications       | create, read, list, update, delete; client secrets (`addPassword`, `removePassword`)    |
| Service principals | the same, for the application an `appId` names                                          |
| Users              | create, read (by id or user principal name), list, update, delete                       |
| Groups             | create, read, list, update, delete; members added, listed (also transitively), removed  |
| Owners             | of applications, service principals and groups: set at creation, added, listed, removed |
| Membership         | `memberOf`, `transitiveMemberOf`, `checkMemberGroups`, `getMemberGroups`                |
| Any principal      | `directoryObjects/getByIds`, which is how `az role assignment list` names principals    |
| Domains            | the tenant's one domain, read only: listed, and read by name                            |

Listings take `$filter` with `eq`, `and`, `startswith()` and
`/any(c:c eq …)`. The `beta` endpoint answers as `v1.0` does.

## Properties

Armite acts on a handful of properties itself: names, the enabled
flag, credentials, members and owners. Every other property a client
sets (an application's `web` and `api` settings, a user's `jobTitle`)
is kept exactly as written and returned unchanged. That is what lets
Terraform read back what it wrote; it also means Armite does not check
those properties the way Graph would.

## What is not served

- **Sign-in for users.** Users hold memberships and role assignments,
  but no flow gives one a token: `az login` is `--service-principal`
  or `--identity`.
- **Certificates.** A request that sets `keyCredentials` is refused
  with 501; client secrets are the only credential.
- **App roles and consent.** `appRoleAssignments`, OAuth2 permission
  grants and Microsoft Graph's own service principal are absent, so a
  configuration that looks up Graph's app role ids finds nothing.
- **Graph's permission model.** Any principal with a token for the
  Graph audience may read and change the directory, and owners are
  recorded but never consulted.
- **Everything outside the directory**: mail, Teams, devices, licences.

Every difference from Entra is listed in
[Where Armite differs from Azure](./divergences.md#directory-microsoft-graph).
