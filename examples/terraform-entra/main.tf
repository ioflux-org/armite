# Identities with Terraform. The azuread provider creates an application,
# its service principal and a secret, a user and a group through Armite's
# Microsoft Graph subset; azurerm gives the service principal Reader and
# the group Contributor. Nothing here is a vault or a storage account, so
# no per-resource hostname has to resolve: management, login and graph do.
provider "azuread" {
  # Cloud discovery, as for azurerm: the provider reads /metadata/endpoints
  # from this host and learns the login endpoint and the Graph endpoint.
  metadata_host = "management.localhost:8443"
  tenant_id     = "11111111-1111-1111-1111-111111111111"
  client_id     = "33333333-3333-3333-3333-333333333333"
  client_secret = "armite-secret"
  use_cli       = false
  use_msi       = false
}

provider "azurerm" {
  features {}

  metadata_host                   = "management.localhost:8443"
  subscription_id                 = "22222222-2222-2222-2222-222222222222"
  tenant_id                       = "11111111-1111-1111-1111-111111111111"
  client_id                       = "33333333-3333-3333-3333-333333333333"
  client_secret                   = "armite-secret"
  use_cli                         = false
  use_msi                         = false
  resource_provider_registrations = "none"
}

locals {
  subscription = "/subscriptions/22222222-2222-2222-2222-222222222222"
}

# An application, the service principal that acts for it, and a secret
# for it to log in with: what az ad sp create-for-rbac does in one step.
resource "azuread_application" "app" {
  display_name = "tf-app"
}

resource "azuread_service_principal" "app" {
  client_id = azuread_application.app.client_id
}

resource "azuread_application_password" "app" {
  application_id = azuread_application.app.id
}

# The tenant's domain, asked for rather than written down, as in a
# configuration for Entra. Armite has one: armite.local, unless
# tenant_domain in armite.yaml names another.
data "azuread_domains" "tenant" {
  only_initial = true
}

resource "azuread_user" "ada" {
  user_principal_name = "ada@${data.azuread_domains.tenant.domains[0].domain_name}"
  display_name        = "Ada"
  mail_nickname       = "ada"
  password            = "P@ssw0rd!2026"
}

# Apply once with -var in_group=false to watch the service principal be
# refused a write, then again without it: the group's role reaches it.
resource "azuread_group" "builders" {
  display_name     = "builders"
  security_enabled = true
  members = concat([azuread_user.ada.object_id],
  var.in_group ? [azuread_service_principal.app.object_id] : [])
}

resource "azurerm_role_assignment" "reader" {
  scope                = local.subscription
  role_definition_name = "Reader"
  principal_id         = azuread_service_principal.app.object_id
}

resource "azurerm_role_assignment" "builders" {
  scope                = local.subscription
  role_definition_name = "Contributor"
  principal_id         = azuread_group.builders.object_id
}
