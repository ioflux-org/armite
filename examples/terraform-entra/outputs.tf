output "client_id" {
  value = azuread_application.app.client_id
}

output "client_secret" {
  value     = azuread_application_password.app.value
  sensitive = true
}

output "tenant_id" {
  value = "11111111-1111-1111-1111-111111111111"
}
