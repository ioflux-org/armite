# Identities with Terraform

The azuread provider against Armite's directory: an application, its
service principal and a secret, a user and a group, and two role
assignments through azurerm. No vault and no storage account, so it
needs neither Azurite nor a hostname per resource.

## Prerequisites

1. **Armite running** from the repository root: `go run ./cmd/armite`.
2. **Hosts entries**, unless your resolver answers `*.localhost`:

   ```text
   127.0.0.1  management.localhost
   127.0.0.1  login.localhost
   127.0.0.1  graph.localhost
   ```

3. **The CA**: `export SSL_CERT_FILE=$HOME/.armite/ca.pem`.

## Run it

```bash
terraform init
terraform apply -var in_group=false
```

Seven resources. The service principal has Reader and nothing else:
log in as it and try a write.

```bash
az login --service-principal -u "$(terraform output -raw client_id)" \
  -p "$(terraform output -raw client_secret)" --tenant "$(terraform output -raw tenant_id)"
az group list -o table              # Reader reads
az group create -n app -l eastus    # AuthorizationFailed
```

Now put it in the group, which holds Contributor:

```bash
terraform apply
az group create -n app -l eastus    # succeeds, on the token it already had
terraform plan                      # No changes
```

Each user, group and service principal takes about twenty seconds to
create: the provider waits for a replication Armite does not have.
`terraform destroy` removes everything.

What the directory serves and what it does not:
<https://armite.cloud/directory>.
