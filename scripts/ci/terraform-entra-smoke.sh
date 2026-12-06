#!/usr/bin/env bash
# The identity example against a running server, in a copy so the
# example directory stays clean. Terraform's azuread provider creates an
# application, a service principal with a secret, a user and a group;
# azurerm assigns the roles. The new principal then logs in with the
# secret Terraform holds: outside the group it is refused a write, in
# the group it is allowed, and a plan after the apply finds nothing to
# change. About two minutes: the azuread provider waits for a
# replication Armite does not have.
set -euo pipefail
CI_DIR="${CI_DIR:-/tmp/armite-ci}"
export SSL_CERT_FILE="$CI_DIR/home/ca.pem"
SUB=/subscriptions/22222222-2222-2222-2222-222222222222
TENANT=11111111-1111-1111-1111-111111111111
rm -rf "$CI_DIR/tf-entra" && cp -r examples/terraform-entra "$CI_DIR/tf-entra" && cd "$CI_DIR/tf-entra"

ok() { echo "ok  $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }
# status prints the HTTP status of one ARM request made as the new principal.
status() {
    local method=$1 path=$2 body=${3:-}
    curl -sS -o /dev/null -w '%{http_code}' --cacert "$SSL_CERT_FILE" -X "$method" \
        -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' ${body:+-d "$body"} \
        "https://management.localhost:8443$SUB$path"
}
# login gets an ARM token for the principal Terraform created.
login() {
    TOKEN=$(curl -sS --cacert "$SSL_CERT_FILE" -X POST \
        "https://login.localhost:8443/$TENANT/oauth2/v2.0/token" \
        -d grant_type=client_credentials -d scope=https://management.azure.com/.default \
        -d "client_id=$(terraform output -raw client_id)" \
        --data-urlencode "client_secret=$(terraform output -raw client_secret)" |
        sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
    [ -n "$TOKEN" ] || fail "the principal Terraform created cannot log in"
}

terraform init -input=false >/dev/null
echo "--- apply with the service principal outside the group"
terraform apply -input=false -no-color -auto-approve -var in_group=false > apply1.log 2>&1 ||
    { cat apply1.log; fail "the first apply"; }
ok "$(grep -o 'Resources: .*' apply1.log | tail -1)"
login
[ "$(status GET '/resourcegroups?api-version=2021-04-01')" = 200 ] || fail "Reader cannot list resource groups"
[ "$(status PUT '/resourcegroups/tf-made?api-version=2021-04-01' '{"location":"eastus"}')" = 403 ] ||
    fail "Reader was allowed to create a resource group"
ok "the new principal logs in, reads, and is refused a write"

echo "--- apply with it in the group"
terraform apply -input=false -no-color -auto-approve > apply2.log 2>&1 || { cat apply2.log; fail "the second apply"; }
ok "$(grep -o 'Resources: .*' apply2.log | tail -1)"
# Terraform compares what it reads with what it wrote: an empty plan
# says every property came back as it was sent.
terraform plan -input=false -no-color -detailed-exitcode > plan.log 2>&1 ||
    { cat plan.log; fail "the plan after the apply is not empty"; }
ok "a plan after the apply finds nothing to change"
[ "$(status PUT '/resourcegroups/tf-made?api-version=2021-04-01' '{"location":"eastus"}')" = 201 ] ||
    fail "the group's Contributor role did not reach its member"
ok "the group's role reaches the principal, on the token it already had"

echo "--- destroy"
terraform destroy -input=false -no-color -auto-approve > destroy.log 2>&1 || { cat destroy.log; fail "destroy"; }
ok "$(grep -o 'Resources: .*' destroy.log | tail -1)"
echo PASS
