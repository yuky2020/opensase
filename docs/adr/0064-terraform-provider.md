# ADR-0064: Terraform provider

Status: Proposed (2026-12-23). No code before the lead accepts it.

## Context

An organisation that keeps its infrastructure as code wants to review an OpenSASE policy like any
other change: a pull request, a plan, an apply. Today it can script `opensasectl`, but it gets no
plan, and nobody notices when the portal and the files differ.

The Admin API already has what a provider needs: scoped tenant tokens, `GET` and `PUT` for each
object, and `If-Match` on the policy. The policy is **one document**: rules, private apps, DNS,
inspection and lists are saved together.

## Decision

A provider named `opensase`, for Terraform and OpenTofu, that uses only the public Admin API. The
Control Plane does not change, and no contract file changes.

### What it manages

| Step | Resource | API | Notes |
|---|---|---|---|
| 1 | `opensase_policy` | `GET/PUT .../policy` | The whole policy of a tenant |
| 1 | `opensase_site` | `.../sites` | Branch sites |
| 1 | `opensase_retention` | `.../retention` | Data retention |
| 1 | data: `opensase_policy`, `opensase_connectors`, `opensase_sites` | `GET` | Read only |
| 2 | `opensase_oidc`, `opensase_saml` | `.../oidc`, `.../saml` | Needs the choice on secrets below |

Out of scope: devices, users, flows and audit (they are not configuration), and everything that
returns a secret once: provisioning keys, Connector keys, admin tokens and setup links. Terraform
would keep those secrets in its state file.

### The policy is one resource, written as JSON

```hcl
resource "opensase_policy" "main" {
  tenant = "acme"
  json   = file("policy.json") # the format of `opensasectl policy set`
}
```

- One resource per rule would hide the order of the rules, which decides the result, and two
  resources would write the same document at the same time.
- With JSON, a new policy field works on the day the Control Plane supports it. A typed schema would
  be behind after every release.
- The provider compares the meaning, not the text: key order, spaces and default values do not
  appear as a change.

### Safety

- **No silent overwrite.** An apply sends `If-Match` with the policy that the plan was made from. If
  somebody saved in the portal meanwhile, it stops and asks for a new plan.
- **Destroy does not open the network.** Destroying `opensase_policy` only removes it from the
  state, with a warning. The policy stays in force. Terraform cannot remove protection by accident.
- **Least privilege.** The token is a tenant token: `policy-editor` is enough for the policy, `admin`
  for sites and retention. The provider does not accept the super-admin token.
- **TLS.** The provider takes the root CA as a file or as text. There is no option to skip
  verification, and it uses the same TLS settings as `opensasectl`.
- **Secrets.** The token comes from `OPENSASE_TOKEN` or a sensitive argument and is never written to
  the state. The OIDC client secret waits for step 2, as a write-only argument.

### Where it lives

The public registry accepts only a public repository named `terraform-provider-<name>`, so the
provider needs its own: `terraform-provider-opensase`, licensed Apache-2.0. It uses the Terraform
Plugin Framework, which HashiCorp recommends for new providers. That adds dependencies, and a
separate repository keeps them out of the main module.

The registry needs each release signed with a GPG key, RSA or DSA. The lead creates the key and
stores it as a CI secret, like the Alpine key.

### Tests

- Unit tests against a fake Admin API: plan, apply, import, a conflict, destroy.
- An acceptance test that starts the published `quickstart` image, applies an example, changes the
  policy through the API, and checks that the next plan shows the difference.

## Alternatives

- **Typed blocks for each rule.** Nicer to read in HCL, but large and always behind the policy
  format. It can come later as a data source that builds the JSON.
- **A generic HTTP provider.** Works today, without a comparison, conflicts or a safe destroy.
- **Only `opensasectl` in CI.** Stays supported. It shows no plan and no difference.

## Consequences

- A second repository, with its own releases, to keep working with each Control Plane version.
- Portal and Terraform can be used together, but whoever uses Terraform for the policy should not
  edit it in the portal: the next plan proposes to undo the change.

## Questions for the lead

1. Create the public repository `terraform-provider-opensase`?
2. Is a policy in JSON right for the first version?
3. Is it right that destroy leaves the policy in force?
