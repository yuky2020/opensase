# How-to articles

Step-by-step articles for admins, operators and users: how to do each task in the portal or with `opensasectl`, how to check it worked, and what to do when it does not. For background, see the [admin guide](../admin/index.md), the [operations guide](../operations/monitoring.md) and the [use cases](../use-cases.md).

## Get started (operators)

- [How to create a tenant and its first admin](create-a-tenant.md)
- [How to deploy OpenSASE with Docker Compose](deploy-with-docker-compose.md)
- [How to deploy OpenSASE on Kubernetes](deploy-on-kubernetes.md)
- [How to run the Control Plane on PostgreSQL with several replicas](use-postgresql-and-replicas.md)
- [How to add an Edge](add-an-edge.md)
- [How to run a Private Edge for one tenant](run-a-private-edge.md)
- [How to load country and ASN data for geo rules](load-country-and-asn-data.md)
- [How to verify a release download](verify-a-download.md)

## Users, sign-in and devices

- [How to add users and groups](add-users-and-groups.md)
- [How to set up OpenID Connect sign-in](set-up-oidc-sign-in.md)
- [How to set up SAML 2.0 sign-in](set-up-saml-sign-in.md)
- [How to sync users and groups with SCIM 2.0](sync-users-with-scim.md)
- [Receive security events from your identity provider](receive-identity-provider-events.md)
- [How to give someone admin access](give-admin-access.md)
- [How to create and manage local users](create-local-users.md)
- [How to create a provisioning key](create-a-provisioning-key.md)
- [How to let users enroll devices with SSO](enroll-devices-with-sso.md)
- [How to revoke a lost or stolen device](revoke-a-device.md)
- [How to remove a device and revoke it](remove-a-device.md)
- [How to manage client updates](manage-client-updates.md)
- [How to check device posture](check-device-posture.md)

## Access policy

- [How to write firewall rules](write-firewall-rules.md)
- [How to test a policy](test-a-policy.md)
- [How to compare and restore policies](compare-and-restore-policies.md)
- [How to confirm a policy change or undo it automatically](confirm-policy-changes.md)
- [How to require a recent sign-in for sensitive apps](require-a-recent-sign-in.md)
- [How to block or allow traffic by country or ASN](block-countries-and-networks.md)
- [How to turn on intrusion prevention](turn-on-intrusion-prevention.md)
- [How to control apps per network on Android](control-apps-per-network.md)
- [How to let users add their own rules](let-users-add-their-own-rules.md)
- [How to allow device-to-device traffic](allow-device-to-device-traffic.md)
- [How to reach printers and file shares while connected](reach-printers-and-shares-while-connected.md)

## DNS and web security

- [How to filter DNS and block web categories](filter-dns-and-web-categories.md)
- [How to enforce SafeSearch and restricted video modes](enforce-safesearch.md)
- [How to add custom or built-in blocklists](add-custom-blocklists.md)
- [How to set up internal DNS](set-up-internal-dns.md)
- [How to turn on TLS inspection](turn-on-tls-inspection.md)
- [How to block URL paths and HTTP methods and inject headers](block-urls-and-uploads.md)
- [How to let users read risky sites without sending data to them](browse-risky-sites-read-only.md)
- [How to open risky sites in an isolated browser](isolate-risky-sites.md)
- [How to block or restrict newly registered and unknown domains](block-newly-registered-domains.md)
- [How to control SaaS apps and find shadow IT](control-saas-apps.md)

## Data protection

- [How to prevent data leaks with DLP](prevent-data-leaks-with-dlp.md)
- [How to protect specific records with exact data match](protect-records-with-exact-data-match.md)
- [How to scan uploads and downloads for malware](scan-files-for-malware.md)

## Private apps and networks

- [How to publish a private app through a Connector](publish-a-private-app.md)
- [How to send traffic out through a Connector](send-traffic-out-through-a-connector.md)
- [How to send traffic out through a site](send-traffic-out-through-a-site.md)
- [How to publish a UDP app](publish-a-udp-app.md)
- [How to connect a server subnet with the Workload Gateway](connect-a-workload-subnet.md)
- [How to connect a branch office](connect-a-branch-office.md)
- [How to connect sites with the same subnet](connect-sites-with-the-same-subnet.md)
- [How to run a Branch Connector HA pair](run-a-branch-ha-pair.md)
- [How to use two Internet lines at a branch](use-two-internet-lines-at-a-branch.md)
- [How to use dedicated egress addresses](use-dedicated-egress-addresses.md)

## Logs, privacy and monitoring

- [How to review activity, security events and the audit log](review-activity-and-audit.md)
- [How to monitor user experience](monitor-user-experience.md)
- [How to export flows and audit logs to a SIEM or webhook](export-logs-to-a-siem.md)
- [How to set how long flows and experience data are kept](set-data-retention.md)
- [How to export or erase a user's data](export-or-erase-user-data.md)
- [How to monitor OpenSASE with Prometheus and Grafana](monitor-with-prometheus.md)

## Run and maintain

- [How to upgrade OpenSASE](upgrade-opensase.md)
- [How to back up and restore the Control Plane](back-up-and-restore.md)
- [How to renew and rotate certificates](renew-certificates.md)
- [How to rotate the installation key](rotate-the-installation-key.md)

## For users

- [How to install and set up the Android app](install-the-android-app.md)
- [How to install the Windows client](install-the-windows-client.md)
- [How to install the Linux client](install-the-linux-client.md)
- [How to enroll with your company account](enroll-with-your-company-account.md)
- [How to sign in with a local account](sign-in-with-a-local-account.md)
- [How to enroll with a QR code or a provisioning key](enroll-with-a-qr-code-or-key.md)
- [How to add your own rules and app settings](add-your-own-rules.md)
- [What to do when the app asks you to sign in again](sign-in-again-to-open-an-app.md)
- [How to update the Windows client](update-the-windows-client.md)

## Troubleshooting

- [The client does not connect](troubleshoot-cannot-connect.md)
- [A website is blocked](troubleshoot-website-blocked.md)
- [A private app does not open](troubleshoot-private-app-unreachable.md)
- [Certificate errors in the browser with TLS inspection](troubleshoot-certificate-errors.md)
