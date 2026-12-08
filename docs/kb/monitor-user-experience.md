# How to monitor user experience

Track tunnel round-trip time (RTT), packet loss, and DNS latency for every enrolled device and Edge so you can tell whether slowness comes from a user's local network or an Edge.

**Who:** Tenant admin (role: `admin`, `policy-editor`, or `viewer`)
**Before you start:**

- Sign in to the admin portal with a token for your tenant.
- Ensure devices are enrolled and connected to an Edge so they send experience probes with their flow reports.

## Steps

1. Open **Experience** in the navigation menu.
2. Select a **Period** from the dropdown: **1 hour**, **24 hours** (default), **7 days**, or **30 days**.
3. Review the summary tiles at the top:
   - **Devices measured:** Number of distinct devices that reported probes in the selected period.
   - **Median RTT p50:** Median of the 50th-percentile RTT across reported device-Edge pairs.
   - **Rows with loss > 2%:** Number of device-Edge rows experiencing more than 2% packet loss.
4. Optionally type in **Filter by device name** to focus on one user's device.
5. Inspect the table columns for each **Device** and **Edge** pair:
   - **Samples:** Number of probe samples received.
   - **RTT p50** and **RTT p95:** Median and 95th-percentile round-trip time to the Edge (in ms).
   - **Loss:** Packet loss percentage.
   - **DNS p50:** Median DNS resolution latency through the tunnel resolver (in ms).
   - **Last sample:** Timestamp of the most recent probe.
6. Click **Refresh** in the top action bar to reload immediately.

## Check that it works

1. Compare a device's **RTT p50**, **Loss**, and **DNS p50** across the table.
2. If you need programmatic access, query the Admin API directly: `GET /v1/admin/tenants/{t}/experience?since=<unix-seconds>&device=<device-id>`.

## If something goes wrong

- **`No digital experience data for this period`:** No connected devices reported probes in the selected window. Select a longer **Period** (such as **7 days**) or check **Devices** to verify devices are online.
- **High RTT or loss for one device on one Edge only:** Compare other devices on the same Edge. If other devices are healthy, the issue is on that user's local network path rather than the Edge.
- **High DNS p50 while RTT p50 is low:** The delay is in upstream DNS resolution or a slow conditional forwarder rather than the WireGuard tunnel. Check **DNS** forwarders and the Edge's `-upstream-dns` server.
- **Older experience samples are missing:** Experience samples follow your tenant's **Experience samples (days)** retention setting (default 7 days). See [How to set how long flows and experience data are kept](set-data-retention.md).

## Related

- [How to review activity, security events and the audit log](review-activity-and-audit.md)
- [How to set how long flows and experience data are kept](set-data-retention.md)
- [Activity, events and audit](../admin/activity.md)
- [Monitoring](../operations/monitoring.md)
