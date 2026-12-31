# SENTINEL-X Test Website

Open /test-site.html after signing in. This authenticated companion page tests the real website telemetry pipeline.

## Test flow
1. Select Register / connect test website. It registers the current origin to your signed-in account.
2. Generate page views using the Home, Products and Contact buttons.
3. Generate five simulated failed login events, then one simulated successful login.
4. Refresh Website Intelligence and inspect visitor counts, login activity, alerts and block recommendations.
5. Open Global IP Map.

The test login endpoint requires the signed-in owner session, checks that the site belongs to that account and that the request Origin matches the registered site. It derives the IP from the server-observed connection and accepts only login_success/login_failure. It never accepts a caller-supplied IP.

## Limitations
- Login outcomes are simulated; they are not real customer authentication attempts.
- Map markers require a lawfully obtained offline GeoLite2 City database. Private/loopback IPs are not mapped; location is approximate.
- Block recommendations are not enforced by a firewall or WAF.
- Use this test page only in your own SENTINEL-X workspace.
