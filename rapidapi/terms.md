# Domain Intelligence API: Terms of Use

**Last updated:** 2026-12-13

## 1. Service
Domain Intelligence API ("the Service") is a read-only HTTP API that returns public information about internet domain names: DNS records, SSL/TLS certificates, WHOIS/RDAP registration data, subdomains, and email security (SPF, DMARC and DKIM).

The Service is run by OTI Labs (Osiris Technical Institute, "we", "us"). By subscribing through RapidAPI you ("the Subscriber") agree to these Terms, to RapidAPI's Terms of Service, and to our general Terms of Service at https://oti-labs.com/terms. Where they differ on use through RapidAPI, these Terms apply.

## 2. Permitted Use
You may query the Service for:
- Security research and threat-intelligence enrichment
- Fraud and phishing investigation
- IT asset inventory and attack-surface monitoring
- Domain due diligence and brand protection
- Educational and journalistic research
- Integration into your own products, within your plan quota

## 3. Prohibited Use
You must not use the Service to:
- Conduct or facilitate unauthorized access to third-party systems
- Build a competing aggregation product that resells substantially the same dataset
- Circumvent rate limits, plan quotas or authentication
- Send queries at a rate or volume that degrades the Service for other Subscribers
- Process personal data in violation of applicable privacy law (GDPR, CCPA, etc.)

## 4. Data Sources and Accuracy
All data comes from public sources: DNS resolvers; RDAP (rdap.org, the IANA bootstrap and registry servers) with port-43 WHOIS as a fallback; passive DNS and Certificate Transparency sources and DNS brute force for subdomains, with a check of which hosts resolve now (live) and which were only seen before (historical); live TLS handshakes with the queried host and its live subdomains; and, for the network behind each address, iptoasn.com's public IP-to-ASN table, kept on our server. Sources can be incomplete, out of date or temporarily unavailable, and we make no warranty as to accuracy, completeness or timeliness.

Results are cached for between 5 minutes and 24 hours depending on the data: DNS 5 minutes, WHOIS and email security 1 hour, SSL 6 hours, subdomains 24 hours.

## 5. Availability
We aim to keep the Service available at all times but offer no formal SLA. Maintenance and outages at upstream sources can affect results.

## 6. Billing, Refunds and Price Changes
Billing for RapidAPI plans is handled by RapidAPI, and refunds and chargebacks follow RapidAPI's marketplace terms. We will give at least 30 days' notice of price changes; current subscriptions keep their price until the end of the billing period.

## 7. Suspension
We may suspend or end access for a violation of these Terms, fraudulent payment, or use we reasonably believe to be malicious. Where we reasonably can, we will tell you first.

## 8. Liability
The Service is provided "as is" and "as available". To the extent the law allows, our total liability for any claim about the Service is limited to the greater of what you paid for it in the 12 months before the claim or US$50.

## 9. Law
These Terms are governed by the laws of Ontario and the federal laws of Canada that apply there.

## 10. Changes to These Terms
We may update these Terms from time to time. Material changes will be announced in the API listing description.

## 11. Contact
Support, billing questions and security reports: support@oti-labs.com
