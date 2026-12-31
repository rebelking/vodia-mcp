# Third-party notices

Vodia MCP uses the open source packages below. Each one keeps its own license
and copyright. They are downloaded from npm during installation, and each
package includes its own license text in `node_modules`.

| Package | Used for | License |
|---|---|---|
| @modelcontextprotocol/sdk | Connecting to AI apps | MIT |
| express | Web server | MIT |
| zod | Checking input | MIT |
| bcryptjs | Protecting passwords | BSD-3-Clause |
| qrcode | Drawing the QR code for the authenticator app | MIT |
| yaml | Reading the Vodia API description | ISC |
| @aws-sdk/* | AWS features | Apache-2.0 |
| mmdb-lib | Reads the IP location files | MIT |

These packages bring in others, under the MIT, ISC, BSD, 0BSD and Apache-2.0
licenses.

The installer also sets up Node.js (MIT) and Caddy (Apache-2.0) as separate
programs, under their own licenses.

The server downloads the DB-IP Lite country and network files, which are not in this
repository: [IP Geolocation by DB-IP](https://db-ip.com), under the Creative Commons
Attribution 4.0 International License.

The threat check uses the DROP lists of [The Spamhaus Project](https://www.spamhaus.org/drop/), which the server
downloads itself under Spamhaus' terms, and, with your own key, [AbuseIPDB](https://www.abuseipdb.com) and
[DB-IP](https://db-ip.com). Your use of a key is under that service's terms.

## Names and trademarks

The MIT License covers the code in this repository. It does not give permission to
use the Vodia name or logo. Other product names, including Claude, ChatGPT, Codex, Grok, Google,
Microsoft and Amazon Web Services, belong to their owners.

A Vodia PBX is a separate product with its own license.
