# Verified Vodia REST actions and write payloads

This document records Vodia REST request shapes that have been verified from
official documentation, live PBX reads, or reviewed Vodia administrator-portal
captures. It is intended as training material for another AI or administrator.

Do not copy PBX cookies, authorization headers, API passwords, phone serial
numbers, or provisioning credentials into prompts, logs, examples, or tickets.

## Safety model used by the MCP

1. A typed planner validates the tenant, target, and required fields.
2. Planning does not change the PBX.
3. The plan returns an exact confirmation phrase, and a person approves the change
   at `/approve`.
4. `apply_vodia_change` accepts only the unchanged, unexpired, single-use plan
   and exact confirmation phrase.
5. The MCP performs a verification read after applying the action.

## Provision a tenant MAC entry

```http
POST /rest/domain/{domain}/macs
Content-Type: application/json
```

```json
{
  "mac": "000413910461",
  "vendor": "Polycom",
  "model": "VVX450",
  "siptrans": "tls",
  "prov_t38": "true",
  "refresh": "true",
  "name": "Front Desk",
  "extensions": "2009",
  "pin": ""
}
```

Notes:

- MAC addresses are normalized to twelve uppercase hexadecimal characters.
- Vendor and model strings are validated against the live tenant phone catalog.
- `siptrans`: `""`, `"tls"`, `"tcp"`, or `"udp"`.
- `prov_t38`: `""`, `"true"`, or `"false"`.
- `refresh`: `""`, `"true"`, or `"false"`.
- The full Yealink serial number is mapped to the legacy wire field `pin` and is
  always treated as secret. Do not supply a serial number for Fanvil phones.

## Provision a Fanvil phone through the portal workflow

```http
POST /rest/system/prov_phones
Content-Type: application/json
```

```json
{
  "mac": "0C383E15C577",
  "pin": "",
  "vendor": "Fanvil",
  "model": "V64",
  "ip": "",
  "extension": "2003",
  "name": "Fanvil",
  "siptrans": "",
  "prov_t38": "",
  "domain": "pbx.example.com"
}
```

Fanvil does not require a serial ID in this workflow.

## Trigger phone provisioning

Verified from the tenant MAC portal on Vodia PBX 70.5:

```http
GET /rest/domain/{domain}/check-sync?mac={MAC}&reboot=false
```

Expected JSON response:

```json
true
```

MCP planner: `plan_trigger_mac_provisioning`.

## Trigger phone reboot/resync

Verified from the tenant MAC portal and PBX logs on Vodia PBX 70.5:

```http
GET /rest/domain/{domain}/check-sync?mac={MAC}&reboot=true
```

Expected JSON response:

```json
true
```

The PBX log reported `Resync device initiated`; the phone subsequently fetched
its generated configuration. This can interrupt an active phone call.

MCP planner: `plan_trigger_mac_reboot`.

## Read provisioning history

```http
GET /rest/domain/{domain}/generated?mac={MAC}
```

Representative response shape:

```json
{
  "count": 1,
  "pairing": 0,
  "history": [
    {
      "id": 285,
      "from": "192.0.2.10",
      "header": "[REDACTED WHEN AUTHORIZATION IS PRESENT]",
      "filename": "phone.cfg",
      "transport": "https",
      "template": "vendor_common.txt",
      "encoding": "ascii",
      "size": 39784
    }
  ]
}
```

MCP reader: `get_mac_provisioning_history`.

## Clear provisioning history

Verified from the tenant MAC portal on Vodia PBX 70.5:

```http
GET /rest/domain/{domain}/generated?mac={MAC}&reset=1
```

This clears generated-file history for the selected MAC. It does not delete the
MAC entry, phone, extension, button profile, or tenant.

MCP planner: `plan_clear_mac_provisioning_history`.

## Change phone buttons

The list of an extension's phones comes from `GET /rest/user/{account}/buttons`. The buttons of one phone need a
second read: `GET /rest/user/{account}/buttons?mac=<MAC>` (or `?ipei=` for a DECT handset). It gives the buttons
that are set, every button the model has, and the types each may be.

```http
POST /rest/user/{account}/buttons
Content-Type: application/json
```

```json
{
  "mac": "0004F2C785BE",
  "template": "0",
  "buttons": { "buttons": [
    { "type": "extension", "number": "vpk.2", "name": "VPK", "sort": 2, "group": 1, "mode": "9", "parameter": "2002" },
    { "type": "private", "number": "vpk.3", "name": "VPK", "sort": 3, "group": 1, "mode": "9" }
  ] }
}
```

Seen on the Buttons page of PBX 70.10. Saving replaces every button of that one phone, so a button that is left out
is erased. An extension can have more than one phone, each with its own buttons.

MCP planners: `plan_change_extension_buttons` changes only the buttons named and keeps the rest;
`plan_set_extension_buttons` with `replace_all: true` replaces them all.

## Assign a DID

```http
POST /rest/domain/{domain}/did
Content-Type: application/json
```

```json
{
  "cmd": "assign",
  "assign": "2009",
  "did": "+16175550100",
  "outbound": true
}
```

MCP planner: `plan_assign_did`. The planner reads the DID list first and blocks
assignment when the number is already assigned to a different extension.

## Not yet verified

The following portal menu actions remain intentionally unsupported until their
exact network requests are captured:

- Start Pairing—the observed `pair=read` request only reads availability/state;
  it does not prove the action that opens pairing.
- Update Cloud Provisioning (`rps`).

Never guess these request shapes from their HTML option values.


## Predefined trunk creation (0.14.5)

Verified Vodia 70.6.beta portal traffic shows that a tenant trunk is created by
POSTing the complete trunk object to `/rest/domain/{domain}/domain_trunks`
without the `trunk` query parameter. The response is the numeric trunk id.

The Microsoft Teams wrapper requires an explicit FQDN and builds the captured
Vodia Teams defaults, including `type=options`, Microsoft PSTN Hub outbound
proxy, Teams headers, allowed-address ranges, TLS Contact header, and
`teams=true`. If the FQDN is absent, no plan is created. The tool returns the
question that the client must ask the administrator.

Creation remains a two-step operation: `plan_create_predefined_trunk` followed
by `apply_vodia_change` with the exact confirmation.


## Amazon Chime predefined trunk

Verified from a Vodia 70.6.beta portal HAR captured 2026-09-11. Creation uses:

`POST /rest/domain/{domain}/domain_trunks`

Core template fields:

- `name`: `Amazon Chime` by default
- `type`: `options`
- `reg_registrar`: user-supplied Voice Connector hostname
- `outbound_proxy`: `sip:<voice-connector-host>;transport=tls`
- `reg_user` and `reg_account`: user-supplied SIP username/account
- `reg_pass`: user-supplied SIP password (always redacted in previews/audit)
- `dids`: optional DID list containing the supplied DID
- `country_code`: `1`
- `glob`: `plus`
- `hf`: `{from}`
- `hru`: `{request-uri}`
- `ht`: `{to}`
- `dial_extension`: `!`
- `aadr`: defaults to the captured `3.80.16.0/23 99.77.253.0/24` unless overridden

The assistant must ask for missing required inputs rather than inventing them.

## Phone template parameters

Captured from the extension's Template Parameter page on PBX 70.10. Only the parameter that changed is sent, and
the value replaces the whole parameter, so read it first and send the other lines back with it.

```
POST /rest/user/{extension}@{tenant}/parameters     one extension
POST /rest/domain/{tenant}/parameters               whole tenant (same request, not captured yet)

{ "name": "yealink-general", "value": "features.io.account = 1\nfeatures.io.call_timeout = 0" }
```

`GET` on the same path lists all parameters: `override` is true when the value is set at that level, and `default`
is what it takes over from the level above.

MCP planner: `plan_template_parameter` keeps the other lines. Card: `show_template_parameters`.
