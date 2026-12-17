// Builds generated/field-catalog.json: PBX setting names found by reading real objects on a
// PBX 70.10 test system (2026-12-16) that the API catalog (70.3) does not describe.
// Re-run after adding new finds: node scripts/build-field-catalog.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const api = readFileSync(resolve(root, "generated/api-catalog.json"), "utf8");

// Fields per object type, as returned by the PBX for that object. Names only.
const OBJECTS = {
  account: { title: "Extension or any account", plan: "plan_update_account", fields: "first_name display_name email_address shortname pronunciation mb_pin password passw" },
  attendant: { title: "Auto attendant", plan: "plan_update_account", fields: "building dial_plan disabled ename epid google_calendar location max_cdrs need_license param1 param2 param3 pronunciation publish reggrp rf room sani shortname teams_number view_settings" },
  huntgroup: { title: "Hunt group (ring group)", plan: "plan_update_account", fields: "algo allow_redirect conn_sym crm_account cwi ext_blink fra hunt_anonymous_dest ncf rac rat shared st1_dur st1_ext st1_miss st2_dur st2_ext st2_miss st3_dur st3_ext st3_miss st4_ext" },
  queue: { title: "Call queue (ACD)", plan: "plan_update_account", fields: "abandoned_duration abandoned_exception acd_anonymous_dest act0 act1 act2 act3 act4 act5 act6 act7 act8 act9 add_adr add_cmc add_missed algorithm all_agents allow_redirect ani_policy announce_callback autologout callback_dialplan callback_mailbox callback_method callup change_callerid color1 color2 color3 color4 color5 cond1 cond2 cond3 cond4 cond5 contyp crm_account cuco cudis cugap cuma cumt cumw cuto default_wuc delay distribution dndring ecc ecf email_added ext_blink flag0 flag1 flag2 flag3 flag4 flag5 flag6 flag7 flag8 flag9 fra gap_time hangup_policy ignore_login im ipos jump key0 key1 key2 key3 key4 key5 key6 key7 key8 key9 keyf last_adr last_state lastwait max_call_action max_call_dest maxcall minstaff missed_delay missed_duration missed_logout multicall ncf offer_callback parallel_free parallel_ring parm4 parm5 pool1 pool2 pool3 pool4 pool5 posthres prio rate_method rate_redirect rate_trigger readpos readrec readwait recover_time redirect reject require_wuc ringback soap_welcome speed_limit stage_behavior wait_dest wait_time wavfile0 wavfile1 wavfile2 wavfile3 wavfile4 wavfile5 wavfile6 wavfile7 wavfile8 wavfile9" },
  orbit: { title: "Park orbit", plan: "plan_update_account", fields: "destination msg page_account page_duration reminder" },
  conference: { title: "Conference room", plan: "plan_update_account", fields: "compress conflangs intro length limit mod_enter mod_exit numbers record" },
  srvflag: { title: "Service flag", plan: "plan_update_account", fields: "audio1 audio2 ctrlflag fri hol holiday invert menu mode mon sat sound sun thu today tue wed time" },
  callingcard: { title: "Calling card", plan: "plan_update_account", fields: "autodial balthres block_cid callback intern num_id" },
  paging: { title: "Paging group", plan: "plan_update_account", fields: "attach call_first call_mode cdr codec emailstart end_page_audio mode p2p playback record start_page_audio transfer" },
  trunk: { title: "SIP trunk", plan: "plan_update_sip_trunk", fields: "aadr allow_ssrc_change analog ani_emergency ani_regular auth bcp behind_nat cid_update cobusy code codec_count codecs codest concurrent_registration contact_hdr dial_extension dir dtmf dtmf_mode earlymedia failover fraction from_source from_user hcv hd hf hpai hppi hpr hrpi hru ht ice icid identity ignore_18x_sdp info_agent interoffice minimum minor other_headers outbound_proxy pcap pidflo prack prefix reg_account reg_display reg_keep reg_registrar reg_user reinvite remote_party request_timeout require reregister_dns rfcrtp ring180 rtcpmode rtcpxr rtp_begin rtp_end send_email sip_port spam staadr status stir teams tel trusted use_epid use_history use_uuid user_defined_hdr uuid wrtc_dest_name wrtc_dest_number" },
  tenant: { title: "Tenant settings", plan: "plan_update_tenant_settings", fields: "contact_format max_blf redirect_annoucement usage use_rates truecnam_provider truecnam_hostname truecnam_username truecnam_password truecnam_timeout" },
};

// Plain-language names and search words for the settings people ask for by name.
const LABELS = {
  mb_pin: ["Voicemail PIN", "voicemail pin mailbox code passcode"],
  password: ["SIP password", "sip password register phone"],
  passw: ["Web login password", "web password login portal"],
  first_name: ["First name", "name"], display_name: ["Last name (display name)", "last name surname family name display name"],
  email_address: ["Email address", "email mail"],
  shortname: ["Short name", "nickname"], pronunciation: ["Name pronunciation", "say name"],
  algorithm: ["Queue ring strategy", "ring order strategy distribution longest idle"],
  distribution: ["Queue call distribution", "ring order strategy"],
  maxcall: ["Most calls waiting in the queue", "queue limit capacity"],
  max_call_action: ["What happens when the queue is full", "queue full overflow"],
  max_call_dest: ["Where calls go when the queue is full", "queue full overflow destination"],
  wait_time: ["Longest time a caller waits", "queue wait limit timeout"],
  wait_dest: ["Where callers go after the wait limit", "queue timeout overflow destination"],
  minstaff: ["Minimum agents needed", "queue staffing"],
  autologout: ["Log agents out automatically", "queue agent logout"],
  offer_callback: ["Offer callback to waiting callers", "queue callback"],
  ani_policy: ["Caller ID used for queue calls", "ani caller id policy"],
  hangup_policy: ["Queue hang-up behavior", "queue hangup"],
  ringback: ["Queue ringback", "queue ringing tone music"],
  algo: ["Hunt group ring order", "ring strategy sequential parallel"],
  allow_redirect: ["Allow members to forward calls", "redirect forward"],
  st1_ext: ["Hunt group step 1 destination", "step stage escalation"], st1_dur: ["Hunt group step 1 time", "step stage"], st1_miss: ["Hunt group step 1 missed", "step stage"],
  st2_ext: ["Hunt group step 2 destination", "step stage escalation"], st3_ext: ["Hunt group step 3 destination", "step stage escalation"], st4_ext: ["Hunt group step 4 destination", "step stage escalation"],
  destination: ["Park orbit timeout destination", "park return"], reminder: ["Park reminder", "park return"], msg: ["Park message", "park announcement"],
  mod_enter: ["Moderator enters", "conference moderator"], mod_exit: ["Moderator leaves", "conference moderator"],
  intro: ["Conference intro", "conference announcement"], limit: ["Conference participant limit", "conference max people"], record: ["Record", "recording"],
  holiday: ["Service flag holiday", "schedule time"], mode: ["Mode", "manual automatic schedule"], menu: ["Service flag menu", "ivr"],
  call_mode: ["Paging call mode", "page intercom"], codec: ["Paging codec", "page audio"],
  truecnam_hostname: ["TrueCNAM server", "caller name lookup cnam"], truecnam_username: ["TrueCNAM user", "caller name lookup cnam"],
  truecnam_password: ["TrueCNAM password", "caller name lookup cnam"], truecnam_provider: ["TrueCNAM provider", "caller name lookup cnam"],
  reg_registrar: ["Trunk registrar", "sip trunk register provider server"], outbound_proxy: ["Trunk outbound proxy", "sip trunk proxy"],
  reg_account: ["Trunk registration account", "sip trunk register username"], reg_user: ["Trunk registration user", "sip trunk register username"],
  auth: ["Trunk password", "sip trunk register password secret"], codecs: ["Trunk codecs", "sip trunk audio codec"],
  dtmf_mode: ["Trunk DTMF mode", "sip trunk dtmf rfc2833 inband info"], dial_extension: ["Trunk dial extension", "sip trunk destination"],
  prefix: ["Trunk dial prefix", "sip trunk digits"], behind_nat: ["Trunk behind NAT", "sip trunk nat"], stir: ["Trunk STIR/SHAKEN", "sip trunk caller id attestation"],
  max_blf: ["Most BLF buttons", "busy lamp field"], use_rates: ["Use call rates", "billing"], usage: ["Usage tracking", "billing"],
};
const SECRET = /pass|(^|_)pin$|token|secret|(^|_)key$|pwd|^auth$/i;
const pretty = (name) => name.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());

const fields = {};
for (const [type, spec] of Object.entries(OBJECTS)) {
  for (const name of spec.fields.split(" ")) {
    const label = LABELS[name];
    const entry = (fields[name] ||= { field: name, label: label?.[0] || pretty(name), words: label?.[1] || "", secret: SECRET.test(name), inApiCatalog: api.includes(`"${name}"`), objects: [] });
    entry.objects.push({ type, title: spec.title, plan: spec.plan });
  }
}
const out = { generatedFrom: "PBX 70.10 test system, objects read 2026-12-16", fields: Object.values(fields).sort((a, b) => a.field.localeCompare(b.field)) };
writeFileSync(resolve(root, "generated/field-catalog.json"), JSON.stringify(out, null, 1) + "\n");
console.log(`${out.fields.length} fields written`);
