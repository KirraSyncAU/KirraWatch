#!/usr/bin/env python3
"""KirraWatch — monitor any firewall, router or server log in plain English.

Enterprise-grade SIEM / SOC, simplified: Investigate, Cases, Agent Actions,
consent-first auto-patch and weekly reports. Python standard library only.
Universal ingestion auto-detects common log formats, normalises every event
to one schema, stores unknown raw messages for search, and serves a dashboard
with stats, search and simple alert rules.

First-run setup wizard (/setup): create your own admin login, or
explicitly continue without login on a trusted LAN only. Do not
port-forward the dashboard. Behind KirraNAS its gatekeeper is in front.
"""
import argparse, base64, csv, struct, hashlib, hmac, html, io, ipaddress, json, os, queue, random, re, secrets, shutil, smtplib, socket, sqlite3, ssl, string, subprocess, sys, threading, time
from email.message import EmailMessage
from email.utils import formataddr
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
APP_VERSION = "0.6.2"  # keep in sync with VERSION + kirranas-app.json

# Kirra Build SOP login standard (eye/strength/Essential Eight/status colours/
# Forgot+SSO/theme/favicon/in-app modal+recovery codes). Rasel approved 31 Dec 2026.
LOGIN_SOP_JS = r'''<script>
/* Kirra Build SOP login standard (Rasel approved 31 Dec 2026): password eye +
   strength, Essential Eight, fixed status colours, Forgot/SSO, theme, favicon,
   in-app modal + recovery codes copy/download/print. No browser popups. */
(function(){if(window.__kirraLoginSop)return;window.__kirraLoginSop=1;
function escK(s){return String(s??'').replace(/[&<>\"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
window.escK=escK;
function kirraModal(html){return new Promise(res=>{document.querySelectorAll('.kirra-modal').forEach(e=>e.remove());
 const w=document.createElement('div');w.className='kirra-modal';w.setAttribute('role','dialog');w.setAttribute('aria-modal','true');
 w.style.cssText='position:fixed;inset:0;background:rgba(0,0,0,.55);display:grid;place-items:center;z-index:9999;padding:16px';
 w.innerHTML='<div style="background:#241a45;color:#f3efff;border:1px solid #4a3a7d;border-radius:14px;padding:20px;max-width:520px;width:100%;max-height:88vh;overflow:auto;text-align:left">'+html+'</div>';
 document.body.appendChild(w);const f=w.querySelector('button,input');if(f)f.focus();res(w)})}
function kirraClose(){const w=document.querySelector('.kirra-modal');if(w)w.remove()}
async function kirraAlert(msg){msg=String(msg??'');
 const codes=msg.match(/[A-Z0-9]{4,}-[A-Z0-9]{4,}(?:-[A-Z0-9]{4,})*/g);
 if(/recovery codes/i.test(msg)&&codes&&codes.length>=3)return kirraRecoveryModal(codes);
 const w=await kirraModal('<h3>ℹ️ Kirra</h3><p style="white-space:pre-wrap">'+escK(msg)+'</p><button class=btn id=kmOk>OK</button>');
 return new Promise(r=>{w.querySelector('#kmOk').onclick=()=>{kirraClose();r(true)}})}
async function kirraRecoveryModal(codes){
 const w=await kirraModal('<h3>🔑 Save your recovery codes</h3>'
 +'<p>🧭 Shown <b>ONCE</b> — each code works once if you forget your password or lose 2FA. Store them securely (password manager or printed copy). No backdoor, no default password.</p>'
 +'<pre id=kmCodes style="font-size:16px;line-height:1.7">'+codes.join('\n')+'</pre>'
 +'<p><button class=btn id=kmMask>🙈 Hide codes</button> <button class=btn id=kmCopy>📋 Copy</button> '
 +'<button class=btn id=kmDl>⬇️ Download .txt</button> <button class=btn id=kmPrint>🖨 Print</button></p>'
 +'<label><input type=checkbox id=kmSaved> I have saved these recovery codes securely</label>'
 +'<p><button class=btn id=kmOk disabled>Continue</button></p>');
 let masked=false;const pre=w.querySelector('#kmCodes');
 w.querySelector('#kmMask').onclick=e=>{masked=!masked;
  pre.textContent=masked?codes.map(()=>'••••-••••-••••').join('\n'):codes.join('\n');
  e.target.textContent=masked?'👁 Show codes':'🙈 Hide codes'};
 w.querySelector('#kmCopy').onclick=async()=>{try{await navigator.clipboard.writeText(codes.join('\n'));
  w.querySelector('#kmCopy').textContent='✓ Copied'}catch(e){w.querySelector('#kmCopy').textContent='Copy failed — use Download'}};
 w.querySelector('#kmDl').onclick=()=>{const a=document.createElement('a');
  a.href='data:text/plain;charset=utf-8,'+encodeURIComponent('Kirra recovery codes — keep private, each works once\n\n'+codes.join('\n'));
  a.download='kirra-recovery-codes.txt';a.click()};
 w.querySelector('#kmPrint').onclick=()=>{const p=window.open('','_blank');
  p.document.write('<h1>Kirra recovery codes</h1><p>Keep private. Each code works once.</p><pre style="font-size:18px">'+codes.join('\n')+'</pre>');p.document.close();p.print()};
 const ok=w.querySelector('#kmOk');
 w.querySelector('#kmSaved').onchange=e=>ok.disabled=!e.target.checked;
 return new Promise(r=>{ok.onclick=()=>{kirraClose();r(true)}})}
async function kirraConfirm(msg){const w=await kirraModal('<h3>⚠ Are you sure?</h3><p style="white-space:pre-wrap">'+escK(msg)+'</p><button class=btn id=kmYes>Yes, continue</button> <button class=btn id=kmNo>Cancel</button>');
 return new Promise(r=>{w.querySelector('#kmYes').onclick=()=>{kirraClose();r(true)};
  w.querySelector('#kmNo').onclick=()=>{kirraClose();r(false)}})}
async function kirraPrompt(msg,def){const w=await kirraModal('<h3>✏️ Kirra</h3><p>'+escK(msg)+'</p><input id=kmIn style="width:100%" value="'+escK(def||'')+'"><p><button class=btn id=kmOk>OK</button> <button class=btn id=kmNo>Cancel</button></p>');
 return new Promise(r=>{w.querySelector('#kmOk').onclick=()=>{const v=w.querySelector('#kmIn').value;kirraClose();r(v)};
  w.querySelector('#kmNo').onclick=()=>{kirraClose();r(null)}})}
function kirraConfirmSubmit(ev,msg){const f=ev.target;
 if(f.dataset.kirraConfirmed)return true;ev.preventDefault();
 kirraConfirm(msg).then(ok=>{if(ok){f.dataset.kirraConfirmed=1;f.requestSubmit()}});return false}
window.kirraAlert=kirraAlert;window.kirraConfirm=kirraConfirm;window.kirraPrompt=kirraPrompt;
window.kirraRecoveryModal=kirraRecoveryModal;window.kirraConfirmSubmit=kirraConfirmSubmit;
function essential8Card(){return '<div class="card kirra-e8" style="margin-top:12px;text-align:left"><h3>🛡 Essential Eight recommendation</h3>'
 +'<p>🧭 <b>Recommended for every Kirra install:</b> strong unique password (12+), turn on <b>2FA</b> after first login, save recovery codes, keep updates on, use a separate admin account, restrict admin rights, application control, macro settings, user hardening and regular backups.</p>'
 +'<p><span style="background:#1d7a3a;color:#fff;border-radius:6px;padding:2px 8px;font-weight:700">Good</span> '
 +'<span style="background:#e8b33d;color:#241a00;border-radius:6px;padding:2px 8px;font-weight:700">Caution</span> '
 +'<span style="background:#c62828;color:#fff;border-radius:6px;padding:2px 8px;font-weight:700">Bad</span> '
 +'<span style="background:#1565c0;color:#fff;border-radius:6px;padding:2px 8px;font-weight:700">Info</span> '
 +'status colours stay the same in every theme.</p></div>'}
window.essential8Card=essential8Card;
function pwEyes(root){(root||document).querySelectorAll('input[type=password]:not([data-eye])').forEach(i=>{
 i.dataset.eye=1;const w=document.createElement('span');
 w.style.cssText='position:relative;display:inline-flex;vertical-align:middle;max-width:100%';
 if(i.parentNode){i.parentNode.insertBefore(w,i);w.appendChild(i)}i.style.paddingRight='38px';
 const b=document.createElement('button');b.type='button';b.textContent='👁';b.title='Show/hide password';
 b.setAttribute('aria-label','Show/hide password');b.className='pweye';
 b.style.cssText='position:absolute;right:4px;top:50%;transform:translateY(-50%);margin:0;padding:2px 6px;background:transparent;border:0;cursor:pointer;font-size:15px;width:auto';
 b.onclick=()=>{i.type=i.type=='password'?'text':'password';b.textContent=i.type=='password'?'👁':'🙈';i.focus()};
 w.appendChild(b);
 if(!/token|secret/i.test((i.id||'')+' '+(i.name||'')+' '+(i.placeholder||''))){
  const m=document.createElement('div');m.className='pwstrength';m.setAttribute('aria-live','polite');
  m.style.cssText='font-size:12px;margin:2px 0 6px;text-align:left';w.after(m);
  const upd=()=>{const v=i.value;let s=0;if(v.length>=8)s++;if(v.length>=12)s++;
   if(/[a-z]/.test(v)&&/[A-Z]/.test(v))s++;if(/\d/.test(v))s++;if(/[^A-Za-z0-9]/.test(v))s++;
   const lab=['','Weak','Fair','Good','Strong','Excellent'][s];
   const col=['#888','#e5484d','#f5a524','#f5d90a','#30a46c','#30a46c'][s];
   m.innerHTML=v?'Password strength: <b style="color:'+col+'">'+lab+'</b> <span style="display:inline-block;width:90px;height:7px;background:#333;border-radius:4px;vertical-align:middle"><i style="display:block;height:7px;border-radius:4px;width:'+(s*20)+'%;background:'+col+'"></i></span> '+(v.length<12?'— 12+ characters recommended (Essential Eight)':'')
    :'Password strength: <b style="color:#888">—</b> <span style="display:inline-block;width:90px;height:7px;background:#333;border-radius:4px;vertical-align:middle"></span> 12+ characters recommended (Essential Eight)'};
  i.addEventListener('input',upd);upd();}
});}
window.pwEyes=pwEyes;
function kirraLoginExtras(){
 /* favicon */
 if(!document.querySelector('link[rel*="icon"]')){const l=document.createElement('link');l.rel='icon';
  l.href='data:image/svg+xml,'+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#3b1d7a"/><text x="32" y="44" font-size="36" text-anchor="middle" fill="#f5c542" font-family="sans-serif" font-weight="bold">K</text></svg>');
  document.head.appendChild(l)}
 /* theme selector (persisted) */
 const applyTheme=t=>{document.documentElement.dataset.kirraTheme=t;
  const bg={kirra:'',dark:'#0d0d12',light:'#f4f1ff',midnight:'#050510',teal:'#062a2a'}[t];
  if(bg)document.body.style.background=bg;else document.body.style.background='';
  document.body.style.color=(t=='light')?'#241547':''};
 let theme='kirra';try{theme=localStorage.getItem('kirra-theme')||'kirra'}catch(e){}
 applyTheme(theme);
 if(!document.querySelector('#themesel,[data-kirra-theme-select]')){
  const host=document.querySelector('header')||document.querySelector('.card,.box,.login,main')||document.body;
  const lab=document.createElement('label');lab.className='chip';lab.title='App theme — status colours stay green/yellow/red/blue in every theme';
  lab.innerHTML='🎨 Theme <select id=themesel data-kirra-theme-select aria-label="Theme">'
   +['kirra|Kirra Purple','dark|Dark','light|Light','midnight|Midnight','teal|Teal']
     .map(o=>{const p=o.split('|');return '<option value='+p[0]+(p[0]==theme?' selected':'')+'>'+p[1]+'</option>'}).join('')+'</select>';
  lab.style.cssText='display:inline-flex;gap:6px;align-items:center;margin:6px 0;font-size:13px';
  host.prepend(lab);
  lab.querySelector('select').onchange=e=>{try{localStorage.setItem('kirra-theme',e.target.value)}catch(x){}applyTheme(e.target.value)}}
 /* login form extras: confirm on setup, Forgot, SSO hint, Essential Eight */
 document.querySelectorAll('form').forEach(f=>{
  const pws=f.querySelectorAll('input[type=password]');
  if(!pws.length||f.dataset.kirraLogin)return;f.dataset.kirraLogin=1;
  const isSetup=/setup/i.test(f.action||'')||/create/i.test(f.textContent||'');
  const main=[...pws].find(i=>/^(password|setupPassword|pw)$/i.test(i.name||i.id||''))||pws[0];
  if(isSetup&&main&&![...pws].some(i=>/confirm|again|repeat|2$/i.test((i.name||'')+(i.id||'')))){
   const c=document.createElement('input');c.type='password';c.name='confirm_password';
   c.placeholder='Confirm password';c.required=true;c.autocomplete='new-password';
   c.setAttribute('aria-label','Confirm password');main.after(c);
   f.addEventListener('submit',e=>{if(c.value!==main.value){e.preventDefault();
    kirraAlert('Passwords do not match — type the same password twice.');c.focus()}},true)}
  if(!/forgot password/i.test(document.body.textContent)){
   const fb=document.createElement('button');fb.type='button';fb.className='btn';fb.textContent='Forgot password?';
   fb.style.cssText='margin:8px 6px 0 0';fb.onclick=()=>kirraAlert(
    'Forgot password?\n\n• Open this app from KirraNAS Installed Apps and Continue with KirraNAS (SSO) if enabled, or ask a KirraNAS admin to reset your login.\n'
    +'• Use a recovery code / 2FA backup code if this app gave you one at setup.\n'
    +'• On the server console/SSH, the owner can reset the admin login (see Help → Account recovery).\n\n'
    +'There is no backdoor and no default password — that protects your data.');
   f.after(fb)}
  if(!/Continue with KirraNAS/i.test(document.body.textContent)&&!/KirraNAS( —| -| sign| login|$)/i.test(document.title)){
   const s=document.createElement('p');s.className='muted';
   s.textContent='Or open from KirraNAS Installed Apps — Continue with KirraNAS (SSO) where enabled.';
   f.after(s)}
  if(!document.querySelector('.kirra-e8')&&!/Essential Eight recommendation/.test(document.body.textContent)){
   const d=document.createElement('div');d.innerHTML=essential8Card();f.after(d)}
 });
 pwEyes();}
try{new MutationObserver(()=>{pwEyes()}).observe(document.body,{childList:true,subtree:true})}catch(e){}
if(document.readyState=='loading')document.addEventListener('DOMContentLoaded',kirraLoginExtras);
else kirraLoginExtras();
})();
</script>
'''
try:
    import agent_downloads as _agent_downloads
except Exception:
    _agent_downloads = None
START_TIME = time.time()
DEFAULT_CONFIG = {
    "web_port": 8767,
    "syslog_port": 5514,
    "syslog_udp": True,
    "syslog_tcp": True,
    "netflow_port": 2055, "netflow_enabled": True, "netflow_flush_seconds": 15,
    "ingestion": {  # universal log receiver guardrails (LAN-only)
        "allowed_sources": [],          # empty = any LAN sender; IPs/CIDRs restrict senders
        "rate_limit_per_minute": 6000,  # per sender IP; excess is dropped + counted in-process
        "max_message_bytes": 65536,
        "sflow_enabled": True, "sflow_port": 6343,
        "snmp_trap_enabled": True, "snmp_trap_port": 1162,
        "api_token": "",                # optional shared secret for /api/ingest; agent token also accepted
    },
    "db_path": "kirrawatch.db",
    "retention_days": 30,
    "webhook_url": "",
    "wazuh": {
        "installed": False,          # set true by the one-click install
        "version": "4.9.2",          # pinned Wazuh version
        "manager_host": "",          # address agents/firewalls use to reach Wazuh
        "dashboard_port": 5601,
        "forward_enabled": False,    # forward parsed events to Wazuh as syslog/CEF
        "forward_host": "127.0.0.1",
        "forward_port": 514,         # Wazuh manager syslog input (UDP)
        "receive_enabled": True,     # receive manager alerts (webhook/syslog/CEF) into KirraWatch
        "webhook_token": "",         # shared secret for /api/wazuh/webhook; set in Integrations GUI
        "passwords": {},             # generated on install; CHANGE-ME: rotate and keep config.json private
    },
    "alerts": {
        "block_rate_per_min": 100, "scan_distinct_ports": 15, "auth_failures": 10,
        "beacon_events": 30, "new_country": True, "high_risk_ports": [23,445,3389,5900,6379,27017],
    },
    "agent": {"token": "", "heartbeat_minutes": 5},  # direct KirraWatch Agent shared secret; set in Integrations GUI
    "auth": {"username": "admin", "password_hash": ""},  # pbkdf2 hash; empty = LAN no-login (demo/dev only)
    "tls": {"enabled": True, "https_port": 9443, "hostname": "kirrawatch.local", "cert_dir": "tls", "extra_sans": []},
    "security": {"session_hours": 12, "require_2fa": False, "require_mfa_privileged": False},  # Require MFA for privileged actions: default off (sample), on recommended
    "kirranas_sso": {"enabled": False, "trusted_proxies": ["127.0.0.1", "::1"], "shared_secret": "",
        "user_header": "X-KirraNAS-User", "groups_header": "X-KirraNAS-Groups",
        "admin_groups": ["admin", "admins"], "login_url": "", "require_sso": False},
    "threat_intel": {"ips": [], "cidrs": [], "source": "manual"},  # MISP/feed import lands here
    "notifications": {  # Kirra standard: email + Telegram + webhook (WhatsApp official API planned)
        "portal_url": "", "master_key": "",
        "email": {"enabled": False, "preset": "gmail", "host": "smtp.gmail.com", "port": 587,
                  "tls": "starttls", "username": "", "password_enc": "", "from_name": "KirraWatch",
                  "from_address": "", "recipients": []},
        "telegram": {"enabled": False, "bot_token_enc": "", "chat_id": ""},
        "webhook": {"enabled": False, "url": "", "secret_enc": ""},
        "whatsapp": {"enabled": False, "status": "planned_official_business_api_only"},
        "events": {"critical_alert": True, "action_needed": True, "case_created": True,
                   "case_closed": True, "patch_done": True, "patch_failed": True, "weekly_report": True},
        "weekly": {"enabled": False, "weekday": 0, "time": "08:00",
                   "channels": {"email": True, "telegram": True, "webhook": True},
                   "last_sent_date": ""},
        "ticketing": {  # send to the user's own ticketing system; reuses SMTP above
            "enabled": False, "email_enabled": True, "recipients": [],
            "webhook_enabled": False, "webhook_url": "",
            "events": {"job_complete": True, "case_created": True, "case_closed": True,
                       "critical": True, "weekly_logs": True},
            "subject_template": "[KirraWatch] {event} {case} {device}",
            "body_template": "{plain}\n\nTechnical detail:\n{tech}\n\nCase: {case}\nDevice: {device}\nPortal: {portal}",
            "attach": "none",  # none | pdf | csv
            "weekly": {"enabled": False, "weekday": 0, "time": "08:30", "last_sent_date": ""},
        },
    },
    "log_forwarder": {  # receive once (e.g. gateway one SIEM destination), fan-out to many
        "enabled": False,
        "destinations": [],  # {id,name,enabled,format:syslog|cef|json|webhook,
        # protocol:udp|tcp|tls|https,host,port,url,secret_enc,min_severity,
        # categories:[],vendors:[],actions:[],rate_per_minute}
    },
    "integrations": {k: {"enabled": False, "url": ""} for k in
        ["graylog","elastic","security_onion","velociraptor","thehive","misp","suricata","zeek","splunk","unifi_api","wazuh","kirrabackup"]},
}

# ---------------------------------------------------------------- parsers
KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

def _kv(line):
    return {k.lower(): v.strip('"') for k, v in KV_RE.findall(line)}

def _action_from(text):
    t = text.lower()
    if re.search(r"\b(drop|dropped|deny|denied|block|blocked|reject|rejected)\b", t):
        return "blocked"
    if re.search(r"\b(accept|accepted|allow|allowed|pass|passed|forward|forwarded)\b", t):
        return "allowed"
    return "info"

def parse_sophos(line):
    """Sophos XG/XGS: key=value pairs, e.g. device="SFW" log_type="Firewall"
    log_component="Dropped" src_ip=... dst_ip=... dst_port=... protocol=TCP"""
    f = _kv(line)
    if not (f.get("log_component") or (f.get("device") and f.get("log_type"))):
        return None
    comp = (f.get("log_component") or "").lower()
    ltype = (f.get("log_type") or "").lower()
    if "drop" in comp or "denied" in comp:
        action = "blocked"
    elif "allowed" in comp or ltype == "firewall":
        action = "allowed"
    else:
        action = _action_from(comp + " " + ltype)
    threat = ""
    if ltype in ("idp", "ips", "atp", "antivirus", "anti-virus", "web filter", "application filter"):
        threat = f.get("message") or f.get("log_component") or ltype
        if action == "info":
            action = "blocked"
    if "authentication" in ltype or "auth" in comp:
        threat = threat or "auth"
    return {
        "vendor": "sophos", "action": action,
        "src_ip": f.get("src_ip", ""), "dst_ip": f.get("dst_ip", ""),
        "src_port": _int(f.get("src_port")), "dst_port": _int(f.get("dst_port")),
        "protocol": f.get("protocol", ""), "country": f.get("src_country", "") or f.get("dst_country", ""),
        "threat": threat, "message": f.get("message") or line[:300], "raw": line,
    }

def parse_udm(line):
    """UniFi UDM / iptables-style: [LAN_LOCAL-...-D] DESCR="..." IN=... SRC=.. DST=.. PROTO=TCP SPT=.. DPT=..
    Also CEF-ish lines containing CEF: with src=/dst=/dpt=/act="""
    f = _kv(line)
    src = f.get("src", ""); dst = f.get("dst", "")
    if not (src and dst and (f.get("descr") or f.get("in") or f.get("proto") or re.search(r'\[[A-Z0-9_\-]+-[AD]\]',line))):
        return None
    tag = ""
    m = re.search(r'\[([A-Z0-9_\-]+)\]', line)
    if m:
        tag = m.group(1)
    descr = f.get("descr", "")
    blob = (tag + " " + descr + " " + f.get("act", "")).lower()
    if tag.lower().endswith("-d") or "drop" in blob or "block" in blob or "deny" in blob:
        action = "blocked"
    elif tag.lower().endswith("-a") or "accept" in blob or "allow" in blob:
        action = "allowed"
    else:
        action = _action_from(blob)
    threat = ""
    if any(w in blob for w in ("threat", "ips", "ids", "malware", "scan")):
        threat = descr or tag
    return {
        "vendor": "udm", "action": action, "src_ip": src, "dst_ip": dst,
        "src_port": _int(f.get("spt") or f.get("sport")), "dst_port": _int(f.get("dpt")),
        "protocol": f.get("proto", ""), "country": f.get("srccountry", "") or f.get("country", ""),
        "threat": threat, "message": descr or tag or line[:300], "raw": line,
    }


SOURCE_LABELS={"unifi":"Firewall / gateway","udm":"Firewall / gateway","sophos":"Firewall / gateway",
 "pfsense/opnsense":"Firewall / gateway","suricata":"Intrusion detection","zeek":"Network connection records",
 "wazuh":"Endpoint security manager","netflow":"NetFlow/IPFIX","ipfix":"NetFlow/IPFIX","sflow":"sFlow",
 "snmp":"SNMP trap","kirrawatch":"KirraWatch","kirrawatch-agent":"KirraWatch Agent",
 "generic":"Other / unknown source","universal":"Universal log receiver"}
def _cef_ext(ext):
    """CEF extension key=value; values may contain spaces (UniFi). Split on known key= starts."""
    starts=[(m.start(),m.group(1)) for m in re.finditer(r'(?:^|\s)([A-Za-z][A-Za-z0-9]*)=',ext)]
    out={}
    for i,(pos,key) in enumerate(starts):
        vstart=pos+len(key)+(0 if pos==0 else 1)+1
        vend=starts[i+1][0] if i+1<len(starts) else len(ext)
        out[key]=ext[vstart:vend].strip()
    return out
def parse_cef(line):
    """CEF:0|Vendor|Product|Version|SigID|Name|Severity|extension (UniFi UDM, Wazuh, others)."""
    m=re.search(r'CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(\d+)\|(.*)$',line)
    if not m: return None
    vendor_raw,product,name=m.group(2).strip(),m.group(3).strip(),m.group(6).strip()
    f=_cef_ext(m.group(8))
    low=(vendor_raw+" "+product).lower()
    if "ubiquiti" in low or "unifi" in low: vendor,source="unifi","Firewall / gateway"
    elif "wazuh" in low: vendor,source="wazuh","Endpoint security manager"
    elif "sophos" in low: vendor,source="sophos","Firewall / gateway"
    else: vendor,source="generic",(vendor_raw+" "+product).strip() or "CEF source"
    act=(f.get("act") or "").lower()
    action="blocked" if any(w in act for w in ("block","drop","deny","reject")) else \
           "allowed" if any(w in act for w in ("allow","accept","pass")) else _action_from(name+" "+act)
    threat=""
    blob=(name+" "+f.get("UNIFIpolicyName","")+" "+f.get("UNIFIipsSignature","")).lower()
    if any(w in blob for w in ("threat","intrusion","malware","p2p","bittorrent","ips","ids")):
        threat=f.get("UNIFIipsSignature") or f.get("UNIFIpolicyName") or name
    device=f.get("UNIFIsrcClientHostname") or f.get("UNIFIsrcClientAlias") or f.get("dhost") or f.get("UNIFIhost","")
    return {"vendor":vendor,"source":source,"device":device,"action":action,
      "src_ip":f.get("src",""),"dst_ip":f.get("dst",""),
      "src_port":_int(f.get("spt")),"dst_port":_int(f.get("dpt")),
      "user_name":f.get("suser") or f.get("duser",""),"protocol":f.get("proto",""),"country":f.get("UNIFIdstRegion") or f.get("dstCountry",""),
      "threat":threat,"message":f.get("msg") or name or line[:300],"raw":line,"format":"CEF",
      "severity_hint":_int(m.group(7)) or 1}

# ---------------------------------------------------------------- Wazuh + KirraWatch Agent receivers
# Honest architecture: Wazuh agents speak an encrypted protocol to the Wazuh
# MANAGER (1514 events / 1515 enrolment). KirraWatch does not speak that
# protocol. The manager forwards alerts to KirraWatch (webhook JSON, syslog
# JSON/CEF) and KirraWatch explains them. KirraWatch Agent (agent/) is the
# direct-to-KirraWatch lightweight alternative for app data.
def _dig(d,*keys):
    for k in keys:
        if not isinstance(d,dict): return ""
        d=d.get(k)
        if d in (None,""): return ""
    return d
def _wazuh_category(groups,blob):
    g=" ".join(groups).lower()
    if "vulnerability" in g or "cve-" in blob: return "vulnerability","Initial Access \u00b7 T1190 Exploit Public-Facing App"
    if "syscheck" in g or "fim" in g or "file integrity" in blob: return "file-integrity","Defense Evasion \u00b7 T1070 Indicator Removal"
    if "authentication_failed" in g or "invalid_login" in g or "brute" in blob: return "authentication","Credential Access \u00b7 T1110 Brute Force"
    if "authentication" in g or "login" in blob: return "authentication",""
    if "rootcheck" in g or "malware" in g or "virus" in blob or "trojan" in blob: return "malware","Execution \u00b7 T1204 User Execution"
    if "sca" in g or "policy" in g or "cis" in g or "compliance" in g: return "policy",""
    if "active_response" in g or "firewall" in g: return "firewall-block",""
    if "web" in g or "attack" in g or "intrusion" in g or "ids" in g: return "intrusion","Initial Access \u00b7 T1190 Exploit Public-Facing App"
    return "endpoint",""
def parse_wazuh(line):
    """Wazuh manager alert: alerts.json / integrator webhook JSON, or ossec syslog text.
    Agent events arrive via the manager: FIM (syscheck), vulnerability detector,
    authentication, rootcheck/malware, SCA policy, active response."""
    text=line.strip()
    if text.startswith("{") and ('"rule"' in text or '"agent"' in text or '"syscheck"' in text or '"vulnerability"' in text):
        try: f=json.loads(text[text.index("{"):])
        except Exception: return None
        rule=f.get("rule",{}) or {}; agent=f.get("agent",{}) or {}; data=f.get("data",{}) or {}
        if not (rule or agent or f.get("syscheck") or _dig(data,"vulnerability")): return None
        groups=rule.get("groups",[]) or []
        if isinstance(groups,str): groups=[groups]
        desc=str(rule.get("description") or f.get("full_log") or "Endpoint security alert")
        blob=(desc+" "+" ".join(map(str,groups))+" "+str(data)).lower()
        cat,mitre=_wazuh_category(groups,blob)
        m=rule.get("mitre",{}) or {}
        if m.get("technique") or m.get("id"):
            mitre=" ".join(str(x) for x in (m.get("tactic",""),m.get("technique",""),m.get("id","")) if x) or mitre
        level=_int(rule.get("level")) or 3
        sev=max(1,min(10,round(level*10/15)))  # Wazuh level 0-15 -> KirraWatch 1-10
        vuln=_dig(data,"vulnerability") or {}
        if isinstance(vuln,dict) and vuln:
            cat,mitre="vulnerability","Initial Access \u00b7 T1190 Exploit Public-Facing App"
            vs=str(vuln.get("severity","")).lower()
            sev=max(sev,{"critical":9,"high":8,"medium":6,"low":4}.get(vs,sev))
            pkg=_dig(vuln,"package","name") or _dig(data,"package","name")
            desc=f"Vulnerability {vuln.get('cve','')} {vs}".strip()+(f" in {pkg} {_dig(vuln,'package','version')}" if pkg else "")+f" — {desc}"
        sc=f.get("syscheck",{}) or {}
        if sc:
            cat,mitre="file-integrity","Defense Evasion \u00b7 T1070 Indicator Removal"
            desc=f"File {sc.get('event','changed')}: {sc.get('path','')} — {desc}"
        action="blocked" if ("active_response" in " ".join(groups) or re.search(r"\b(blocked|dropped|denied)\b",blob)) else "info"
        threat="auth" if cat=="authentication" and re.search(r"fail|invalid|brute",blob) else (desc if sev>=8 else "")
        return {"vendor":"wazuh","source":"Endpoint security manager","device":str(agent.get("name") or ""),
          "action":action,"src_ip":str(data.get("srcip") or data.get("src_ip") or agent.get("ip") or ""),
          "dst_ip":str(data.get("dstip") or data.get("dst_ip") or ""),
          "src_port":_int(data.get("srcport") or data.get("src_port")),"dst_port":_int(data.get("dstport") or data.get("dst_port")),
          "protocol":str(data.get("protocol") or ""),"country":str(_dig(data,"GeoLocation","country_name") or ""),
          "threat":threat,"message":desc[:300],"raw":line,"severity_hint":sev,"category":cat,"mitre":mitre}
    m=re.search(r"ossec:\s*Alert Level:\s*(\d+);\s*Rule:\s*(\d+)\s*-\s*([^;]+);\s*Location:\s*\(?([^)]*)\)?[^;]*;(.*)$",text,re.I)
    if m:
        level,desc,device,rest=int(m.group(1)),m.group(3).strip(),m.group(4).strip(),m.group(5)
        ips=IP_RE.findall(rest); blob=(desc+" "+rest).lower()
        cat,mitre=_wazuh_category([],blob)
        return {"vendor":"wazuh","source":"Endpoint security manager","device":device,"action":"info",
          "src_ip":ips[0] if ips else "","dst_ip":ips[1] if len(ips)>1 else "",
          "src_port":None,"dst_port":None,"protocol":"","country":"",
          "threat":"auth" if cat=="authentication" else "","message":desc[:300],"raw":line,
          "severity_hint":max(1,min(10,round(level*10/15))),"category":cat,"mitre":mitre}
    if re.search(r"\bwazuh\b",text,re.I) and re.search(r"syscheck|vulnerab|authentication|rootcheck",text,re.I):
        cat,mitre=_wazuh_category([],text.lower())
        return {"vendor":"wazuh","source":"Endpoint security manager","device":"","action":"info","src_ip":"","dst_ip":"",
          "src_port":None,"dst_port":None,"protocol":"","country":"","threat":"",
          "message":text[:300],"raw":line,"severity_hint":5,"category":cat,"mitre":mitre}
    return None

def parse_agent(line):
    """KirraWatch Agent direct event JSON (agent/kirrawatch_agent.py)."""
    text=line.strip()
    if not (text.startswith("{") and '"kirrawatch_agent"' in text): return None
    try: f=json.loads(text[text.index("{"):])
    except Exception: return None
    kind=str(f.get("kind") or "heartbeat").lower()
    cat={"heartbeat":"inventory","inventory":"inventory","patch":"vulnerability",
         "antivirus":"malware","firewall":"policy","login":"authentication",
         "fim":"file-integrity","file":"file-integrity"}.get(kind,"endpoint")
    sev=_int(f.get("severity")) or {"heartbeat":1,"inventory":1,"patch":6,"antivirus":7,
         "firewall":5,"login":5,"fim":6}.get(kind,3)
    msg=str(f.get("message") or f"KirraWatch Agent {kind} from {f.get('hostname','device')}")
    return {"vendor":"kirrawatch-agent","source":"KirraWatch Agent","device":str(f.get("hostname") or ""),
      "action":"blocked" if f.get("action")=="blocked" else "info",
      "src_ip":str(f.get("ip") or ""),"dst_ip":"","src_port":None,"dst_port":None,
      "protocol":"","country":"","threat":"auth" if cat=="authentication" and "fail" in msg.lower() else "",
      "message":msg[:300],"raw":line,"severity_hint":max(1,min(10,sev)),"category":cat,"mitre":""}

# Hostname display (Rasel 29 Dec 2026): hostname primary, IP secondary,
# everywhere. Priority: manual alias > agent/gateway-reported name >
# reverse DNS/mDNS (OS resolver, Avahi NSS .local where present).
# Privacy: reverse lookups ONLY for private/LAN addresses, never public.
# Speed: lookups run in a background thread with a hard wait cap, results
# cached (hit 6h, miss 15min), concurrency capped — pages never stall.
_HOST_CACHE={}          # ip -> (name, expires_epoch)
_HOST_PENDING={}        # ip -> threading.Event
_HOST_LOCK=threading.Lock()
_HOST_SEM=threading.BoundedSemaphore(4)
HOST_LOOKUP_WAIT=0.35   # seconds a page may wait for a fresh lookup
HOST_HIT_TTL=6*3600
HOST_MISS_TTL=15*60

def _clean_hostname(name, ip=""):
    name=str(name or "").strip().rstrip(".")
    for suf in (".local",".lan",".home",".internal"):
        if name.lower().endswith(suf): name=name[:-len(suf)]
    if not name or name==ip or name.lower() in ("(unnamed)","unknown","unknown device") or re.fullmatch(r"[\d.]+",name) or _is_ip(name): return ""
    return name[:120]

def _is_lan_ip(ip):
    try:
        a=ipaddress.ip_address(str(ip or "").strip())
        return bool(a.is_private or a.is_loopback or a.is_link_local) and not a.is_unspecified
    except Exception:
        return False

def _reverse_lookup(ip):
    """Blocking OS reverse DNS/mDNS — only ever called in a worker thread."""
    if not _HOST_SEM.acquire(timeout=2): return ""
    try:
        return _clean_hostname(socket.gethostbyaddr(ip)[0], ip)
    except Exception:
        return ""
    finally:
        _HOST_SEM.release()

def _host_cache_get(ip):
    with _HOST_LOCK:
        hit=_HOST_CACHE.get(ip)
        if hit and hit[1]>time.time(): return hit[0], True
    return "", False

def _host_cache_put(ip, name):
    with _HOST_LOCK:
        _HOST_CACHE[ip]=(name, time.time()+(HOST_HIT_TTL if name else HOST_MISS_TTL))
        ev=_HOST_PENDING.pop(ip,None)
    if ev: ev.set()

def _host_lookup_start(ip):
    """Start (or join) background reverse lookup; returns Event or None."""
    name, fresh=_host_cache_get(ip)
    if fresh: return None
    with _HOST_LOCK:
        ev=_HOST_PENDING.get(ip)
        if ev is None:
            ev=threading.Event(); _HOST_PENDING[ip]=ev
            def _work():
                _host_cache_put(ip, _reverse_lookup(ip))
            threading.Thread(target=_work, daemon=True, name="kw-host-"+ip).start()
    return ev

def prewarm_hostnames(ips, wait=HOST_LOOKUP_WAIT):
    """Start reverse lookups for many LAN IPs in parallel, wait ONE total
    cap (not per IP) — a 200-row Events page never stalls on DNS."""
    events=[]
    for ip in dict.fromkeys(str(i or "").strip() for i in ips or []):
        if ip and _is_lan_ip(ip):
            ev=_host_lookup_start(ip)
            if ev: events.append(ev)
    deadline=time.time()+max(0,wait or 0)
    for ev in events:
        remaining=deadline-time.time()
        if remaining<=0: break
        ev.wait(remaining)

def resolve_hostname(ip, known="", wait=HOST_LOOKUP_WAIT):
    """Friendly hostname for a LAN IP, or '' when unknown (plain unknown).
    Known/agent name wins instantly. Reverse DNS/mDNS is background +
    cached with a short wait cap, so a slow resolver never stalls a page.
    Public IPs are never reverse-looked-up (privacy, LAN only)."""
    ip=str(ip or "").strip()
    known=_clean_hostname(known, ip)
    if known: return known
    if not ip or not _is_lan_ip(ip): return ""
    name, fresh=_host_cache_get(ip)
    if fresh: return name
    ev=_host_lookup_start(ip)
    if ev and wait and wait>0: ev.wait(wait)
    name, fresh=_host_cache_get(ip)
    return name if fresh else ""

def device_aliases(store):
    """Manual alias overrides {ip: alias} — highest priority display name."""
    if store is None: return {}
    try:
        return {r["ip"]:r["alias"] for r in store.query(
            "SELECT ip,alias FROM device_aliases WHERE alias!=''")}
    except Exception:
        return {}

def set_device_alias(store, ip, alias, actor=""):
    ip=str(ip or "").strip(); alias=_clean_hostname(alias, ip)
    if not _is_ip(ip): return {"ok":False,"error":"Enter a valid IP address for the alias."}
    if not alias:
        with store.lock:
            store.db.execute("DELETE FROM device_aliases WHERE ip=?",(ip,)); store.db.commit()
        return {"ok":True,"ip":ip,"alias":"","plain":f"Alias removed for {ip} — agent/reverse-DNS name will show again."}
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store.lock:
        store.db.execute("INSERT INTO device_aliases(ip,alias,updated_by,updated_at) VALUES(?,?,?,?) "
                         "ON CONFLICT(ip) DO UPDATE SET alias=excluded.alias,"
                         "updated_by=excluded.updated_by,updated_at=excluded.updated_at",
                         (ip,alias,str(actor or "")[:80],now)); store.db.commit()
    return {"ok":True,"ip":ip,"alias":alias,"label":f"{alias} ({ip})",
            "plain":f"{ip} will now show as {alias} ({ip}) everywhere in KirraWatch."}

def agent_hostnames(store, ips):
    """Agent/gateway-reported hostname per IP, from stored events (batch)."""
    ips=[i for i in dict.fromkeys(ips or []) if i and _is_ip(i)]
    if store is None or not ips: return {}
    out={}
    try:
        for chunk_start in range(0,len(ips),200):
            chunk=ips[chunk_start:chunk_start+200]
            rows=store.query(
                "SELECT src_ip,device,MAX(id) mid FROM events WHERE src_ip IN (%s) "
                "AND device!='' GROUP BY src_ip,device ORDER BY mid DESC"
                % ",".join("?"*len(chunk)), chunk)
            for r in rows:
                name=_clean_hostname(r.get("device"), r.get("src_ip"))
                if name and r["src_ip"] not in out: out[r["src_ip"]]=name
    except Exception:
        pass
    return out

def host_identity(store, ip, known="", aliases=None, agent_names=None, wait=HOST_LOOKUP_WAIT):
    """{ip,hostname,label,source,known} — hostname primary, IP secondary.
    Unknown LAN device is plain 'Unknown device (ip)'; public IP shows
    itself only (no reverse lookup, privacy)."""
    ip=str(ip or "").strip()
    if not ip:
        return {"ip":"","hostname":"","label":"","source":"","known":False}
    if not _is_ip(ip):
        name=_clean_hostname(ip)
        return {"ip":"","hostname":name,"label":name or ip,"source":"reported","known":bool(name)}
    aliases=aliases if aliases is not None else device_aliases(store)
    if aliases.get(ip):
        return {"ip":ip,"hostname":aliases[ip],"label":f"{aliases[ip]} ({ip})",
                "source":"alias","known":True}
    name=_clean_hostname(known, ip)
    source="reported" if name else ""
    if not name and agent_names is not None:
        name=agent_names.get(ip,""); source="agent" if name else ""
    if not name and agent_names is None and store is not None:
        name=agent_hostnames(store,[ip]).get(ip,""); source="agent" if name else ""
    if not name:
        name=resolve_hostname(ip,wait=wait); source="reverse-dns" if name else ""
    if name:
        return {"ip":ip,"hostname":name,"label":f"{name} ({ip})","source":source,"known":True}
    if _is_lan_ip(ip):
        return {"ip":ip,"hostname":"","label":f"Unknown device ({ip})","source":"unknown","known":False}
    return {"ip":ip,"hostname":"","label":ip,"source":"public","known":False}

def decorate_hosts(store, rows, src_key="src_ip", dst_key="dst_ip", device_key="device"):
    """Add src_host/src_label/dst_host/dst_label to event-like rows (batch,
    one alias query + one agent-name query, reverse lookups cached/async)."""
    rows=list(rows or [])
    ips=[]
    for r in rows:
        for k in (src_key,dst_key):
            if r.get(k): ips.append(str(r[k]))
    aliases=device_aliases(store); agent_names=agent_hostnames(store,ips)
    prewarm_hostnames([i for i in ips if i not in aliases and i not in agent_names])
    cache={}
    def ident(ip, known=""):
        key=(ip,known)
        if key not in cache:
            cache[key]=host_identity(store,ip,known,aliases=aliases,agent_names=agent_names,wait=0)
        return cache[key]
    for r in rows:
        if src_key:
            h=ident(str(r.get(src_key) or ""), str(r.get(device_key) or "") if device_key else "")
            r["src_host"]=h["hostname"]; r["src_label"]=h["label"]; r["src_host_source"]=h["source"]
            # Rasel 30 Dec: Hostname column alongside IP address everywhere.
            r["hostname"]=h["hostname"] or ("Unknown" if r.get(src_key) else "")
            r["ip_address"]=str(r.get(src_key) or "")
        if dst_key:
            h=ident(str(r.get(dst_key) or ""))
            r["dst_host"]=h["hostname"]; r["dst_label"]=h["label"]; r["dst_host_source"]=h["source"]
            r["dst_hostname"]=h["hostname"] or ("Unknown" if r.get(dst_key) else "")
            r["dst_ip_address"]=str(r.get(dst_key) or "")
    return rows

def host_label(store, ip, known=""):
    return host_identity(store,ip,known)["label"]

def _is_ip(value):
    try:
        ipaddress.ip_address(str(value or "").strip()); return True
    except Exception:
        return False

def device_identity(store, device="", ip=""):
    """Best friendly hostname + IP for a device, from stored evidence.
    Device may arrive as hostname or IP; never invent either half."""
    device=str(device or "").strip(); ip=str(ip or "").strip()
    hostname="" if _is_ip(device) else device
    if _is_ip(device) and not ip: ip=device
    if store is not None:
        try:
            if hostname and not ip:
                rows=store.query("SELECT src_ip FROM events WHERE lower(device)=lower(?) "
                                 "AND src_ip!='' ORDER BY id DESC LIMIT 1",(hostname,))
                if rows: ip=str(rows[0].get("src_ip") or "")
            if ip and not hostname:
                rows=store.query("SELECT device FROM events WHERE src_ip=? AND device!='' "
                                 "ORDER BY id DESC LIMIT 1",(ip,))
                if rows: hostname=str(rows[0].get("device") or "")
        except Exception:
            pass
    if ip:
        alias=device_aliases(store).get(ip)
        if alias: hostname=alias
    if ip and not hostname:
        hostname=resolve_hostname(ip)
    return hostname or ip or device or "unknown device", ip

def agent_label(store, device="", ip=""):
    """Rasel 28 Dec: always name WHICH device's agent — friendly hostname
    first, IP in brackets. Used in warnings, Investigate, Cases, Agent
    Actions, consent/reboot prompts, weekly/PDF and audit headlines."""
    hostname, found_ip = device_identity(store, device, ip)
    if found_ip and hostname != found_ip:
        return f"KirraWatch Agent — {hostname} ({found_ip})"
    return f"KirraWatch Agent — {hostname}"


# ---------------------------------------------------------------- universal ingestion
# One normalised event schema for every receiver:
# vendor/source/device/user_name/action/src_ip/dst_ip/src_port/dst_port/
# protocol/country/threat/message/raw/format/category/severity/explanation.
# Brand-specific parsers above remain internal auto-detect details; public
# copy leads with function (any firewall/router/server log), not brands.
def _first(f, *keys):
    for k in keys:
        v=f.get(k)
        if v not in (None,""): return v
    return ""
def _flat_fields(obj, prefix=""):
    """Flatten nested JSON/XML-ish dicts to lower-case leaf keys for mapping."""
    out={}
    if isinstance(obj,dict):
        for k,v in obj.items():
            key=str(k).strip().lower().replace("-","_").replace(" ","_")
            if isinstance(v,dict):
                out.update(_flat_fields(v,key+"_"))
                # also expose leaf names (src_ip etc.) without the parent path
                for lk,lv in _flat_fields(v).items(): out.setdefault(lk,lv)
            elif isinstance(v,list):
                out[key]=", ".join(str(x) for x in v[:8])
            else:
                out[prefix+key]=v; out.setdefault(key,v)
    return out
def _category_from_blob(blob, fallback="network"):
    b=str(blob or "").lower()
    checks=[
      ("dns",r"\bdns\b|query.*(a|aaaa|mx|txt)|nxdomain|dns tunneling"),
      ("dhcp",r"\bdhcp\b|lease (ack|offer|request|renew|expired)"),
      ("vpn",r"\bvpn\b|openvpn|wireguard|ipsec|ikev2|tunnel (up|down|connected)"),
      ("radius",r"\bradius\b|802\.1x|eap[- ]|access-(accept|reject|challenge)"),
      ("authentication",r"auth.*fail|failed.*login|invalid user|login failed|brute|authentication failure"),
      ("web",r"\bwaf\b|web (attack|filter|proxy)|http (403|404|500)|sql injection|xss|proxy"),
      ("email",r"\b(smtp|imap|pop3|spf|dkim|dmarc|phish|spam|mail gateway|email)\b"),
      ("endpoint",r"\b(edr|antivirus|anti-virus|endpoint|malware detected|quarantine)\b"),
      ("file-integrity",r"syscheck|file integrity|\bfim\b|file (added|modified|deleted|changed)"),
      ("vulnerability",r"vulnerab|cve-\d|patch|outdated|updates? (available|pending)"),
      ("intrusion",r"malware|virus|trojan|ransom|exploit|\bips\b|\bids\b|signature|intrusion"),
      ("recon",r"scan|recon|port.?sweep"),
      ("p2p",r"bittorrent|\bp2p\b|peer.to.peer"),
    ]
    for cat,pat in checks:
        if re.search(pat,b): return cat
    return fallback
def _event_from_fields(f, line, fmt, source="Universal log receiver", vendor="universal"):
    f={str(k).lower().replace("-","_").replace(" ","_"):v for k,v in f.items()}
    msg=str(_first(f,"message","msg","event","description","desc","name","signature","alert","reason","detail","text") or line[:300])
    blob=" ".join(str(x) for x in (msg,f.get("category",""),f.get("log_type",""),f.get("type",""),
                                   f.get("event_type",""),f.get("service",""),line[:500]))
    action_raw=str(_first(f,"action","act","disposition","decision","result","status","outcome") or "")
    action=_action_from(action_raw+" "+msg)
    if re.search(r"fail|reject|denied|blocked|quarantine",action_raw+" "+msg, re.I): action="blocked"
    sev_raw=_first(f,"severity","sev","priority","level","risk","score")
    sev=None
    if isinstance(sev_raw,(int,float)): sev=max(1,min(10,int(round(float(sev_raw))))) if float(sev_raw)<=10 else max(1,min(10,int(round(float(sev_raw)/10))))
    else:
        sev={"critical":9,"high":8,"medium":6,"moderate":6,"low":3,"info":2,"informational":2,"warning":5,"error":7}.get(str(sev_raw).strip().lower())
    cat=str(_first(f,"category","log_type","event_type","type") or "").strip().lower().replace(" ","-")
    if cat not in ("dns","dhcp","vpn","radius","authentication","web","email","endpoint","file-integrity",
                   "vulnerability","intrusion","recon","p2p","flow","device","network","firewall-block","firewall-allow"):
        cat=_category_from_blob(blob)
    threat=""
    if cat=="authentication" and re.search(r"fail|invalid|reject|brute",blob,re.I): threat="auth"
    elif cat in ("intrusion","endpoint","web","email") and re.search(r"malware|virus|phish|attack|exploit|signature|quarantine|blocked",blob,re.I): threat=msg[:160]
    return {"vendor":vendor,"source":source,"format":fmt,
      "device":str(_first(f,"device","hostname","host","computer","computer_name","src_host","source_host","dhost","shost") or ""),
      "user_name":str(_first(f,"user_name","username","user","account","suser","duser","src_user","dst_user","usrname","usr_name") or ""),
      "action":action,
      "src_ip":str(_first(f,"src_ip","srcip","source_ip","src","source","client_ip","orig_h","id_orig_h","remote_ip") or ""),
      "dst_ip":str(_first(f,"dst_ip","dstip","destination_ip","dst","dest_ip","dest","destination","resp_h","id_resp_h","server_ip") or ""),
      "src_port":_int(_first(f,"src_port","srcport","source_port","spt","sport","orig_p","id_orig_p")),
      "dst_port":_int(_first(f,"dst_port","dstport","destination_port","dpt","dport","dest_port","resp_p","id_resp_p","port")),
      "protocol":str(_first(f,"protocol","proto","transport") or ""),
      "country":str(_first(f,"country","dst_country","src_country","country_code","geo_country") or ""),
      "threat":threat,"message":msg[:300],"raw":line,"category":cat,
      **({"severity_hint":sev} if sev else {})}
def parse_leef(line):
    m=re.search(r'LEEF:(\d+(?:\.\d+)?)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$',line)
    if not m: return None
    ext=m.group(6); fields={}
    # LEEF 1.0 tab-delimited key=value; 2.0 may declare a delimiter char first.
    delim="\t"
    if ext and not re.match(r'[A-Za-z][\w.-]*=',ext):
        delim=ext[0]; ext=ext[1:]
    for part in ext.split(delim):
        if "=" in part:
            k,v=part.split("=",1); fields[k.strip()]=v.strip()
    fields.setdefault("event_name",m.group(5))
    fields.setdefault("severity",m.group(5))
    ev=_event_from_fields(fields,line,"LEEF")
    ev["source"]="Universal log receiver (LEEF)"; return ev
def parse_json_event(line):
    text=line.strip(); start=text.find("{")
    if start<0: return None
    try: obj=json.loads(text[start:])
    except Exception: return None
    if not isinstance(obj,dict): return None
    f=_flat_fields(obj)
    # IDS/network JSON gets a generic functional source label.
    fmt="JSON"; source="Universal log receiver (JSON)"
    if "event_type" in f and ("alert" in obj or "flow_id" in f): source="Intrusion detection (JSON)"
    elif any(k in f for k in ("id_orig_h","orig_h","id_resp_h","resp_h")): source="Network connection records (JSON)"
    ev=_event_from_fields(f,line,fmt,source=source)
    # Nested alert signature/message wins over generic event_type.
    sig=_dig(obj,"alert","signature")
    if sig: ev["message"]=str(sig)[:300]; ev["threat"]=str(sig)[:160]; ev["category"]="intrusion"
    if obj.get("event_type") and ev["message"]==str(obj.get("event_type")) and sig: ev["message"]=str(sig)[:300]
    return ev
def parse_xml_event(line):
    text=line.strip(); start=text.find("<")
    if start<0 or ">" not in text: return None
    try:
        import xml.etree.ElementTree as ET
        root=ET.fromstring(text[start:])
    except Exception: return None
    fields={}
    for el in root.iter():
        tag=str(el.tag).split("}")[-1].lower()
        if el.text and el.text.strip(): fields.setdefault(tag,el.text.strip())
        for k,v in el.attrib.items(): fields.setdefault(str(k).lower(),v)
    if not fields: return None
    return _event_from_fields(fields,line,"XML",source="Universal log receiver (XML)")
def parse_csv_event(line):
    # Headerless CSV is ambiguous; accept rows that clearly carry IPs/ports/action.
    if line.count(",")<3: return None
    try: row=next(csv.reader(io.StringIO(line)))
    except Exception: return None
    ips=[x.strip() for x in row if _is_ip(x.strip())]
    if not ips and not re.search(r"\b(blocked|allowed|denied|accepted|dropped)\b",line,re.I): return None
    ports=[_int(x.strip()) for x in row if re.fullmatch(r"\d{1,5}",x.strip()) and 0<_int(x.strip())<65536]
    fields={"src_ip":ips[0] if ips else "","dst_ip":ips[1] if len(ips)>1 else "",
            "dst_port":ports[-1] if ports else "","action":line,"message":line[:300]}
    # Common firewall CSV: time,src,dst,sport,dport,proto,action,... best-effort.
    if len(row)>=7 and _is_ip(row[1].strip()) and _is_ip(row[2].strip()):
        fields.update(src_ip=row[1].strip(),dst_ip=row[2].strip(),src_port=row[3].strip(),
                      dst_port=row[4].strip(),protocol=row[5].strip(),action=row[6].strip())
    return _event_from_fields(fields,line,"CSV",source="Universal log receiver (CSV)")
def parse_key_value_event(line):
    f=_kv(line)
    known={"src_ip","dst_ip","src","dst","source_ip","destination_ip","user","username","action",
           "log_type","category","event_type","hostname","device","message","msg"}
    if len(f)<2 or not (set(f)&known): return None
    return _event_from_fields(f,line,"key=value",source="Universal log receiver (key=value)")
def parse_windows_linux_event(line):
    """Windows Event Log text/XML-ish and Linux auth/journald lines via syslog/agent."""
    low=line.lower()
    if re.search(r"eventid[=:\s]*4625|logon failure|failed logon|an account failed to log on",low):
        user=re.search(r"(?:account name|user(?:name)?)[=:\s]+([A-Za-z0-9._@\\-]+)",line,re.I)
        ips=IP_RE.findall(line)
        return _event_from_fields({"category":"authentication","action":"blocked","message":"Windows logon failure",
          "user_name":user.group(1) if user else "","src_ip":ips[0] if ips else "","severity":6},
          line,"Windows Event Log",source="Windows device log")
    if re.search(r"eventid[=:\s]*4624|successful logon|an account was successfully logged on",low):
        return _event_from_fields({"category":"authentication","action":"allowed","message":"Windows successful logon","severity":2},
          line,"Windows Event Log",source="Windows device log")
    if re.search(r"\bsshd\b.*(failed password|invalid user)|pam_unix.*authentication failure|sudo:.*incorrect password",low):
        user=re.search(r"(?:invalid user|for(?: invalid user)?|user=)\s*([A-Za-z0-9._-]+)",line,re.I)
        ips=IP_RE.findall(line)
        return _event_from_fields({"category":"authentication","action":"blocked","message":"Linux login failure",
          "user_name":user.group(1) if user else "","src_ip":ips[0] if ips else "","severity":6},
          line,"Linux auth log",source="Linux device log")
    if re.search(r"\b(systemd|journald|kernel)\b.*\b(failed|error|oom|out of memory)\b",low):
        return _event_from_fields({"category":"device","message":line[:300],"severity":5},
          line,"Linux journal",source="Linux device log")
    return None
def _syslog_header(line):
    """Return (format, hostname, app, message) for RFC5424/RFC3164/plain."""
    m=re.match(r'^<(\d{1,3})>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[[^\]]*\]|-)\s*(.*)$',line)
    if m: return "syslog RFC5424",m.group(3),m.group(4),m.group(8) or line
    m=re.match(r'^<(\d{1,3})>(?:[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d\s+)?(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$',line)
    if m: return "syslog RFC3164",m.group(2),m.group(3),m.group(4) or line
    m=re.match(r'^[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d\s+(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$',line)
    if m: return "syslog RFC3164",m.group(1),m.group(2),m.group(3) or line
    return "plain text","","",line


def parse_generic(line):
    """Unknown format: never dropped. Raw text is stored and searchable."""
    fmt,host,app,msg=_syslog_header(line)
    ips = IP_RE.findall(line)
    cat=_category_from_blob(line)
    return {
        "vendor": "generic", "source": "Other / unknown source", "format": fmt,
        "device": host if host not in ("-","") else "", "user_name": "",
        "action": _action_from(line),
        "src_ip": ips[0] if ips else "", "dst_ip": ips[1] if len(ips) > 1 else "",
        "src_port": None, "dst_port": None, "protocol": "", "country": "",
        "threat": "auth" if cat=="authentication" and re.search(r'fail|invalid|reject',line,re.I) else "",
        "message": (msg or line)[:300], "raw": line, "category": cat,
    }

def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None

def parse_line(line, sender_ip=""):
    original=str(line or "").strip()
    if not original:
        return None
    fmt,host,app,body=_syslog_header(original)
    # Parsers see the body; raw keeps the full original for evidence/search.
    candidates=[original] if body==original else [body,original]
    parsers=(parse_wazuh,parse_agent,parse_cef,parse_leef,parse_suricata,parse_zeek,
             parse_json_event,parse_xml_event,parse_windows_linux_event,parse_pfsense,
             parse_sophos,parse_udm,parse_key_value_event,parse_csv_event)
    for cand in candidates:
        for parser in parsers:
            try: ev=parser(cand)
            except Exception: ev=None
            if ev:
                ev["raw"]=original
                ev.setdefault("format",fmt if fmt!="plain text" else ev.get("vendor","log"))
                if fmt.startswith("syslog") and ev.get("format") in ("key=value","CSV","plain text"):
                    ev["format"]=fmt+" + "+ev["format"]
                if host and host!="-" and not ev.get("device"): ev["device"]=host
                if sender_ip and not ev.get("src_ip") and ev.get("vendor")=="generic": ev["src_ip"]=sender_ip
                return enrich(ev)
    ev=parse_generic(original)
    if sender_ip and not ev.get("src_ip"): ev["src_ip"]=sender_ip
    return enrich(ev)


# ---------------------------------------------------------------- enrichment
SERVICES={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",993:"IMAPS",995:"POP3S",1194:"OpenVPN",1723:"PPTP",3306:"MySQL",3389:"RDP",5060:"SIP",5900:"VNC",6379:"Redis",8080:"HTTP-alt",8443:"HTTPS-alt",9200:"Elasticsearch",27017:"MongoDB",51820:"WireGuard",6881:"BitTorrent/P2P",51413:"BitTorrent/P2P",1337:"P2P/other"}
INTEL={"ips":set(),"cidrs":[]}
def set_intel(cfg):
    t=cfg.get("threat_intel",{}); INTEL["ips"]=set(t.get("ips",[]))
    INTEL["cidrs"]=[]
    for c in t.get("cidrs",[]):
        try: INTEL["cidrs"].append(ipaddress.ip_network(c,strict=False))
        except ValueError: pass
def intel_hit(ip):
    if not ip: return False
    if ip in INTEL["ips"]: return True
    try:
        a=ipaddress.ip_address(ip); return any(a in n for n in INTEL["cidrs"])
    except ValueError: return False
def scope(ip):
    try:
        a=ipaddress.ip_address(ip)
        rfc1918=any(a in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
        return "private" if rfc1918 else ("reserved" if a.is_reserved or a.is_loopback or a.is_private else "public")
    except ValueError: return ""
def enrich(ev):
    blob=(ev.get("threat","")+" "+ev.get("message","")+" "+ev.get("raw","")).lower()
    port=ev.get("dst_port"); ev["service"]=SERVICES.get(port,"")
    ev["src_scope"]=scope(ev.get("src_ip",""))
    cat,mitre,sev=ev.get("category") or "network",ev.get("mitre") or "",1
    if ev.get("category"):
        sev=max(sev,ev.get("severity_hint") or 0)
        if ev.get("category")=="authentication": ev["threat"]=ev.get("threat") or "auth"
        if cat=="authentication": mitre=mitre or "Credential Access · T1110 Brute Force"; sev=max(sev,6 if ev.get("threat") else 2)
        elif cat in ("intrusion","endpoint"): mitre=mitre or "Initial Access · T1190 Exploit Public-Facing App"; sev=max(sev,8 if ev.get("threat") else 5)
        elif cat=="web": sev=max(sev,7 if ev.get("action")=="blocked" else 4)
        elif cat=="email": sev=max(sev,6 if ev.get("action")=="blocked" else 3)
        elif cat in ("dns","dhcp","vpn","radius","device","flow"): sev=max(sev,ev.get("severity_hint") or 2)
    elif intel_hit(ev.get("src_ip")) or intel_hit(ev.get("dst_ip")):
        cat,mitre,sev="threat-intel","Command and Control · T1071",9; ev["threat"]=ev.get("threat") or "threat-intel hit"
    elif ev.get("threat")=="auth" or re.search(r"auth.*fail|failed.*login|invalid user|brute",blob):
        cat,mitre,sev="authentication","Credential Access · T1110 Brute Force",6
    elif re.search(r"scan|recon|port.?sweep",blob):
        cat,mitre,sev="recon","Reconnaissance · T1595 Active Scanning",5
    elif re.search(r"bittorrent|\bp2p\b|peer.to.peer",blob):
        cat,mitre,sev="p2p","",8 if ev.get("action")=="blocked" else 5
    elif re.search(r"syscheck|file integrity|\bfim\b|file (added|modified|deleted|changed)",blob):
        cat,mitre,sev="file-integrity","Defense Evasion · T1070 Indicator Removal",6
    elif re.search(r"vulnerab|cve-\d|patch|outdated|updates? (available|pending)",blob):
        cat,mitre,sev="vulnerability","Initial Access · T1190 Exploit Public-Facing App",6
    elif re.search(r"malware|virus|trojan|ransom|exploit|ips|ids|signature",blob):
        cat,mitre,sev="intrusion","Initial Access · T1190 Exploit Public-Facing App",8
    elif ev.get("action")=="blocked":
        cat,sev="firewall-block",3
        if port in (23,445,3389,5900,6379,27017): mitre,sev="Lateral Movement · T1021 Remote Services",6
    elif ev.get("action")=="allowed": cat,sev="firewall-allow",1
    if ev.get("severity_hint"): sev=max(sev,ev["severity_hint"]) if ev.get("vendor") in ("wazuh","kirrawatch-agent","universal") or ev.get("action")=="blocked" or ev.get("category") else sev
    ev.setdefault("source",SOURCE_LABELS.get(ev.get("vendor",""),ev.get("vendor","")))
    ev.setdefault("device",""); ev.setdefault("bytes",0); ev.setdefault("packets",0)
    ev.setdefault("user_name",""); ev.setdefault("format",ev.get("vendor","log") or "log")
    if not _is_ip(ev.get("src_ip","")): ev["src_ip"]=""
    if not _is_ip(ev.get("dst_ip","")): ev["dst_ip"]=""
    for _pk in ("src_port","dst_port"):
        _pv=_int(ev.get(_pk)); ev[_pk]=_pv if _pv and 0<_pv<65536 else None
    _who=ev.get("device") or ev.get("src_ip") or "A device"
    _what={"blocked":"was blocked — it did not get through","allowed":"was allowed through",
           "info":"reported an event"}.get(ev.get("action"),"reported an event")
    ev.setdefault("explanation",
      f"{_who} {_what}. Category: {cat}. Format: {ev.get('format','log')}. "
      +("Check this first — serious activity may have got through." if ev.get("action")=="allowed" and sev>=7
         else "No action unless you do not recognise the device, user or destination."))
    ev.update(category=cat,mitre=mitre,severity=min(sev,10),risk=min(100,sev*10+(10 if ev["src_scope"]=="public" and ev.get("action")=="blocked" else 0)))
    return ev

def parse_suricata(line):
    if '"event_type"' not in line: return None
    try: f=json.loads(line[line.index("{"):])
    except Exception: return None
    alert=f.get("alert",{}) or {}
    return {"vendor":"suricata","source":"Intrusion detection","format":"JSON (EVE)","action":"blocked" if alert.get("action")=="blocked" else "info",
      "src_ip":f.get("src_ip",""),"dst_ip":f.get("dest_ip",""),"src_port":f.get("src_port"),"dst_port":f.get("dest_port"),
      "protocol":f.get("proto",""),"country":"","threat":alert.get("signature",""),
      "message":alert.get("signature") or f.get("event_type","suricata"),"raw":line}
def parse_zeek(line):
    if '"id.orig_h"' not in line and '"orig_h"' not in line: return None
    try: f=json.loads(line[line.index("{"):])
    except Exception: return None
    return {"vendor":"zeek","source":"Network connection records","format":"JSON (conn)","action":"info","src_ip":f.get("id.orig_h") or f.get("orig_h",""),
      "dst_ip":f.get("id.resp_h") or f.get("resp_h",""),"src_port":f.get("id.orig_p") or f.get("orig_p"),
      "dst_port":f.get("id.resp_p") or f.get("resp_p"),"protocol":f.get("proto",""),"country":"",
      "threat":"","message":f.get("service") or "zeek conn","raw":line}
def parse_pfsense(line):
    if "filterlog" not in line: return None
    ips=IP_RE.findall(line); ports=re.findall(r",(\d{1,5}),(\d{1,5}),",line)
    return {"vendor":"pfsense/opnsense","source":"Firewall / gateway","format":"syslog filterlog CSV","action":_action_from(line),"src_ip":ips[0] if ips else "",
      "dst_ip":ips[1] if len(ips)>1 else "","src_port":int(ports[0][0]) if ports else None,
      "dst_port":int(ports[0][1]) if ports else None,"protocol":"TCP" if ",tcp," in line.lower() else "",
      "country":"","threat":"","message":"filterlog","raw":line}

# ---------------------------------------------------------------- storage
class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL"); self.db.execute("PRAGMA busy_timeout=5000")
        with self.lock:
            self.db.execute("""CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, ts TEXT NOT NULL, vendor TEXT, action TEXT,
                src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
                protocol TEXT, country TEXT, threat TEXT, message TEXT, raw TEXT)""")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_ts ON events(ts)")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_src ON events(src_ip)")
            cols=[r[1] for r in self.db.execute("PRAGMA table_info(events)")]
            for col,typ in [("severity","INTEGER DEFAULT 1"),("category","TEXT"),("mitre","TEXT"),
                            ("service","TEXT"),("src_scope","TEXT"),("risk","INTEGER DEFAULT 10"),
                            ("device","TEXT"),("source","TEXT"),("bytes","INTEGER DEFAULT 0"),
                            ("packets","INTEGER DEFAULT 0"),("format","TEXT DEFAULT ''"),
                            ("user_name","TEXT DEFAULT ''"),("explanation","TEXT DEFAULT ''"),
                            ("os","TEXT DEFAULT ''"),("os_channel","TEXT DEFAULT ''"),
                            ("event_code","TEXT DEFAULT ''"),("subsystem","TEXT DEFAULT ''")]:
                if col not in cols: self.db.execute(f"ALTER TABLE events ADD COLUMN {col} {typ}")
            self.db.execute("""CREATE TABLE IF NOT EXISTS cases(
                id INTEGER PRIMARY KEY, created TEXT, title TEXT, severity TEXT DEFAULT 'medium',
                status TEXT DEFAULT 'open', assignee TEXT DEFAULT '', notes TEXT DEFAULT '', event_ref TEXT DEFAULT '')""")
            ccols=[r[1] for r in self.db.execute("PRAGMA table_info(cases)")]
            for col,typ in [("updated","TEXT DEFAULT ''"),("due","TEXT DEFAULT ''"),
                            ("evidence","TEXT DEFAULT ''"),("resolution","TEXT DEFAULT ''"),
                            ("source","TEXT DEFAULT ''"),("device","TEXT DEFAULT ''"),
                            ("category","TEXT DEFAULT ''"),("event_fingerprint","TEXT DEFAULT ''"),
                            ("checklist","TEXT DEFAULT '[]'")]:
                if col not in ccols: self.db.execute(f"ALTER TABLE cases ADD COLUMN {col} {typ}")
            self.db.execute("""CREATE TABLE IF NOT EXISTS case_notes(
                id INTEGER PRIMARY KEY, case_id INTEGER, created TEXT, author TEXT DEFAULT '',
                kind TEXT DEFAULT 'note', text TEXT)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS patch_consents(
                device_key TEXT PRIMARY KEY, device TEXT, scope TEXT,
                ask_reboot INTEGER DEFAULT 1, maintenance_window TEXT DEFAULT '',
                granted_by TEXT DEFAULT '', granted_at TEXT DEFAULT '',
                reconfirm_at TEXT DEFAULT '', revoked_at TEXT DEFAULT '',
                once_consumed INTEGER DEFAULT 0)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS patch_jobs(
                id INTEGER PRIMARY KEY, job_uid TEXT, device TEXT, scope TEXT,
                action TEXT, status TEXT, packages TEXT DEFAULT '[]',
                case_id INTEGER, created_by TEXT DEFAULT '', created TEXT DEFAULT '',
                nonce TEXT DEFAULT '', result TEXT DEFAULT '',
                reboot_required INTEGER DEFAULT 0, sample INTEGER DEFAULT 1)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS patch_device_keys(
                device_key TEXT PRIMARY KEY, key_version INTEGER DEFAULT 1,
                revoked INTEGER DEFAULT 0, updated TEXT DEFAULT '')""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS agent_actions(
                id INTEGER PRIMARY KEY, ts TEXT, finished TEXT DEFAULT '',
                duration_s REAL DEFAULT 0, device TEXT DEFAULT '', action TEXT,
                status TEXT, headline TEXT, detail TEXT DEFAULT '{}',
                actor TEXT DEFAULT '', consent_scope TEXT DEFAULT '',
                job_uid TEXT DEFAULT '', case_id INTEGER, sample INTEGER DEFAULT 1)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS notification_queue(
                id INTEGER PRIMARY KEY, created TEXT, channel TEXT, event_type TEXT,
                dedupe_key TEXT DEFAULT '', payload TEXT DEFAULT '{}',
                status TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0,
                next_attempt TEXT DEFAULT '', last_error TEXT DEFAULT '',
                sent_at TEXT DEFAULT '', case_id INTEGER)""")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_notify_dedupe ON notification_queue(dedupe_key,created)")
            self.db.execute("""CREATE TABLE IF NOT EXISTS audit_log(
                id INTEGER PRIMARY KEY, ts TEXT, actor TEXT DEFAULT '',
                action TEXT, detail TEXT DEFAULT '')""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS installed_apps(
                id INTEGER PRIMARY KEY, device_key TEXT, device TEXT, os TEXT DEFAULT '',
                app_key TEXT, name TEXT, publisher TEXT DEFAULT '', version TEXT DEFAULT '',
                size_mb REAL DEFAULT 0, install_date TEXT DEFAULT '', last_used TEXT DEFAULT '',
                startup INTEGER DEFAULT 0, uninstall_hint TEXT DEFAULT '',
                suggestion_score INTEGER DEFAULT 0, reasons TEXT DEFAULT '[]',
                status TEXT DEFAULT 'review', status_by TEXT DEFAULT '', status_at TEXT DEFAULT '',
                first_seen TEXT DEFAULT '', last_seen TEXT DEFAULT '', raw TEXT DEFAULT '{}',
                UNIQUE(device_key,app_key))""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS alert_suppressions(
                id INTEGER PRIMARY KEY, scope TEXT, device TEXT DEFAULT '',
                category TEXT DEFAULT '', rule TEXT DEFAULT '', reason TEXT DEFAULT '',
                created_by TEXT DEFAULT '', created TEXT DEFAULT '', expires TEXT DEFAULT '',
                active INTEGER DEFAULT 1)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS forward_queue(
                id INTEGER PRIMARY KEY, created TEXT, destination TEXT, event_json TEXT DEFAULT '{}',
                status TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0,
                next_attempt TEXT DEFAULT '', last_error TEXT DEFAULT '', sent_at TEXT DEFAULT '')""")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_forward_queue ON forward_queue(status,next_attempt)")
            self.db.execute("""CREATE TABLE IF NOT EXISTS agent_status(
                device_key TEXT PRIMARY KEY, device TEXT, os TEXT DEFAULT '',
                version TEXT DEFAULT '', interval_minutes INTEGER DEFAULT 5,
                last_seen TEXT DEFAULT '')""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS device_aliases(
                ip TEXT PRIMARY KEY, alias TEXT DEFAULT '',
                updated_by TEXT DEFAULT '', updated_at TEXT DEFAULT '')""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS agent_commands(
                id INTEGER PRIMARY KEY, device_key TEXT, device TEXT,
                kind TEXT, status TEXT DEFAULT 'pending',
                created TEXT, requested_by TEXT DEFAULT '', completed TEXT DEFAULT '', payload TEXT DEFAULT '')""")
            # Task 25: device identity + reboot pending/snooze + verified closure.
            for table, cols in (
                ("cases", [("device_ip","TEXT DEFAULT ''"),("closed_by","TEXT DEFAULT ''"),
                           ("closed_at","TEXT DEFAULT ''")]),
                ("patch_jobs", [("device_ip","TEXT DEFAULT ''"),
                                ("snooze_until","TEXT DEFAULT ''"),
                                ("reboot_decision","TEXT DEFAULT ''"),
                                ("reboot_decided_by","TEXT DEFAULT ''"),
                                ("reboot_decided_at","TEXT DEFAULT ''"),
                                ("rescan_pending","INTEGER"),
                                ("device_healthy","INTEGER")]),
                ("agent_commands", [("payload","TEXT DEFAULT ''"),("sent_at","TEXT DEFAULT ''"),("attempts","INTEGER DEFAULT 0")]),
                ("agent_actions", [("device_ip","TEXT DEFAULT ''"),
                                   ("agent_label","TEXT DEFAULT ''")]),
            ):
                have=[r[1] for r in self.db.execute(f"PRAGMA table_info({table})")]
                for col,typ in cols:
                    if col not in have:
                        self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
            self.db.commit()
            self._backfill_cef()
    def _backfill_cef(self):
        """Re-parse old generic CEF rows (UniFi) so vendor/ports/device/source are correct."""
        with self.lock:
            rows=self.db.execute("SELECT id,raw FROM events WHERE vendor='generic' AND raw LIKE '%CEF:%'").fetchall()
            for r in rows:
                ev=parse_line(r["raw"])
                if ev and ev["vendor"]!="generic":
                    self.db.execute("UPDATE events SET vendor=?,action=?,src_ip=?,dst_ip=?,src_port=?,dst_port=?,"
                      "protocol=?,country=?,threat=?,message=?,severity=?,category=?,mitre=?,service=?,src_scope=?,risk=?,device=?,source=? WHERE id=?",
                      (ev["vendor"],ev["action"],ev["src_ip"],ev["dst_ip"],ev["src_port"],ev["dst_port"],ev["protocol"],
                       ev["country"],ev["threat"],ev["message"],ev["severity"],ev["category"],ev["mitre"],ev["service"],
                       ev["src_scope"],ev["risk"],ev.get("device",""),ev.get("source",""),r["id"]))
            if rows: self.db.commit()
    def add(self, ev, ts=None):
        ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.lock:
            if "severity" not in ev: enrich(ev)
            if "CEF:" in (ev.get("raw") or ""):
                dup=self.db.execute("SELECT id FROM events WHERE raw=? AND ts>=datetime(?,'-2 minutes')",
                                    (ev["raw"],ts.replace("T"," ")[:19])).fetchone()
                if dup: return False
            self.db.execute(
                "INSERT INTO events(ts,vendor,action,src_ip,dst_ip,src_port,dst_port,protocol,country,threat,message,raw,severity,category,mitre,service,src_scope,risk,device,source,bytes,packets,format,user_name,explanation,os,os_channel,event_code,subsystem)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, ev["vendor"], ev["action"], ev["src_ip"], ev["dst_ip"], ev["src_port"],
                 ev["dst_port"], ev["protocol"], ev["country"], ev["threat"], ev["message"], ev["raw"],
                 ev.get("severity",1),ev.get("category",""),ev.get("mitre",""),ev.get("service",""),ev.get("src_scope",""),ev.get("risk",10),
                 ev.get("device",""),ev.get("source",""),ev.get("bytes",0),ev.get("packets",0),
                 ev.get("format",""),ev.get("user_name",""),ev.get("explanation",""),
                 ev.get("os",""),ev.get("os_channel",""),str(ev.get("event_code","") or ""),ev.get("subsystem","")))
            self.db.commit()
        if FORWARDER is not None:
            FORWARDER.enqueue(ev)

    def query(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def prune(self, days):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self.lock:
            self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self.db.commit()

# ---------------------------------------------------------------- alerts
def compute_alerts(store, cfg):
    a = cfg.get("alerts", {})
    alerts = []
    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    minute_ago = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec="seconds")
    rows = store.query("SELECT COUNT(*) c FROM events WHERE action='blocked' AND ts>=?", (minute_ago,))
    if rows and rows[0]["c"] >= a.get("block_rate_per_min", 100):
        alerts.append({"rule": "block-rate-spike", "detail": f"{rows[0]['c']} blocked events in the last minute"})
    for r in store.query(
            "SELECT src_ip, COUNT(DISTINCT dst_port) p FROM events WHERE ts>=? AND src_ip!='' AND dst_port IS NOT NULL"
            " GROUP BY src_ip HAVING p>=?", (hour_ago, a.get("scan_distinct_ports", 15))):
        alerts.append({"rule": "possible-port-scan","src_ip":r['src_ip'],
                       "detail": f"{r['src_ip']} touched {r['p']} distinct destination ports in the last hour"})
    for r in store.query(
            "SELECT src_ip, COUNT(*) c FROM events WHERE ts>=? AND threat='auth' AND src_ip!=''"
            " GROUP BY src_ip HAVING c>=?", (hour_ago, a.get("auth_failures", 10))):
        alerts.append({"rule": "repeated-auth-failures","src_ip":r['src_ip'],
                       "detail": f"{r['src_ip']} had {r['c']} authentication failures in the last hour"})
    for r in store.query("SELECT src_ip,COUNT(*) c FROM events WHERE ts>=? AND category='threat-intel' GROUP BY src_ip",(hour_ago,)):
        alerts.append({"rule":"threat-intel-hit","src_ip":r['src_ip'],"severity":"critical","mitre":"Command and Control · T1071",
                       "detail":f"{r['src_ip']} matched threat intel ({r['c']} events/hour)"})
    for r in store.query("SELECT src_ip,dst_ip,COUNT(*) c FROM events WHERE ts>=? AND src_ip!='' AND dst_ip!='' GROUP BY src_ip,dst_ip HAVING c>=?",(hour_ago,a.get("beacon_events",30))):
        alerts.append({"rule":"possible-beaconing","src_ip":r['src_ip'],"dst_ip":r['dst_ip'],"severity":"high","mitre":"Command and Control · T1071",
                       "detail":f"{r['src_ip']} → {r['dst_ip']} repeated {r['c']} times/hour (check beaconing)"})
    for r in store.query("SELECT src_ip,dst_port,COUNT(*) c FROM events WHERE ts>=? AND action='blocked' AND dst_port IN (23,445,3389,5900,6379,27017) GROUP BY src_ip,dst_port HAVING c>=5",(hour_ago,)):
        alerts.append({"rule":"high-risk-port","src_ip":r['src_ip'],"dst_port":r['dst_port'],"severity":"high","mitre":"Lateral Movement · T1021",
                       "detail":f"{r['src_ip']} blocked {r['c']}× on high-risk port {r['dst_port']}"})
    for a2 in alerts:
        a2.setdefault("severity","medium"); a2.setdefault("mitre","")
    # User-confirmed ignore/suppress rules hide matching alerts (events stay
    # stored/searchable; suppression is scoped + expiring, never deletion).
    try:
        alerts=[a2 for a2 in alerts if not alert_suppressed(store,a2)]
    except Exception:
        pass
    return alerts

def fire_webhook(url, alerts):
    if not url or not alerts:
        return
    try:
        req = urllib.request.Request(url, data=json.dumps({"source": "kirrawatch", "alerts": alerts}).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        print("webhook failed:", e, file=sys.stderr)


# ---------------------------------------------------------------- plain-English summary (SIEM agent)
PORT_MEANING={6881:"commonly BitTorrent / peer-to-peer file sharing",51413:"commonly BitTorrent / peer-to-peer file sharing",
 1337:"sometimes peer-to-peer or custom apps",23:"Telnet, old remote login — should not be open to internet",
 445:"Windows file sharing (SMB) — risky from internet",3389:"Remote Desktop — risky from internet",
 22:"SSH remote login",53:"DNS, the internet phone book",80:"normal web",443:"normal secure web",
 5900:"VNC remote screen",6379:"Redis database",27017:"MongoDB database"}
def _fmt_bytes(n):
    n=float(n or 0)
    for u in ("B","KB","MB","GB","TB"):
        if n<1024 or u=="TB": return f"{n:.1f} {u}" if u!="B" else f"{int(n)} B"
        n/=1024
SOURCE_DATA_TYPES={
 "unifi":("Syslog CEF","Security diary messages from your firewall/gateway — blocked threats, P2P/torrent blocks, admin activity, device/client events. CEF is a standard diary layout."),
 "udm":("Syslog (firewall log)","Security diary messages from your firewall/gateway — traffic blocked or allowed, and why."),
 "netflow":("NetFlow/IPFIX flow records","Traffic summaries, not diary messages: who talked to whom, how much data, which port. Like a phone bill — numbers and amounts, not the conversation."),
 "ipfix":("NetFlow/IPFIX flow records","Traffic summaries, not diary messages: who talked to whom, how much data, which port. Like a phone bill — numbers and amounts, not the conversation."),
 "sflow":("sFlow sampled flow records","Sampled traffic summaries from switches/routers: who talked to whom and about how much data. Sampled means estimated, not exact."),
 "snmp":("SNMP traps","Device status signals: link up/down, restart, authentication failure, hardware warnings. Check the named device if they repeat."),
 "sophos":("Syslog (key=value)","Security diary messages from your firewall — blocked/allowed traffic, intrusion threats, logins."),
 "pfsense/opnsense":("Syslog filterlog","Security diary messages from your firewall — traffic blocked or allowed."),
 "suricata":("Intrusion-detection JSON alerts","Suspicious traffic patterns matched against known attack signatures."),
 "zeek":("Network connection JSON records","Who connected to whom, service and bytes — evidence for hunting."),
 "wazuh":("Endpoint manager alerts (JSON/CEF/syslog)","Computer evidence forwarded by an endpoint security manager: logins, file changes, patch/vulnerability, malware and policy checks."),
 "kirrawatch-agent":("Direct agent heartbeat/events","Evidence sent directly by the lightweight KirraWatch Agent on a computer: inventory, patch updates pending, antivirus/firewall status, logins, watched-file changes."),
 "universal":("Universal log messages","Any firewall, router, server or application log KirraWatch auto-detected and normalised: device, user, source/destination, action, category and plain-English explanation."),
 "generic":("Other / unknown log messages","Stored raw and searchable even when the format is not recognised yet. Nothing is dropped; a parser can be added later."),
}
GLOSSARY=[
 ("Data log / log message","A diary entry a device writes when something happens — e.g. 'blocked torrent traffic from laptop'. KirraWatch collects these diaries in one place and explains them."),
 ("Universal log receiver","Point any firewall, router, switch, server, NAS or application at KirraWatch. It auto-detects the format, normalises device/user/source/destination/action/category, and explains it in plain English. Unknown formats are stored raw and searchable — never dropped."),
 ("Syslog","The standard way devices send diary messages to a collector, UDP or TCP. KirraWatch listens on port 5514 (RFC3164 and RFC5424)."),
 ("CEF / LEEF","Standard diary layouts (Common Event Format / Log Event Extended Format) many security products can send. Same diary, standard fields KirraWatch reads reliably."),
 ("JSON / XML / CSV / key=value","Structured log layouts from servers and applications. KirraWatch maps common field names (src_ip, dst_port, user, action, category) into one event schema."),
 ("NetFlow / IPFIX / sFlow","Traffic summaries like a phone bill: who talked to whom, how much data, which port. No message content. NetFlow/IPFIX port 2055, sFlow port 6343; sampled means estimated from a sample."),
 ("SNMP trap","A device status signal — link down/up, restart, hardware or authentication warning. KirraWatch listens on UDP 1162; community strings are never stored."),
 ("DNS / DHCP / VPN / RADIUS","Network service logs: name lookups, address leases, remote-access tunnels, and login checks. KirraWatch categorises them so Investigate/Cases work the same as firewall events."),
 ("Blocked vs allowed","Blocked = firewall stopped it, it did not get through (good). Allowed = let through, normal for browsing/apps. Serious + allowed needs a check."),
 ("Severity 1-10","How serious the type of event is: 1 harmless info/test, 10 most serious. Serious + blocked = handled; serious + allowed = act."),
 ("Port / service","Port is a door number on a device; service is what usually lives behind that door. 443 = secure web, 22 = SSH remote login, 6881 = commonly torrent/P2P."),
 ("MITRE ATT&CK","A public catalogue of attacker tricks (e.g. port scanning, brute-force logins). KirraWatch tags events with the trick they resemble."),
 ("Threat intel","A list of known bad addresses. If a device talks to one, KirraWatch raises a red warning."),
 ("Essential Eight","Australian Signals Directorate's 8 basic protections (patching, MFA, backups...). KirraWatch shows evidence/gaps — indicative only, not a formal audit."),
 ("MFA / 2FA","Password plus a second proof (phone app code or security key), so a stolen password alone is not enough."),
 ("SIEM / SOC","SIEM collects and explains security logs; SOC is the people/process watching and responding. KirraWatch is the SIEM agent that explains findings in plain English."),
 ("Source","Where the data came from — firewall/gateway, flow records, endpoint manager, server log or agent. Every finding shows its source so you know what to trust/check."),
 ("Endpoint security manager","A small agent on each computer reports logins, file changes and missing patches to a manager. KirraWatch receives the manager's forwarded alerts and explains them."),
 ("KirraWatch Agent","KirraWatch's own lightweight agent for Windows/Linux/macOS. It sends heartbeat/inventory/patch/antivirus/firewall/login/file-change evidence directly to KirraWatch with a shared token."),
 ("FIM (file integrity)","Watching important files and reporting when they change — like a tamper seal. Unexpected change to a system file = check that computer."),
 ("CVE / vulnerability","A known security hole in software, numbered CVE-year-number. Critical/high CVE on a device = patch/update that app soon."),
 ("Unknown device","An address KirraWatch sees but cannot name (no gateway/agent name, no reverse DNS). If you do not recognise it, check your router/gateway client list and consider blocking it."),
 ("Network health / silent gap","KirraWatch checks whether every log source went quiet at the same time. All sources stopping together suggests WAN/ISP, gateway or collector trouble; logs continuing through client disconnects suggests DHCP/session, Wi-Fi roaming/AP or device sleep."),
 ("DHCP lease","The time limit on the address (IP) your router lends a device. When it expires/renews badly, many devices can disconnect at similar connected-times."),
 ("Top talkers","Devices moving the most data (from flow records). Big talker is not automatically bad — backups/streaming are big too; unknown device + big data = check."),
]

def source_breakdown(store, day_ago):
    rows=store.query("SELECT COALESCE(NULLIF(source,''),vendor) source, vendor, COUNT(*) c,"
      " SUM(action='blocked') blocked, SUM(COALESCE(bytes,0)) bytes, MAX(ts) last_received"
      " FROM events WHERE ts>=? GROUP BY source,vendor ORDER BY c DESC",(day_ago,))
    for r in rows:
        r["label"]=SOURCE_LABELS.get(r["vendor"]) or {"UniFi UDM":"Firewall / gateway","Sophos":"Firewall / gateway",
          "Wazuh":"Endpoint security manager","Suricata":"Intrusion detection","Zeek":"Network connection records",
          "pfSense/OPNsense":"Firewall / gateway"}.get(r["source"],r["source"])
        r["data_type"],r["meaning"]=SOURCE_DATA_TYPES.get(r["vendor"],SOURCE_DATA_TYPES.get(r["source"],
          ("Log messages","Security diary messages from this source — what happened, when, and whether it was blocked.")))
        r["bytes_human"]=_fmt_bytes(r["bytes"])
        dev=store.query("SELECT device,COUNT(*) c FROM events WHERE ts>=? AND COALESCE(NULLIF(source,''),vendor)=? AND device!=''"
                        " GROUP BY device ORDER BY c DESC LIMIT 3",(day_ago,r["source"]))
        r["devices"]=[d["device"] for d in dev]
    return rows

# ---------------------------------------------------------------- network health
def _parse_ts(x):
    try:
        d=datetime.fromisoformat(str(x).replace("Z","+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None

def _fmt_ts(d):
    if not d: return ""
    loc=d.astimezone()
    return loc.strftime("%d %b %H:%M")+" "+(loc.tzname() or "")

def network_health(store, days=7):
    """Plain-English network-drop evidence from logs KirraWatch already has.

    How found: (1) look for silent gaps where *every* source stops at once
    (WAN/ISP/gateway/collector suspect), (2) count client disconnect messages
    and cluster them in time, (3) check connected-duration/DHCP wording.
    Logs continuing through disconnects = client/session/AP issue is more
    likely than gateway reboot or ISP outage. Indicative, not proof."""
    now=datetime.now(timezone.utc); since=(now-timedelta(days=days)).isoformat(timespec="seconds")
    rows=store.query("SELECT ts,vendor,source,device,message,raw FROM events WHERE ts>=? ORDER BY ts",(since,))
    ev=[]
    for r in rows:
        d=_parse_ts(r["ts"])
        if d: ev.append((d,r))
    def gaps(items):
        out=[]
        for (d1,_),(d2,_) in zip(items,items[1:]):
            m=(d2-d1).total_seconds()/60
            if m>=5: out.append({"from":_fmt_ts(d1),"to":_fmt_ts(d2),"minutes":round(m,1),
                                 "from_ts":d1.isoformat(timespec="seconds"),"to_ts":d2.isoformat(timespec="seconds")})
        return sorted(out,key=lambda x:-x["minutes"])
    all_gaps=gaps(ev); biggest=all_gaps[0] if all_gaps else None
    by_source={}
    for d,r in ev:
        k=SOURCE_LABELS.get(r.get("source") or r.get("vendor") or "generic", r.get("source") or r.get("vendor") or "generic")
        by_source.setdefault(k,[]).append((d,r))
    source_gaps=[]
    for k,items in sorted(by_source.items()):
        g=gaps(items)
        source_gaps.append({"source":k,"events":len(items),
          "first":_fmt_ts(items[0][0]),"last":_fmt_ts(items[-1][0]),
          "biggest_gap_minutes":g[0]["minutes"] if g else 0,
          "biggest_gap":(g[0]["from"]+" to "+g[0]["to"]) if g else "none over 5 minutes"})
    disc_words=("disconnected","disconnect","deauthenticated","deauth","client left","roamed away")
    disc=[(d,r) for d,r in ev if any(w in ((r.get("message") or "")+" "+(r.get("raw") or "")).lower() for w in disc_words)]
    clusters=[]
    for d,r in disc:
        if clusters and (d-clusters[-1]["_last"]).total_seconds()<=900:
            c=clusters[-1]; c["_last"]=d; c["count"]+=1
            if r.get("device"): c["_devices"].add(r["device"])
        else:
            clusters.append({"_start":d,"_last":d,"count":1,"_devices":{r["device"]} if r.get("device") else set()})
    cluster_out=[]
    for c in clusters:
        if c["count"]>=3:
            cluster_out.append({"from":_fmt_ts(c["_start"]),"to":_fmt_ts(c["_last"]),"count":c["count"],
              "devices":sorted(c["_devices"])[:6],
              "evidence":f"{c['count']} disconnect message(s) {_fmt_ts(c['_start'])} to {_fmt_ts(c['_last'])}"})
    durations=[]
    for d,r in disc:
        txt=(r.get("message") or "")+" "+(r.get("raw") or "")
        m=re.search(r"connected[^0-9]{0,24}(\d+(?:\.\d+)?)\s*(h|hr|hour)",txt,re.I)
        if m: durations.append(float(m.group(1)))
        else:
            m=re.search(r"connected[^0-9]{0,24}(\d+)\s*(m|min|minute)",txt,re.I)
            if m: durations.append(int(m.group(1))/60)
    durations.sort()
    dhcp=[(d,r) for d,r in ev if "dhcp" in ((r.get("message") or "")+" "+(r.get("raw") or "")).lower()]
    dhcp_words=[(d,r) for d,r in dhcp if re.search(r"lease|renew|expir|decline|nak",((r.get("message") or "")+" "+(r.get("raw") or "")).lower())]
    wan=[(d,r) for d,r in ev if re.search(r"\bwan\b|internet (down|offline|lost|restored)|uplink (down|offline|lost)|gateway (offline|down|reboot)|isp|failover",
          ((r.get("message") or "")+" "+(r.get("raw") or "")).lower())]
    ap_counts={}
    for d,r in disc:
        txt=(r.get("message") or "")+" "+(r.get("raw") or "")
        m=re.search(r"(?:ap|access point|ssid)[=:\s]+([A-Za-z0-9_.-]{2,40})",txt,re.I)
        k=(r.get("device") or (m.group(1) if m else "") or "device not named in log")
        ap_counts[k]=ap_counts.get(k,0)+1
    top_ap=sorted(ap_counts.items(),key=lambda x:-x[1])[:5]
    day_ago=now-timedelta(hours=24)
    disc_24=sum(1 for d,_ in disc if d>=day_ago)
    if not ev:
        status,verdict="amber","No logs yet, so KirraWatch cannot tell whether the network dropped."
        action="Point any firewall/router syslog to port 5514 and flow records to port 2055, send a test event, then re-check here."
    elif biggest and biggest["minutes"]>=15:
        status="red" if biggest["minutes"]>=30 else "amber"
        verdict=(f"Possible WAN/ISP, gateway or collector outage: every source went quiet for "
                 f"{biggest['minutes']:.0f} minutes ({biggest['from']} to {biggest['to']}). "
                 "All sources stopping together is the outage pattern.")
        action="Check gateway/router uptime/WAN history for that exact window and ISP outage notices; also confirm KirraWatch host stayed on."
    elif cluster_out:
        status="amber"
        verdict=(f"No all-source silent gap over 5 minutes in {days} days, and logs kept arriving through "
                 f"{len(disc)} client disconnect message(s) in {len(cluster_out)} cluster(s). "
                 "That points away from ISP/gateway reboot and towards client session, DHCP lease, Wi-Fi roaming/AP or device sleep.")
        action=("Check router DHCP lease time, AP roaming/minimum-RSSI settings and client sleep/power saving. "
                "Wired devices disconnecting at the same time = check switch/DHCP; Wi-Fi only = check AP coverage/roaming.")
    elif disc:
        status="green"
        verdict=f"{len(disc)} client disconnect message(s), no big cluster and no all-source gap over 5 minutes. Looks like normal client coming/going."
        action="No action unless users felt drops; then note the exact time and compare with evidence below."
    else:
        status="green"
        verdict=f"No client disconnect messages and no all-source silent gap over 5 minutes in {days} days. No network-drop evidence in logs."
        action="No action. If a drop is felt, note the exact time; KirraWatch needs gateway client/activity logging on to see it."
    pattern=""
    if durations:
        med=durations[len(durations)//2]
        pattern=(f"Connected-duration wording found on {len(durations)} disconnect(s): typical about {med:.1f} hours "
                 f"(range {durations[0]:.1f}-{durations[-1]:.1f} hours). Similar durations across many clients suggest "
                 "DHCP lease/session expiry rather than random Wi-Fi loss.")
    elif dhcp_words:
        pattern=f"{len(dhcp_words)} DHCP lease/renew/expiry message(s) seen — compare their timestamps with disconnect clusters."
    else:
        pattern="No connected-duration or DHCP lease wording in disconnect logs, so DHCP/session expiry cannot be confirmed from logs alone."
    evidence=[]
    evidence.append(f"Checked {len(ev)} log message(s), {days} days, sources: {', '.join(sorted(by_source)) or 'none'}.")
    evidence.append("Biggest all-source silent gap: "+(f"{biggest['minutes']:.1f} minutes, {biggest['from']} to {biggest['to']}." if biggest else "none over 5 minutes — gateway/flow logs kept arriving."))
    evidence.append(f"Client disconnect messages: {len(disc)} in {days} days ({disc_24} in last 24h).")
    for c in cluster_out[:5]: evidence.append("Cluster: "+c["evidence"]+(" · devices: "+", ".join(c["devices"]) if c["devices"] else ""))
    evidence.append(f"WAN/ISP/uplink/gateway-offline messages: {len(wan)}"+(f", latest {_fmt_ts(wan[-1][0])}." if wan else "."))
    evidence.append(f"DHCP messages: {len(dhcp)} total, {len(dhcp_words)} lease/renew/expiry.")
    if top_ap and disc: evidence.append("Disconnects by device/AP named in log: "+", ".join(f"{k} ({v})" for k,v in top_ap)+".")
    how=[
      "1. Silent-gap test: KirraWatch sorts every log by time. If gateway + flow + agents all stop together, suspect WAN/ISP, gateway or this collector. If logs keep arriving, gateway and collector were alive.",
      "2. Disconnect clusters: messages containing disconnected/deauthenticated are counted and grouped when within 15 minutes of each other. Many clients at once = shared cause (DHCP/AP/switch), one client = that device.",
      "3. Duration/DHCP pattern: 'connected for X hours' wording and DHCP lease/renew/expiry messages are compared with cluster times. Similar connected times = lease/session expiry pattern.",
      "4. Gateway/AP check: WAN/uplink/gateway-offline wording and the device/AP named in each disconnect are listed as evidence with timestamps.",
      "See it yourself: top tab Events / Hunt → search box type disconnected → Search. Try also deauthenticated, dhcp and wan. Source filter: Firewall / gateway."]
    return {"title":"Network health — did the network drop?","status":status,"verdict":verdict,"action":action,
      "source":", ".join(sorted(by_source)) or "no source yet","days":days,
      "plain":verdict,"evidence":evidence,"how_found":how,"pattern":pattern,
      "disconnects":len(disc),"disconnects_24h":disc_24,"clusters":cluster_out,
      "biggest_gap":biggest,"source_gaps":source_gaps,"wan_events":len(wan),
      "dhcp_events":len(dhcp),"dhcp_lease_events":len(dhcp_words),
      "chart":[{"k":"Disconnects (7d)","c":len(disc)},{"k":"Disconnect clusters","c":len(cluster_out)},
               {"k":"WAN/ISP messages","c":len(wan)},{"k":"DHCP lease messages","c":len(dhcp_words)},
               {"k":"Biggest silent gap (min)","c":round(biggest["minutes"]) if biggest else 0}],
      "hunt":"Events / Hunt tab → search: disconnected → Search (also try deauthenticated, dhcp, wan; source filter Firewall / gateway)"}

# ---------------------------------------------------------------- Essential Eight + SOC panels
def essential_eight(store,cfg,ev):
    """ASD Essential Eight, plain English, evidence from KirraWatch sources only.
    Honest: logs alone cannot prove maturity — no ML claim, not a formal audit."""
    total,blocked,auth,p2p,crit = ev["total"],ev["blocked"],ev["auth"],ev["p2p"],ev["critical"]
    srcs=ev["sources"]; names=", ".join(x["label"] for x in srcs) or "no source yet"
    integ=cfg.get("integrations",{}) or {}
    src_labels=[x["label"] for x in srcs]
    wazuh_events=sum(x["c"] for x in srcs if x["label"] in ("Endpoint security manager","Wazuh","KirraWatch Agent"))
    wazuh_on=bool(wazuh_events or (cfg.get("wazuh",{}) or {}).get("installed") or (integ.get("wazuh",{}) or {}).get("enabled"))
    wazuh_ev=(f"{wazuh_events} Endpoint-manager/Agent event(s) received in 24h (FIM/vuln/auth/policy evidence). " if wazuh_events else "")
    backup_on=bool((integ.get("kirrabackup",{}) or {}).get("enabled"))
    admin_on=bool((cfg.get("admin",{}) or {}).get("hash") or (cfg.get("auth",{}) or {}).get("password_hash"))
    def c(n,name,plain,status,evidence,gap,action):
        return {"n":n,"name":name,"plain":plain,"status":status,"evidence":evidence,
                "gap":gap,"action":action,"source":names}
    controls=[
     c(1,"Application control","Only approved apps should run; unknown apps are blocked.",
       "partly" if (p2p or blocked) else "unknown",
       f"{blocked} blocked event(s) incl. {p2p} P2P/torrent-type — firewall app/policy blocking is working." if blocked else "No blocking evidence yet.",
       "No endpoint allow-list evidence (which apps may run on each computer).",
       "Turn on application control / allow-listing on computers (e.g. Wazuh FIM + OS policy); keep gateway app policies on."),
     c(2,"Patch applications","Keep apps updated so known holes are closed.",
       "partly" if wazuh_on else "unknown",
       (wazuh_ev+"Patch/vulnerability evidence is flowing.") if wazuh_events else "Endpoint-manager integration on — vulnerability data can flow here." if wazuh_on else "No patch/vulnerability source connected yet.",
       "KirraWatch cannot see app versions or missing patches from firewall logs.",
       "Connect endpoint agents (vulnerability detection) or an inventory tool; patch browsers/PDF/Office first."),
     c(3,"Configure Microsoft Office macro settings","Block macros in Office files from the internet — a common malware trick.",
       "unknown","No Microsoft Office evidence in current sources.",
       "Cannot tell macro settings from firewall/flow logs.",
       "Set Office to block macros from internet files (Group Policy / M365 policy), then record it here via endpoint/policy check."),
     c(4,"User application hardening","Make browsers/PDF readers safer; block risky web content.",
       "partly" if blocked else "unknown",
       f"{crit} serious event(s) seen, {blocked} blocked by firewall/IPS." if total else "No events yet.",
       "Browser/PDF hardening settings are not visible in current sources.",
       "Keep gateway intrusion/content filtering on; harden browsers (block ads/trackers, PDF in browser), remove Java/Flash leftovers."),
     c(5,"Restrict administrative privileges","Admin accounts only for admin work, not daily use.",
       "partly" if (admin_on or auth) else "unknown",
       (f"{auth} failed-login event(s) watched. " if auth else "")+("KirraWatch admin login is set." if admin_on else "KirraWatch admin login not confirmed."),
       "Daily-use vs admin account separation on computers/gateway is not proven by logs.",
       "Separate admin accounts, least privilege, review who is gateway/NAS admin monthly."),
     c(6,"Patch operating systems","Keep Windows/macOS/Linux updated.",
       "partly" if wazuh_on else "unknown",
       (wazuh_ev+"OS patch/vuln evidence is flowing.") if wazuh_events else "Wazuh integration on — OS patch/vuln evidence can flow here." if wazuh_on else "No OS patch source connected yet.",
       "Firewall logs do not show OS patch level.",
       "Enable automatic OS updates everywhere; connect an endpoint manager for patch/vulnerability reporting."),
     c(7,"Multi-factor authentication (MFA)","Password plus a second proof (app code/key) for important logins.",
       "partly" if auth else "unknown",
       f"{auth} failed-login event(s) in 24h — logins are being watched." if auth else "No login events seen yet.",
       "MFA on/off for email, gateway, VPN, NAS is not visible in current sources.",
       "Turn on MFA for email, gateway, VPN and NAS/admin accounts first; check failed logins above."),
     c(8,"Regular backups","Backups you can actually restore, tested, with a copy attackers cannot reach.",
       "partly" if backup_on else "unknown",
       (f"KirraBackup hook enabled; log retention {cfg.get('retention_days',30)} days." if backup_on
        else f"Only log retention ({cfg.get('retention_days',30)} days) is known — that is not a backup."),
       "No backup success/restore-test evidence connected yet.",
       "Connect KirraBackup/PBS status here; keep offline/off-site copy; test a restore and record the date."),
    ]
    seen=sum(1 for x in controls if x["status"]=="partly")
    return {"title":"Essential Eight (ASD) — where you stand",
      "overall":f"Evidence partly seen for {seen} of 8 controls from: {names}. "
                "This is an indicative guide from logs, NOT a formal audit and NOT a maturity-level claim — "
                "ASD maturity levels need every control proven, including settings KirraWatch cannot see yet.",
      "controls":controls,
      "next":"Biggest wins next: MFA everywhere, backups with a tested restore, patch evidence via endpoint manager, then application control."}

def soc_panels(store,cfg,ev):
    day=ev["day_ago"]; week=(datetime.now(timezone.utc)-timedelta(days=7)).isoformat(timespec="seconds")
    def one(sql,args):
        r=store.query(sql,args); return r[0]["c"] if r else 0
    assets=store.query("SELECT src_ip ip, MAX(NULLIF(device,'')) device,"
      " COALESCE(NULLIF(source,''),vendor) source, COUNT(*) c, SUM(action='blocked') blocked, MAX(ts) last_seen"
      " FROM events WHERE ts>=? AND src_scope='private' AND src_ip!='' GROUP BY src_ip,source ORDER BY c DESC LIMIT 12",(day,))
    _aliases=device_aliases(store); _agent_names=agent_hostnames(store,[a["ip"] for a in assets])
    prewarm_hostnames([a["ip"] for a in assets if a["ip"] not in _aliases and a["ip"] not in _agent_names])
    for a in assets:
        a["source"]=SOURCE_LABELS.get(a["source"],a["source"])
        # Hostname primary, IP secondary: alias > agent/gateway > reverse DNS/mDNS.
        _h=host_identity(store,a["ip"],a.get("device") or "",aliases=_aliases,agent_names=_agent_names,wait=0)
        a["hostname"]=_h["hostname"]; a["label"]=_h["label"]; a["host_source"]=_h["source"]
        a["known"]=_h["known"]; a["name"]=_h["hostname"] or "Unknown device"; a["ip_address"]=a["ip"]
        a["warning"]="" if a["known"] else "Unknown device — KirraWatch cannot name it. If you do not recognise this address in your router/gateway client list, check/block it."
    by_src={}
    for a in assets: by_src[a["source"]]=by_src.get(a["source"],0)+a["c"]
    asset_chart=[{"k":k,"c":v} for k,v in sorted(by_src.items(),key=lambda x:-x[1])]
    asset_total=sum(a["c"] for a in assets); asset_blocked=sum(a["blocked"] or 0 for a in assets)
    named=sum(1 for a in assets if a.get("known"))
    unknown=[a for a in assets if not a.get("known")]
    audiences={
      "users":(f"{len(assets)} device(s) seen, {named} named, {len(unknown)} unknown. "
               +("Unknown device(s): "+", ".join(a["label"] for a in unknown[:4])+" — tell IT/your admin if you do not recognise them." if unknown else "Every seen device has a friendly name.")),
      "managers":(f"Asset visibility: {named}/{len(assets)} devices identified by name (gateway/endpoint/agent/reverse DNS); "
                  f"{asset_blocked} blocked event(s) from private devices in 24h. Unknown devices need owner confirmation."),
      "board":(f"Endpoint/network visibility covers {len(assets)} seen device(s); {len(unknown)} unidentified. "
               "Unidentified devices are the main asset risk — full inventory joins via gateway inventory + endpoint/KirraWatch agents.")}
    auth_actions=store.query("SELECT action k,COUNT(*) c FROM events WHERE ts>=? AND category='authentication' GROUP BY action ORDER BY c DESC",(day,))
    integ=cfg.get("integrations",{}) or {}
    def hook(k,label,plain):
        v=integ.get(k,{}) or {}
        return {"key":k,"label":label,"plain":plain,"enabled":bool(v.get("enabled")),
                "url":v.get("url",""),"status":"connected (hook on)" if v.get("enabled") else "not connected yet"}
    vuln_c=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='vulnerability'",(day,))
    fim_c=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='file-integrity'",(day,))
    endpoint_c=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND vendor IN ('wazuh','kirrawatch-agent')",(day,))
    weekly={"events":one("SELECT COUNT(*) c FROM events WHERE ts>=?",(week,)),
      "blocked":one("SELECT COUNT(*) c FROM events WHERE ts>=? AND action='blocked'",(week,)),
      "auth":one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='authentication'",(week,)),
      "critical":one("SELECT COUNT(*) c FROM events WHERE ts>=? AND severity>=8",(week,)),
      "sources":", ".join(x["label"] for x in ev["sources"]) or "no source yet"}
    weekly["text"]=(f"Weekly KirraWatch report: {weekly['events']} events, {weekly['blocked']} blocked, "
      f"{weekly['critical']} serious, {weekly['auth']} failed logins (7 days). Sources: {weekly['sources']}. "
      "Blocked = stopped by firewall, good. Serious + allowed = check first. "
      "Network health: see Network health panel/report section for WAN gap + disconnect evidence. "
      "Essential Eight: see panel — indicative only, not a formal audit.")
    return {
     "network":network_health(store,7),
     "assets":{"title":"Asset inventory — devices KirraWatch has seen","source":"Firewall/gateway, flow records and syslog (private addresses, 24h)",
       "plain":"Hostname first, IP address small underneath. Names come from your manual alias, then agent/gateway-reported hostname, then cached reverse DNS/mDNS (LAN only). Unknown device = check it, or set an alias. Seen-assets, not a full inventory until gateway inventory + agents join.",
       "items":assets,"chart":asset_chart,"total":asset_total,"blocked":asset_blocked,
       "named":named,"unnamed":len(assets)-named,"unknown":unknown,"audiences":audiences},
     "identity":{"title":"Identity & MFA — logins","source":", ".join(x["label"] for x in ev["sources"]) or "no source yet",
       "plain":f"{ev['auth']} failed-login event(s) in 24h. MFA status itself is not visible yet — confirm MFA on email/gateway/VPN/NAS.",
       "chart":auth_actions or [{"k":"No login events yet","c":1}],
       "action":"MFA on important accounts; investigate repeated failures; separate admin accounts."},
     "patch":{"title":"Patch & vulnerability","source":("Endpoint manager / KirraWatch Agent" if endpoint_c else "Endpoint-manager hook" if (integ.get("wazuh",{}) or {}).get("enabled") else "no patch source yet"),
       "plain":(f"{vuln_c} vulnerability/patch event(s), {fim_c} file-integrity event(s), {endpoint_c} endpoint event(s) in 24h from endpoint manager/Agent. Critical/high CVE = patch that app/device soon." if endpoint_c else "Firewall logs cannot prove patching. Connect Wazuh (manager forward) or KirraWatch Agent for app/OS vulnerability evidence (Essential Eight 2 + 6)."),
       "chart":[{"k":"Vulnerability events (24h)","c":vuln_c},{"k":"File-integrity events (24h)","c":fim_c},{"k":"Endpoint events (24h)","c":endpoint_c}],
       "action":"Endpoint agents via manager forward, or KirraWatch Agent direct, on key computers; patch browsers/Office/OS; review critical vulns weekly."},
     "backup":{"title":"Backup health","source":"KirraBackup hook" if (integ.get("kirrabackup",{}) or {}).get("enabled") else "no backup source yet",
       "plain":f"Log retention is {cfg.get('retention_days',30)} days — that is not a backup. No restore-test evidence connected yet.",
       "chart":[{"k":"Log retention (days)","c":min(int(cfg.get('retention_days',30) or 0),30)},
                {"k":"Gap to 30 days","c":max(0,30-int(cfg.get('retention_days',30) or 0))}],
       "action":"Connect KirraBackup/PBS status; offline/off-site copy; test restore monthly and record date."},
     "weekly":{"title":"Weekly report (plain English)","source":weekly["sources"],"plain":weekly["text"],
       "chart":[{"k":"All events","c":weekly["events"]},{"k":"Blocked","c":weekly["blocked"]},
                {"k":"Serious (severity 8+)","c":weekly["critical"]},{"k":"Failed logins","c":weekly["auth"]}],
       "action":"Download/share from /api/report.txt; review red first, then amber."},
     "playbooks":[
       {"title":"Playbook: torrent/P2P blocked","source":"Firewall / gateway","steps":["Check named device — expected torrent app?","Unexpected: remove app, antivirus scan.","Repeat: block device/app in your firewall/gateway, open a case."]},
       {"title":"Playbook: many failed logins","source":"Firewall / authentication logs","steps":["Identify account + source address.","Change password, turn on MFA.","Block source if external; check success logins after failures."]},
       {"title":"Playbook: serious traffic allowed","source":"Firewall / intrusion-detection logs","steps":["Open Events/Hunt severity 8+.","Identify device; disconnect if unsure.","Scan device, block destination, open a case."]},
       {"title":"Playbook: known bad address (threat intel)","source":"Threat intel list","steps":["Disconnect device from network if unsure.","Antivirus/EDR scan.","Block address in your firewall/gateway; check other devices contacted it."]}],
     "hooks":[hook("unifi_api","Gateway inventory API","Device/client inventory, names, firmware — read-only API key stays in KirraNAS secret store, never pasted here."),
              hook("wazuh","Endpoint security manager","Agents: patch/vuln, FIM, login and file evidence for Essential Eight."),
              hook("kirrabackup","KirraBackup","Backup success + restore-test evidence for Essential Eight 8.")],
    }


HANDLED_CASE_STATUSES=("resolved","closed","false_alarm","ignored")
WARNING_CATEGORY={"threat-intel":"threat-intel","auth":"authentication",
 "repeated-auth-failures":"authentication","p2p":"p2p","fim":"file-integrity",
 "vuln":"vulnerability","patch-reboot":"vulnerability"}
# title words that identify a warning kind when an older/manual case has no
# category saved (Rasel 28 Dec: Case "Many failed logins" category='' closed,
# RED warning stayed). Matching must not depend on category alone.
WARNING_TITLE_WORDS={"auth":("failed login","authentication","login failure"),
 "repeated-auth-failures":("failed login","authentication"),
 "threat-intel":("known bad","threat intel","threat-intel"),
 "crit-allowed":("allowed through","serious traffic"),
 "critical-blocked":("serious attempts","blocked"),
 "p2p":("peer-to-peer","p2p","torrent"),
 "unknown":("unknown device",),
 "fim":("files changed","file-integrity","fim"),
 "vuln":("vulnerabilit","patching","patch"),
 "possible-port-scan":("port scan",),"high-risk-port":("high-risk port",),
 "possible-beaconing":("beaconing",),"block-rate-spike":("block-rate",)}
def _parse_ts(v):
    try: return datetime.fromisoformat(str(v).replace("Z","+00:00"))
    except Exception: return None
def warning_disposition(store, warning):
    """Handled info when user already dealt with this warning, else None.

    A resolved/closed/false-alarm/ignored case (or active suppression)
    matching by category, title, source or device turns the warning GREEN
    handled for 24h from the decision — new matching events in that window
    are counted and shown, they do NOT instantly revive RED (continuous
    failed logins made closing useless). After 24h, if it is still
    happening, the warning returns as a reminder. Reopen revives at once.
    Events are never deleted; they stay searchable."""
    kind=str(warning.get("kind") or ""); params=warning.get("params") or {}
    category=WARNING_CATEGORY.get(kind,"")
    device=str(params.get("device") or params.get("src_ip") or "")
    try:
        sup=alert_suppressed(store,{"rule":kind,"device":device,"category":category})
        if not sup:
            for ip in params.get("src_ips") or []:
                sup=alert_suppressed(store,{"rule":kind,"device":ip,"category":category})
                if sup: break
        if sup:
            return {"handled":True,"via":"suppression","status":"ignored",
                    "until":str(sup.get("expires") or ""),"case_id":None,"new_since":0}
    except Exception:
        pass
    if kind in ("no-logs","patch-reboot"):
        return None  # patch-reboot handled via pending_actions() itself
    now=datetime.now(timezone.utc)
    title_words=WARNING_TITLE_WORDS.get(kind,())
    wtitle=str(warning.get("title") or "").casefold()
    for c in store.query("SELECT * FROM cases WHERE status IN ('resolved','closed','false_alarm','ignored') ORDER BY id DESC"):
        decided=_parse_ts(c.get("closed_at") or c.get("updated") or "")
        if decided is None: continue
        if decided.tzinfo is None: decided=decided.replace(tzinfo=timezone.utc)
        until=decided+timedelta(hours=24)
        if now>until: continue  # handled window over: remind again if still happening
        ccat=str(c.get("category") or "").strip().lower()
        cdev=str(c.get("device") or "").strip()
        ctitle=str(c.get("title") or "").casefold()
        csource=str(c.get("source") or "").casefold()
        if device and cdev and cdev.casefold()!=device.casefold() and cdev not in (params.get("src_ips") or []):
            continue
        matched=False
        if category and ccat==category: matched=True
        if not matched and title_words and any(w in ctitle for w in title_words): matched=True
        if not matched and wtitle and wtitle in ctitle: matched=True
        if not matched and kind=="unknown" and cdev and cdev in (params.get("src_ips") or []): matched=True
        if not matched and not category and device and cdev and cdev.casefold()==device.casefold(): matched=True
        if not matched and not ccat and csource and csource in str(warning.get("source") or "").casefold() and title_words and any(w in ctitle for w in title_words):
            matched=True
        if not matched: continue
        # count matching events since the decision (shown, not reviving RED)
        ds=decided.isoformat(timespec="seconds")
        try:
            if category:
                rows=store.query("SELECT COUNT(*) c FROM events WHERE category=? AND ts>=?",(category,ds))
            elif kind=="crit-allowed":
                rows=store.query("SELECT COUNT(*) c FROM events WHERE severity>=8 AND action='allowed' AND ts>=?",(ds,))
            elif kind=="critical-blocked":
                rows=store.query("SELECT COUNT(*) c FROM events WHERE severity>=8 AND action='blocked' AND ts>=?",(ds,))
            elif kind=="unknown":
                rows=store.query("SELECT COUNT(*) c FROM events WHERE src_scope='private' AND src_ip!='' AND COALESCE(device,'')='' AND ts>=?",(ds,))
            else:
                rows=store.query("SELECT COUNT(*) c FROM events WHERE ts>=?",(ds,))
            new_since=int(rows[0]["c"]) if rows else 0
        except Exception:
            new_since=0
        return {"handled":True,"via":"case","status":str(c.get("status") or ""),
                "case_id":c.get("id"),"closed_by":str(c.get("closed_by") or ""),
                "decided":ds,"until":until.isoformat(timespec="seconds"),
                "new_since":new_since}
    return None
def warning_handled(store, warning):
    return warning_disposition(store,warning) is not None

def plain_summary(store, cfg=None):
    cfg=cfg or DEFAULT_CONFIG
    day_ago=(datetime.now(timezone.utc)-timedelta(hours=24)).isoformat(timespec="seconds")
    def one(sql,args=(day_ago,)):
        r=store.query(sql,args); return r[0]["c"] if r else 0
    total=one("SELECT COUNT(*) c FROM events WHERE ts>=?")
    blocked=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND action='blocked'")
    allowed=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND action='allowed'")
    critical=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND severity>=8")
    crit_allowed=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND severity>=8 AND action='allowed'")
    intel=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='threat-intel'")
    auth=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='authentication'")
    p2p=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='p2p'")
    sources=source_breakdown(store,day_ago)
    top_dev=store.query("SELECT device k,COUNT(*) c FROM events WHERE ts>=? AND device!='' GROUP BY device ORDER BY c DESC LIMIT 1",(day_ago,))
    top_src=store.query("SELECT src_ip k,COUNT(*) c FROM events WHERE ts>=? AND src_ip!='' GROUP BY src_ip ORDER BY c DESC LIMIT 1",(day_ago,))
    top_dst=store.query("SELECT dst_ip k,country,COUNT(*) c FROM events WHERE ts>=? AND dst_ip!='' GROUP BY dst_ip ORDER BY c DESC LIMIT 1",(day_ago,))
    top_port=store.query("SELECT dst_port k,service,COUNT(*) c FROM events WHERE ts>=? AND dst_port IS NOT NULL GROUP BY dst_port ORDER BY c DESC LIMIT 1",(day_ago,))
    talkers=store.query("SELECT src_ip k,SUM(COALESCE(bytes,0)) bytes,SUM(COALESCE(packets,0)) packets,COUNT(*) flows"
      " FROM events WHERE ts>=? AND vendor IN ('netflow','ipfix') AND src_ip!='' GROUP BY src_ip ORDER BY bytes DESC LIMIT 5",(day_ago,))
    for t in talkers:
        t["bytes_human"]=_fmt_bytes(t["bytes"])
        _h=host_identity(store,t["k"]); t["hostname"]=_h["hostname"]; t["label"]=_h["label"]
    for _top in (top_src,top_dst):
        if _top:
            _h=host_identity(store,_top[0]["k"]); _top[0]["hostname"]=_h["hostname"]; _top[0]["label"]=_h["label"]
    alerts=compute_alerts(store,cfg)
    warnings=[]
    def warn(level,title,detail,action,source="",kind="",params=None):
        warnings.append({"level":level,"title":title,"detail":detail,"action":action,"source":source,
                         "kind":kind or "all","params":params or {}})
    src_names=", ".join(x["label"] for x in sources) or "no source yet"
    if intel: warn("red","Known bad address contacted",
        f"{intel} event(s) matched your threat-intel list. This can mean a device talked to a known bad server.",
        "Check the device now, disconnect it from network if unsure, run antivirus scan.",src_names,"threat-intel")
    if crit_allowed: warn("red","Serious traffic was allowed through",
        f"{crit_allowed} high-severity event(s) were allowed, not blocked.",
        "Review Events/Hunt for severity 8+, check which device and why it was allowed.",src_names,"crit-allowed")
    if auth>=cfg.get("alerts",{}).get("auth_failures",10): warn("red","Many failed logins",
        f"{auth} failed login event(s) in 24h. Someone or something may be guessing passwords.",
        "Check the account/device, change password, turn on MFA/2FA.",src_names,"auth")
    if p2p: warn("amber","Peer-to-peer / torrent-type traffic blocked",
        f"{p2p} P2P event(s) were blocked"+(f", mostly from device {top_dev[0]['k']}" if top_dev else "")+
        ". Blocked means your firewall stopped it — it did not get through. It usually means a torrent/P2P app is running on that device.",
        "If you expect torrent/P2P on that device, no action. If not, check that device for torrent apps or malware and remove/scan.",src_names,"p2p")
    unknown_devs=store.query("SELECT src_ip,COUNT(*) c FROM events WHERE ts>=? AND src_scope='private' AND src_ip!='' AND COALESCE(device,'')='' GROUP BY src_ip ORDER BY c DESC LIMIT 5",(day_ago,))
    unknown_devs=[u for u in unknown_devs if not host_identity(store,u["src_ip"])["known"]]
    for u in unknown_devs: u["label"]=host_identity(store,u["src_ip"])["label"]
    if unknown_devs: warn("amber","Unknown device(s) on your network",
        "KirraWatch sees traffic from address(es) it cannot name: "+", ".join(f"{u['label']} ({u['c']} events)" for u in unknown_devs)+
        ". No alias, agent/gateway hostname or reverse DNS/mDNS name was found. It may be a new phone/IoT device — or something that should not be there.",
        "Check your router/gateway client list. Recognise it = set a manual alias in KirraWatch (Settings > Device names) or rename it in the gateway. Do not recognise it = block it in your firewall/gateway and investigate.",src_names,"unknown",{"src_ips":[u["src_ip"] for u in unknown_devs]})
    fim_n=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='file-integrity'")
    vuln_n=one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='vulnerability' AND severity>=8")
    def _top_agent_label(category):
        rows=store.query("SELECT device,src_ip,COUNT(*) c FROM events WHERE ts>=? AND category=? "
                         "GROUP BY device,src_ip ORDER BY c DESC LIMIT 1",(day_ago,category))
        return agent_label(store,rows[0].get("device",""),rows[0].get("src_ip","")) if rows else "KirraWatch Agent — unknown device"
    if fim_n: warn("amber","Important files changed (FIM)",
        f"{fim_n} file-integrity event(s), mostly {_top_agent_label('file-integrity')} — watched files were added, modified or deleted. Updates can cause this; unexpected system-file changes can mean tampering.",
        "Open Events/Hunt, category file-integrity. Expected update = ignore. Unexpected = scan that computer and check who logged in.",src_names,"fim")
    if vuln_n: warn("amber","Serious vulnerabilities need patching",
        f"{vuln_n} high/critical vulnerability event(s) (CVE/patch) in 24h, mostly {_top_agent_label('vulnerability')}.",
        "Patch/update the named app/device first (Investigate > Patch now), then re-check. Browsers, PDF, Office and OS first (Essential Eight 2 + 6).",src_names,"vuln")
    pending=pending_actions(store)
    if pending:
        oldest=max(pending,key=lambda x:x.get("age_hours") or 0)
        warn("amber",f"Action Needed — {len(pending)} reboot confirmation(s) waiting",
            f"{oldest['agent_label']} needs a reboot to finish patching (waiting {oldest['age_human']}, Case #{oldest.get('case_id') or '—'}). "
            "Nothing reboots until a logged-in user confirms.",
            "Use the reboot popup or Action Needed list: Reboot now (confirm it's you), Snooze 1h, Tonight, or Later.",
            oldest["agent_label"],"patch-reboot",{"device":oldest.get("device","")})
    for a in alerts:
        if a["rule"] in ("possible-port-scan","high-risk-port","possible-beaconing","block-rate-spike"):
            warn("amber",a["rule"].replace("-"," ").title(),a["detail"]+
                 ". In plain words: unusual probing or repeated contact pattern worth a look.",
                 "Check the source device/IP in Events/Hunt; if unknown, block it in your firewall/gateway and scan the device.",src_names,a["rule"],{k:a[k] for k in ("src_ip","dst_ip","dst_port") if a.get(k) not in (None,"")})
    if critical and not p2p and not crit_allowed: warn("amber","Serious attempts were blocked",
        f"{critical} high-severity event(s), all blocked. Blocked is good — your firewall did its job.",
        "No urgent action. Glance at top device/source below; act only if the device is unknown.",src_names,"critical-blocked")
    if not total: warn("amber","No logs received yet",
        "KirraWatch has received nothing in 24h, so it cannot protect or explain anything yet.",
        "Point any firewall/router/server syslog to this host port 5514, flow records to port 2055, then send a test event.","—","no-logs")
    for w in warnings:
        disp=warning_disposition(store,w)
        if disp:
            w["handled"]=True; w["disposition"]=disp; w["level"]="green"
            if "— handled" not in w["title"]: w["title"]=w["title"]+" — handled"
            who=("Case #"+str(disp["case_id"])+" "+disp["status"].replace("_"," ")) if disp.get("case_id") else "your ignore/false-alarm rule"
            w["detail"]=w["detail"]+f" Handled: {who}"+(f" by {disp['closed_by']}" if disp.get("closed_by") else "")+f". {disp.get('new_since',0)} matching event(s) since then — shown for awareness, not a new alarm. Events stay searchable; if still happening after {str(disp.get('until',''))[:16].replace('T',' ')} UTC this will remind you again. Reopen the case to bring it back now."
            w["action"]="No action needed — you already dealt with this. Reopen the case if it returns or you want it back in Action Needed."
        else:
            w["handled"]=False
    order={"red":0,"amber":1,"green":2}; warnings.sort(key=lambda w:order[w["level"]])
    open_warnings=[w for w in warnings if not w.get("handled")]
    if any(w["level"]=="red" for w in open_warnings):
        status,headline,action_needed="red","Action needed now",True
    elif open_warnings:
        status,headline,action_needed="amber","Protected — please review",True
    elif total:
        status,headline,action_needed="green","All good — nothing worrying",False
    else:
        status,headline,action_needed="amber","Waiting for logs",True
    what=[]
    if total:
        what.append(f"In last 24 hours KirraWatch received {total} log message(s) from: {src_names}.")
        what.append(f"{blocked} were blocked (stopped by firewall — good), {allowed} allowed (normal traffic let through), "
                    f"{total-blocked-allowed} were information only (like test events).")
        if top_dev: what.append(f"Most events came from device {top_dev[0]['k']} ({top_dev[0]['c']} events).")
        elif top_src: what.append(f"Most events came from {top_src[0].get('label') or top_src[0]['k']} ({top_src[0]['c']} events).")
        if top_dst: what.append(f"Most contacted address: {top_dst[0].get('label') or top_dst[0]['k']}"+(f" ({top_dst[0]['country']})" if top_dst[0].get("country") else "")+f", {top_dst[0]['c']} time(s).")
        if top_port:
            pm=PORT_MEANING.get(top_port[0]["k"],"")
            what.append(f"Most used port: {top_port[0]['k']}"+(f" ({top_port[0].get('service')})" if top_port[0].get("service") else "")+
                        (f" — {pm}." if pm else "."))
        if talkers: what.append(f"Biggest talker by data (NetFlow): {talkers[0].get('label') or talkers[0]['k']} sent/received about {talkers[0]['bytes_human']} (sampled estimate).")
    else:
        what.append("No log messages in last 24 hours. Check syslog/NetFlow pointing and send a test event.")
    suggestions=[]
    if p2p: suggestions.append("Check the named device for torrent/P2P apps. Expected = ignore; unexpected = remove app + antivirus scan.")
    if auth: suggestions.append("Turn on MFA/2FA and use a strong unique password where failed logins happened.")
    if blocked and not open_warnings: suggestions.append("Keep firewall/IPS on — blocked events show it is working.")
    if not talkers: suggestions.append("Turn on gateway flow export (collector this host, port 2055) to see top talkers by data volume.")
    suggestions.append("Review this summary daily; act on red first, amber when you have time, green needs nothing.")
    numbers=[f"Events = log messages received ({total} in 24h). More events does not mean more danger — one app can retry many times.",
             f"Blocked = stopped by firewall ({blocked}). Blocked is good; it did not get through.",
             f"Allowed = let through ({allowed}). Normal browsing/apps are allowed.",
             f"Critical severity 8-10 = serious type of event ({critical}). Serious + blocked = handled; serious + allowed = check now.",
             "Port = door number on a device. Example port 443 is secure web, 6881 is commonly torrent/P2P."]
    return {"status":status,"headline":headline,"action_needed":action_needed,
      "action_text":("Yes — see warnings below, red first." if status=="red" else
                     "Review amber warnings below — not an emergency." if status=="amber" and total else
                     "Yes — set up log sending." if not total else "No action needed."),
      "what_happened":what,"warnings":warnings,"suggestions":suggestions,
      "numbers_explained":numbers,"glossary":[{"term":t,"meaning":m} for t,m in GLOSSARY],"sources":sources,"top_talkers":talkers,
      "action_needed_pending":pending,"action_needed_count":len(pending),
      "essential_eight":essential_eight(store,cfg,{"total":total,"blocked":blocked,"auth":auth,"p2p":p2p,"critical":critical,"sources":sources}),
      "soc":soc_panels(store,cfg,{"day_ago":day_ago,"auth":auth,"sources":sources}),
      "top":{"device":top_dev[0] if top_dev else None,"src":top_src[0] if top_src else None,
             "dst":top_dst[0] if top_dst else None,"port":top_port[0] if top_port else None}}


# ---------------------------------------------------------------- investigation (click an alert)
INVESTIGATE_KINDS={
 "threat-intel":("Known bad address contacted","category='threat-intel'","A device talked to an address on your threat-intel list. Treat the named device as suspect until checked."),
 "crit-allowed":("Serious traffic was allowed through","severity>=8 AND action='allowed'","High-severity traffic was let through, not blocked. Find which device and why."),
 "auth":("Many failed logins","category='authentication'","Repeated failed logins can mean password guessing. Check account, device and MFA."),
 "repeated-auth-failures":("Repeated authentication failures","category='authentication'","Repeated failed logins from one source in the last hour."),
 "p2p":("Peer-to-peer / torrent-type traffic blocked","category='p2p'","Blocked P2P usually means a torrent/P2P app on the named device. Blocked = it did not get through."),
 "fim":("Important files changed (FIM)","category='file-integrity'","Watched files changed. Updates can cause this; unexpected system-file changes can mean tampering."),
 "vuln":("Serious vulnerabilities need patching","category='vulnerability' AND severity>=8","High/critical CVE/patch findings. Patch named app/device first."),
 "critical-blocked":("Serious attempts were blocked","severity>=8 AND action='blocked'","Serious attempts stopped by firewall. Act only if device unknown."),
 "possible-port-scan":("Possible port scan","1=1","One source touched many destination ports — probing for open doors."),
 "high-risk-port":("High-risk port blocked","action='blocked' AND dst_port IN (23,445,3389,5900,6379,27017)","Blocked attempts on risky remote-access/database ports."),
 "possible-beaconing":("Possible beaconing","1=1","Same source→destination repeated many times — could be malware check-ins, or a normal app polling."),
 "block-rate-spike":("Block-rate spike","action='blocked'","Many blocked events in a short time."),
 "unknown":("Unknown device(s) on your network","src_scope='private' AND src_ip!=''","Traffic from addresses KirraWatch cannot name. Recognise or block."),
 "patch-reboot":("Reboot confirmation waiting","category='vulnerability'","A patched device is waiting for a logged-in user to confirm reboot. Nothing reboots automatically."),
 "no-logs":("No logs received yet","1=0","No evidence yet — set up log sending first."),
 "all":("All events (24h)","1=1","All events in the last 24 hours."),
}
def investigate(store,cfg=None,kind="all",params=None,hours=24):
    params=params or {}; kind=kind if kind in INVESTIGATE_KINDS else "all"
    title,where,plain=INVESTIGATE_KINDS[kind]
    since=(datetime.now(timezone.utc)-timedelta(hours=hours)).isoformat(timespec="seconds")
    cond=[f"ts>=?","("+where+")"]; args=[since]
    # whitelisted params only, always bound
    for key,col in (("src_ip","src_ip"),("dst_ip","dst_ip"),("device","device"),("vendor","vendor")):
        if params.get(key): cond.append(f"{col}=?"); args.append(str(params[key])[:200])
    if params.get("dst_port") not in (None,""):
        try: cond.append("dst_port=?"); args.append(int(params["dst_port"]))
        except Exception: pass
    ips=[str(x)[:64] for x in (params.get("src_ips") or [])][:20]
    if ips:
        cond.append("src_ip IN (%s)"%",".join("?"*len(ips))); args+=ips
    W=" AND ".join(cond)
    def q(sql,a=None): return store.query(sql,args if a is None else a)
    agg=q(f"SELECT COUNT(*) c,MIN(ts) first_seen,MAX(ts) last_seen,"
          f"SUM(action='blocked') blocked,SUM(action='allowed') allowed,MAX(severity) max_sev,"
          f"SUM(COALESCE(bytes,0)) bytes,SUM(COALESCE(packets,0)) packets FROM events WHERE {W}")[0]
    def top(col,limit=10,extra=""):
        return q(f"SELECT {col} k,COUNT(*) c FROM events WHERE {W} AND {col} IS NOT NULL AND {col}!='' {extra} GROUP BY {col} ORDER BY c DESC LIMIT {limit}")
    devices=q(f"SELECT COALESCE(NULLIF(device,''),'(unnamed)') device,src_ip,COUNT(*) c,SUM(action='blocked') blocked,"
              f"MAX(severity) max_sev,MIN(ts) first_seen,MAX(ts) last_seen FROM events WHERE {W} "
              f"GROUP BY device,src_ip ORDER BY c DESC LIMIT 15")
    _aliases=device_aliases(store); _agent_names=agent_hostnames(store,[d["src_ip"] for d in devices])
    for d in devices:
        _h=host_identity(store,d["src_ip"],"" if d["device"]=="(unnamed)" else d["device"],
                         aliases=_aliases,agent_names=_agent_names)
        d["hostname"]=_h["hostname"] or "Unknown"; d["ip_address"]=d["src_ip"]; d["label"]=_h["label"]
        d["host_source"]=_h["source"]; d["known"]=_h["known"]
        d["agent_label"]=agent_label(store,_h["hostname"] or d["device"],d.get("src_ip",""))
    evidence=q(f"SELECT id,ts,vendor,source,device,action,severity,category,mitre,src_ip,src_port,dst_ip,dst_port,protocol,"
               f"service,country,threat,message,bytes,packets FROM events WHERE {W} ORDER BY id DESC LIMIT 100")
    timeline=q(f"SELECT substr(ts,1,13) hour,COUNT(*) c,SUM(action='blocked') blocked FROM events WHERE {W} GROUP BY hour ORDER BY hour")
    # related: other categories from same source IPs (context, not in filter)
    srcs=[d["src_ip"] for d in devices if d["src_ip"]][:5]; related=[]
    if srcs:
        related=store.query("SELECT src_ip,category,COUNT(*) c,MAX(severity) max_sev FROM events WHERE ts>=? AND src_ip IN (%s) "
                            "GROUP BY src_ip,category ORDER BY c DESC LIMIT 15"%",".join("?"*len(srcs)),[since]+srcs)
    destinations=top("dst_ip"); prewarm_hostnames([r["k"] for r in destinations])
    for r in destinations:
        _h=host_identity(store,r["k"],wait=0); r["hostname"]=_h["hostname"] or "Unknown"; r["ip_address"]=r["k"]; r["label"]=_h["label"]; r["host_source"]=_h["source"]
    decorate_hosts(store,evidence); decorate_hosts(store,related,dst_key=None)
    ports=top("dst_port"); 
    for r in ports: r["meaning"]=PORT_MEANING.get(r["k"],"")
    hunt=params.get("src_ip") or (srcs[0] if srcs else "") or kind
    verdict=("No matching evidence in last %dh."%hours if not agg["c"] else
             "Serious and allowed — act now." if (agg["max_sev"] or 0)>=8 and agg["allowed"] else
             "Blocked by firewall — check device is expected." if agg["blocked"] and not agg["allowed"] else
             "Review named device(s); expected activity = close, unknown = block + scan.")
    actions=["Identify device(s) below in your router/gateway client list (name + IP).",
             "Expected activity? Note it in a Case and close. Unknown? Block in your firewall/gateway, disconnect, antivirus scan.",
             "Check timeline: first seen, bursts, still happening (last seen).",
             "Open evidence in Events/Hunt for full raw logs; create a Case with owner + due date if follow-up needed."]
    return {"kind":kind,"title":title,"plain":plain,"verdict":verdict,"hours":hours,"since":since,
      "count":agg["c"],"first_seen":agg["first_seen"],"last_seen":agg["last_seen"],
      "blocked":agg["blocked"] or 0,"allowed":agg["allowed"] or 0,"max_severity":agg["max_sev"] or 0,
      "bytes":agg["bytes"] or 0,"bytes_human":_fmt_bytes(agg["bytes"]),"packets":agg["packets"] or 0,
      "devices":devices,"destinations":destinations,"ports":ports,"countries":top("country"),
      "sources":top("vendor"),"categories":top("category"),"mitre":top("mitre"),
      "timeline":timeline,"evidence":evidence,"related":related,"actions":actions,
      "hunt_query":str(hunt),"params":params}


# ---------------------------------------------------------------- event -> case (one button)
def case_severity_from_event(ev):
    try: sev=int(ev.get("severity") or 1)
    except Exception: sev=1
    if sev>=9 or (sev>=8 and ev.get("action")=="allowed"): return "critical"
    if sev>=7: return "high"
    if sev>=4: return "medium"
    return "low"
def event_fingerprint(ev):
    if ev.get("id") not in (None,""): return "event:%s"%ev["id"]
    return "ev:"+"|".join(str(ev.get(k,"") or "") for k in
        ("ts","src_ip","dst_ip","dst_port","category","action","message"))[:300]
_MITIGATION={
 "authentication":["Check which account/device had the failed logins; confirm it was the real user.",
   "If not expected: change the password, turn on MFA (authenticator/passkey), and block the source address.",
   "Check for a successful login after the failures — if found, treat as compromise: reset sessions too."],
 "p2p":["Identify the device and the torrent/P2P app; blocked means it did not get through.",
   "Remove/disable the P2P app if not approved, or move it to an isolated network if it is.",
   "Re-check Events/Hunt for repeat P2P from this device after removal."],
 "file-integrity":["Confirm whether an update/install explains the changed files (time + user).",
   "Unexpected change: disconnect the device, run a full antivirus scan, check who logged in.",
   "Restore changed system files from a known-good backup if tampering is suspected."],
 "vulnerability":["Patch/update the named app or device first (highest severity first).",
   "If no patch yet: restrict who can reach it, turn the service off if not needed.",
   "Re-scan after patching and confirm the finding is gone."],
 "threat-intel":["Treat the named device as suspect: disconnect it from the network if unsure.",
   "Run a full antivirus scan; check browser extensions and recently installed apps.",
   "Keep the destination blocked; only allowlist after you prove it is safe."],
 "unknown":["Identify the device in your router/gateway client list (name, MAC, which port/AP).",
   "Recognise it: rename it in your router/gateway so KirraWatch shows the friendly name.",
   "Do not recognise it: block it in your firewall/gateway, change the Wi-Fi password, then investigate."],
 "port-scan":["Find the scanning source: internal device = scan it for malware; external = confirm firewall blocks it.",
   "Close/forward no ports to the scanned device unless deliberately needed.",
   "Watch for follow-up login attempts from the same source."],
 "beaconing":["Check what app on the device talks to that destination on a timer (updates/polling can be normal).",
   "Unknown destination or app: disconnect, scan, and block the destination.",
   "Confirm the regular pattern stops after the fix."],
 "high-risk-port":["Confirm no remote-access/database port (RDP, SMB, Telnet, VNC, Redis, MongoDB) is open to the internet.",
   "Use VPN + MFA for remote access instead of port forwarding.",
   "Scan the target device and check its login history."],
}
def mitigation_for_event(ev):
    cat=str(ev.get("category") or "").lower(); action=str(ev.get("action") or "")
    steps=list(_MITIGATION.get(cat,[]))
    if not steps:
        steps=["Identify the device (name + IP) and confirm whether this activity was expected.",
               "Expected: note why in the case. Unknown: block the destination/device and scan the device."]
    if action=="blocked":
        steps.insert(0,"Blocked = the firewall stopped it — no rush, but confirm the device behaviour is expected.")
    elif action=="allowed":
        steps.insert(0,"Allowed = this traffic got through — check the device first, disconnect it if unsure.")
    # reuse Investigate next-action logic (same list, no divergent copy)
    steps += ["Identify device(s) in your router/gateway client list (name + IP).",
              "Check timeline: first seen, bursts, still happening (last seen) in Events/Hunt.",
              "Verify the fix: no repeat events for this device/category, then record resolution.",
              "Close only when verified; reopen if it returns."]
    seen=set(); out=[]
    for x in steps:
        if x not in seen: seen.add(x); out.append(x)
    return out
def event_case_prefill(ev, store=None):
    _h=host_identity(store,ev.get("src_ip",""),ev.get("device","")) if ev.get("src_ip") else None
    device=(_h["hostname"] if _h and _h["hostname"] else str(ev.get("device") or ev.get("src_ip") or "unknown device"))
    cat=str(ev.get("category") or "event"); action=str(ev.get("action") or "")
    title=f"{cat} {action} — {device}".strip()
    evidence="\n".join(x for x in [
      f"Event time: {ev.get('ts','')}", f"Device: {_h['label'] if _h else device}",
      f"Source: {ev.get('src_label') or ev.get('src_ip','')}  Destination: {ev.get('dst_label') or ev.get('dst_ip','')}",
      f"Port/service: {ev.get('dst_port','')} {ev.get('service','')}",
      f"Category: {cat}  Action: {action}  Severity: {ev.get('severity','')}",
      f"Source: {ev.get('source') or ev.get('vendor','')}",
      f"Message: {ev.get('message','')}"] if x.split(': ',1)[-1].strip())
    steps=mitigation_for_event(ev)
    return {"title":title,"severity":case_severity_from_event(ev),"device":device,
      "source":str(ev.get("source") or ev.get("vendor") or ""),"category":cat,
      "evidence":evidence,"event_ref":event_fingerprint(ev),
      "event_fingerprint":event_fingerprint(ev),
      "notes":"Mitigation suggestions:\n" + "\n".join(f"- {x}" for x in steps),
      "checklist":[{"text":x,"done":False} for x in steps]}
def find_open_duplicate_case(store,device,category,fingerprint):
    rows=store.query(
      "SELECT id,title,status,device,category FROM cases WHERE status NOT IN ('closed','resolved') "
      "AND ((?!='' AND event_fingerprint=?) OR (?!='' AND ?!='' AND lower(device)=lower(?) AND lower(category)=lower(?))) "
      "ORDER BY id DESC LIMIT 1",
      (fingerprint,fingerprint,device,category,device,category))
    return rows[0] if rows else None
def create_case_from_event(store,ev,assignee=""):
    pre=event_case_prefill(decorate_hosts(store,[dict(ev)])[0],store)
    dup=find_open_duplicate_case(store,pre["device"],pre["category"],pre["event_fingerprint"])
    if dup: return {"ok":True,"created":False,"duplicate":True,"id":dup["id"],"case":dup,
                    "message":f"Open case #{dup['id']} already covers this device/category — opened it instead of creating a duplicate."}
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store.lock:
        cur=store.db.execute(
          "INSERT INTO cases(created,updated,title,severity,status,assignee,notes,event_ref,due,evidence,source,device,category,event_fingerprint,checklist)"
          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (now,now,pre["title"],pre["severity"],"open",assignee,pre["notes"],pre["event_ref"],"",
           pre["evidence"],pre["source"],pre["device"],pre["category"],pre["event_fingerprint"],
           json.dumps(pre["checklist"])))
        cid=cur.lastrowid
        store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
          (cid,now,assignee,"created","Case auto-created from event. "+pre["notes"]))
        store.db.commit()
    return {"ok":True,"created":True,"duplicate":False,"id":cid,
            "message":f"Case #{cid} created with mitigation checklist."}


# ---------------------------------------------------------------- auto-patch Phase 1 SAMPLE
# Rasel 28 Dec 2026: patch warning -> Patch now -> per-device consent
# (once / always security / always all / ask before reboot), step-up
# confirmation instead of a new master password, signed allowlisted jobs
# only, mock executor. SAMPLE: patches NOTHING on any real device.
PATCH_SAMPLE_PACKAGES = {
  "security": ["openssl", "linux-image-generic", "curl"],
  "all": ["openssl", "linux-image-generic", "curl", "vim", "htop"],
}
PATCH_SCOPES = ("once", "always_security", "always_all", "always_apps")
# Windows sample updates (mock): KB/title/size/reboot shown in dry-run.
PATCH_WINDOWS_SAMPLE = {
  "security": [
    {"kb":"KB5034441","title":"2026-01 Cumulative Update for Windows 11 (security)","size_mb":420,"reboot":True},
    {"kb":"KB5034123","title":"Security Update for Microsoft Defender Antivirus","size_mb":180,"reboot":False}],
  "all": [
    {"kb":"KB5034441","title":"2026-01 Cumulative Update for Windows 11 (security)","size_mb":420,"reboot":True},
    {"kb":"KB5034123","title":"Security Update for Microsoft Defender Antivirus","size_mb":180,"reboot":False},
    {"kb":"KB5033920","title":"2026-01 Cumulative Update Preview for .NET Framework","size_mb":260,"reboot":False}],
  "apps": [
    {"kb":"Google.Chrome","title":"Google Chrome (winget)","size_mb":95,"reboot":False},
    {"kb":"Microsoft.VisualStudioCode","title":"Visual Studio Code (winget)","size_mb":110,"reboot":False}],
}
PATCH_ACTIONS = {("linux","security"):"apt_security_update",("linux","all"):"apt_all_update",
  ("windows","security"):"windows_security_update",("windows","all"):"windows_all_update",
  ("windows","apps"):"winget_app_update"}
STEPUP_TOKENS = {}   # token -> {username, exp, method}; 5-minute elevation
STEPUP_FAILS = {}    # (client_ip, canonical username) -> [timestamps]; same lockout as login

def audit(store, actor, action, detail=""):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store.lock:
        store.db.execute("INSERT INTO audit_log(ts,actor,action,detail) VALUES(?,?,?,?)",
                         (now, str(actor or ""), str(action), str(detail)[:500]))
        store.db.commit()
    return now

def _patch_master_key(cfg, cfg_path=None):
    p = cfg.setdefault("patch", {})
    if not p.get("master_key"):
        p["master_key"] = secrets.token_hex(32)
        if cfg_path:
            try: save_config(cfg, cfg_path)
            except Exception: pass
    return p["master_key"]

def patch_device_key(store, cfg, device, cfg_path=None):
    rows = store.query("SELECT key_version,revoked FROM patch_device_keys WHERE device_key=?",
                       (str(device).strip().casefold(),))
    ver = rows[0]["key_version"] if rows else 1
    revoked = bool(rows and rows[0]["revoked"])
    msg = f"kirrawatch-patch|{str(device).strip().casefold()}|v{int(ver)}"
    key = hmac.new(_patch_master_key(cfg, cfg_path).encode(), msg.encode(),
                   hashlib.sha256).hexdigest()
    return key, ver, revoked

def patch_canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

def sign_patch_job(payload, device_key):
    sig = hmac.new(device_key.encode(), patch_canonical(payload), hashlib.sha256).hexdigest()
    return {"payload": payload, "signature": sig}

NO_MFA_WARNING = ("No TOTP or passkey is set up yet. Re-enter your full login credentials to confirm "
  "(username is not case-sensitive, password is). Please set up TOTP or a passkey in Settings > Security — "
  "it is strongly recommended before enabling always-consent or rebooting devices.")
def mfa_enrolled(rec):
    return bool((rec or {}).get("totp_enabled") or (rec or {}).get("passkeys"))
def require_mfa_privileged(cfg):
    return bool(((cfg or {}).get("security") or {}).get("require_mfa_privileged"))
def stepup_status(cfg):
    """Confirm-it's-you fallback ladder (never a separate master password):
    1) passkey/WebAuthn if enrolled  2) password + TOTP if TOTP on
    3) neither: re-enter full login credentials + warning/setup prompt."""
    rec = cfg.get("admin") or {}
    has_pk = bool(rec.get("passkeys")); has_totp = bool(rec.get("totp_enabled"))
    method = "passkey" if has_pk else ("password_totp" if has_totp else "credentials_fallback")
    return {"method": method, "passkey_enrolled": has_pk, "totp_enabled": has_totp,
            "mfa_enrolled": has_pk or has_totp,
            "require_mfa_privileged": require_mfa_privileged(cfg),
            "require_mfa_recommended": True,
            "warning": "" if (has_pk or has_totp) else NO_MFA_WARNING,
            "plain": ("Confirm with your passkey." if method == "passkey" else
                      "Confirm with your password + authenticator code." if method == "password_totp" else
                      NO_MFA_WARNING),
            "ladder": ["passkey if enrolled", "password + TOTP if TOTP on",
                       "otherwise re-enter full login credentials (username case-insensitive, password case-sensitive)"]}
def _stepup_locked(key):
    fails = [t for t in STEPUP_FAILS.get(key, []) if time.time() - t < 900]
    STEPUP_FAILS[key] = fails
    return len(fails) >= 5
def _stepup_fail(key):
    STEPUP_FAILS.setdefault(key, []).append(time.time())
def verify_stepup(cfg, username, password, totp="", typed_username="", client_ip=""):
    """Returns (ok, error, method, warning). Lockout/rate-limit same as login
    (5 failures / 15 minutes per client + canonical username)."""
    rec = cfg.get("admin") or {}
    st = stepup_status(cfg)
    if not rec.get("hash"):
        return False, "Set up the KirraWatch admin login first — privileged patching needs an account to confirm.", st["method"], ""
    canonical = username_key(rec.get("username"))
    key = (str(client_ip or ""), canonical)
    if _stepup_locked(key):
        return False, "Too many failed confirmations — locked for 15 minutes, same as login. Try again later.", st["method"], ""
    def fail(msg):
        _stepup_fail(key); return False, msg, st["method"], st["warning"]
    if username and not usernames_match(username, rec.get("username")):
        return fail("Confirm as the KirraWatch admin account.")
    if st["method"] == "credentials_fallback":
        # No MFA enrolled: full login credentials, typed fresh.
        if not str(typed_username or "").strip():
            return False, "Re-enter your full login credentials: type your username and password. " + NO_MFA_WARNING, st["method"], st["warning"]
        if not usernames_match(typed_username, rec.get("username")):
            return fail("Username or password did not match — not authorised. (Username is not case-sensitive; password is.)")
        if not _check_pw(str(password or ""), rec):
            return fail("Username or password did not match — not authorised. (Username is not case-sensitive; password is.)")
        STEPUP_FAILS.pop(key, None)
        return True, "", "credentials_fallback", st["warning"]
    if not _check_pw(str(password or ""), rec):
        return fail("Password did not match — not authorised." +
                    (" Or confirm with your passkey." if st["passkey_enrolled"] else ""))
    if rec.get("totp_enabled"):
        ok, _consumed = check_second_factor(rec, totp or "")
        if not ok:
            return fail("Enter the 6-digit authenticator code to confirm." +
                        (" Or confirm with your passkey." if st["passkey_enrolled"] else ""))
        STEPUP_FAILS.pop(key, None)
        return True, "", "password_totp", ""
    # Passkey enrolled but no TOTP: password alone is not enough.
    return fail("Confirm with your passkey — password alone is not enough once a passkey is enrolled.")

def issue_stepup(username, method=""):
    token = secrets.token_urlsafe(24)
    STEPUP_TOKENS[token] = {"username": username, "exp": time.time() + 300, "method": method}
    return token

def stepup_info(token, username=""):
    rec = STEPUP_TOKENS.get(str(token or ""))
    if not rec or rec["exp"] < time.time():
        STEPUP_TOKENS.pop(str(token or ""), None); return None
    if username and not usernames_match(rec["username"], username): return None
    return rec

def stepup_valid(token, username=""):
    return stepup_info(token, username) is not None

def mfa_policy_block(cfg, method, action_kind):
    """Admin policy 'Require MFA for privileged actions' (default off sample,
    on recommended). When on and no MFA enrolled: always-consent enable/change
    and reboot-now are blocked until TOTP/passkey enrolled; a one-time patch
    still works with credential re-entry."""
    if not require_mfa_privileged(cfg) or mfa_enrolled(cfg.get("admin") or {}):
        return ""
    if action_kind in ("always_consent", "reboot", "key_revoke"):
        what = {"always_consent": "Always-consent", "reboot": "Reboot now",
                "key_revoke": "Patch-key revoke"}[action_kind]
        return (f"{what} is blocked by the 'Require MFA for privileged actions' policy: "
                "set up TOTP or a passkey first (Settings > Security), then try again. "
                "A one-time patch can still be confirmed by re-entering your login credentials.")
    return ""

def patch_consent_row(store, device):
    rows = store.query("SELECT * FROM patch_consents WHERE device_key=?",
                       (str(device).strip().casefold(),))
    return rows[0] if rows else None

def consent_covers(row, scope, now=None):
    """scope: 'security' | 'all'. Returns (ok, plain reason)."""
    now = now or datetime.now(timezone.utc)
    if not row: return False, "No patch consent for this device yet — choose once/always first."
    if row.get("revoked_at"): return False, "Patch consent was revoked for this device."
    try:
        if row.get("reconfirm_at") and datetime.fromisoformat(row["reconfirm_at"]) < now:
            return False, "Consent is older than 90 days — please re-confirm."
    except Exception: pass
    s = row.get("scope")
    if scope == "apps" and s not in ("once", "always_apps"):
        return False, "App (winget) updates need their own consent — choose once or always app updates."
    if s == "once":
        if row.get("once_consumed"): return False, "One-time consent already used — confirm again."
        return True, ""
    if s == "always_security":
        return (scope == "security"), ("" if scope == "security" else
                "Consent covers security updates only, not all updates.")
    if s == "always_all": return (scope != "apps"), ("" if scope != "apps" else
            "App (winget) updates need their own consent — choose once or always app updates.")
    if s == "always_apps":
        return (scope == "apps"), ("" if scope == "apps" else
            "Consent covers app (winget) updates only, not Windows Update.")
    return False, "Unknown consent scope."

def patch_disk_precheck(platform, scope, updates, disk_free_gb=None):
    """Disk-space precheck. HomeHUB lesson: C: nearly full must block/warn
    BEFORE patching, in plain English. Required = download size + headroom."""
    size_mb = sum(int(u.get("size_mb") or 0) for u in updates) if updates else 0
    required_gb = round(size_mb/1024 + 2.0, 2) if platform == "windows" else 1.0
    free = disk_free_gb
    if free is None:
        free = 7.2 if platform == "windows" else 25.0  # sample values, labelled
    free = float(free)
    ok = free >= required_gb
    warn = ok and free < 15
    plain = (f"Disk precheck: {free:.1f} GB free, needs about {required_gb:.1f} GB "
             f"(updates {size_mb} MB + working headroom). " +
             ("BLOCKED — free up space first (Disk Cleanup / bigger drive); patching a nearly-full system drive can fail halfway."
              if not ok else
              "Low free space — patch can proceed, but free space soon; a bigger drive is recommended."
              if warn else "Enough free space."))
    return {"ok": ok, "warn_low": warn, "free_gb": free, "required_gb": required_gb,
            "download_mb": size_mb, "plain": plain}

def patch_dry_run(device, scope, platform="linux", disk_free_gb=None):
    """SAMPLE dry-run: exact list shown before confirm. Linux: apt packages.
    Windows: KB/title/size/reboot (Windows Update) or winget app ids —
    separate 'apps' scope. Real lists come from the device agent."""
    platform = "windows" if str(platform).lower().startswith("win") else "linux"
    if scope not in ("security", "all", "apps"): scope = "security"
    if platform == "linux" and scope == "apps": scope = "security"
    if platform == "windows":
        updates = [dict(u) for u in PATCH_WINDOWS_SAMPLE[scope]]
        pkgs = [u["kb"] for u in updates]
        plain = ("SAMPLE dry-run — Windows Update/winget list from the device agent "
                 "would show KB, title, size and reboot need before you confirm. "
                 "A restore point is created before real Windows patching where "
                 "System Protection is on; KirraWatch never promises automatic rollback. "
                 "Nothing is patched in this sample.")
    else:
        updates = [{"kb": x, "title": x, "size_mb": 0,
                    "reboot": x.startswith(("linux-image", "linux-headers"))}
                   for x in PATCH_SAMPLE_PACKAGES.get(scope, PATCH_SAMPLE_PACKAGES["security"])]
        pkgs = [u["kb"] for u in updates]
        plain = ("SAMPLE dry-run — these example packages would be shown from the "
                 "device's own apt simulation before you confirm. Nothing is patched.")
    disk = patch_disk_precheck(platform, scope, updates, disk_free_gb)
    return {"ok": True, "sample": True, "device": device, "scope": scope,
            "platform": platform, "packages": pkgs, "updates": updates,
            "disk_precheck": disk, "restore_point": platform == "windows",
            "plain": plain + " " + disk["plain"]}

PATCH_CHECKLIST=[
 "Consent confirmed for this device (once / always security / always all)",
 "Dry-run packages checked — exact list shown before patching",
 "Patching completed by the device agent",
 "Re-scan verified: 0 security updates pending",
 "Reboot completed if required (separate confirmation, never automatic)",
 "Device healthy and reporting after patching",
 "Close only when verified; reopen if updates return",
]
def _merge_patch_checklist(items):
    out=[]
    for x in items or []:
        if isinstance(x,dict) and str(x.get("text","")).strip():
            out.append({"text":str(x["text"]),"done":bool(x.get("done"))})
    have={x["text"].casefold() for x in out}
    for text in PATCH_CHECKLIST:
        if text.casefold() not in have: out.append({"text":text,"done":False})
    return out

def ensure_patch_case(store, device, actor, scope="security", case_id=None, ip=""):
    """Auto-create or link the ONE open patch case for this device.
    An explicitly supplied open case is linked; a closed/missing one is
    never silently reused — a fresh patch case is created instead."""
    hostname, found_ip = device_identity(store, device, ip)
    label = agent_label(store, hostname, found_ip)
    row=None; created=False
    if case_id:
        rows=store.query("SELECT * FROM cases WHERE id=? AND status NOT IN ('closed','resolved')",(case_id,))
        row=rows[0] if rows else None
    if row is None:
        rows=store.query(
          "SELECT * FROM cases WHERE status NOT IN ('closed','resolved') "
          "AND lower(device)=lower(?) AND lower(category) IN ('patch','vulnerability') "
          "ORDER BY CASE lower(category) WHEN 'patch' THEN 0 ELSE 1 END,id DESC LIMIT 1",
          (hostname,))
        row=rows[0] if rows else None
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    if row is None:
        notes=(f"Mitigation: patch {scope} updates with {label}; confirm consent, check dry-run packages, "
               "verify re-scan shows 0 security updates pending, reboot only after separate confirmation, "
               "confirm device healthy/reporting, then close. Failure stays open with next steps.")
        with store.lock:
            cur=store.db.execute(
              "INSERT INTO cases(created,updated,title,severity,status,assignee,notes,event_ref,due,evidence,source,device,device_ip,category,event_fingerprint,checklist)"
              " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (now,now,f"Patch {scope} updates — {label}","high","open",actor,notes,
               f"patch:{hostname.casefold()}","",f"Device: {label}\nScope: {scope} updates (Phase 1 sample)",
               label,hostname,found_ip,"patch",f"patch:{hostname.casefold()}",
               json.dumps(_merge_patch_checklist([]))))
            cid=cur.lastrowid; created=True
            store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
              (cid,now,label,"created",
               f"Patch case auto-created for {label}. It auto-closes only after verified patch + re-scan + reboot (if needed) + healthy reporting."))
            store.db.commit()
        row=store.query("SELECT * FROM cases WHERE id=?",(cid,))[0]
    else:
        try: items=json.loads(row.get("checklist") or "[]")
        except Exception: items=[]
        items=_merge_patch_checklist(items)
        with store.lock:
            store.db.execute(
              "UPDATE cases SET checklist=?,source=?,device=?,device_ip=?,updated=? WHERE id=?",
              (json.dumps(items),label,hostname,found_ip or row.get("device_ip",""),now,row["id"]))
            store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
              (row["id"],now,label,"patch",
               f"Patch job linked to this existing open case for {label} — no duplicate case created."))
            store.db.commit()
        row=store.query("SELECT * FROM cases WHERE id=?",(row["id"],))[0]
    return {"case":row,"case_id":row["id"],"created":created,"linked":not created,
            "agent_label":label,"hostname":hostname,"device_ip":found_ip}

def _tick_patch_checklist(store, case_id, done_texts, actor_label, note=""):
    rows=store.query("SELECT checklist FROM cases WHERE id=?",(case_id,))
    if not rows: return []
    try: items=json.loads(rows[0].get("checklist") or "[]")
    except Exception: items=[]
    items=_merge_patch_checklist(items)
    wanted={str(x).casefold() for x in done_texts}
    for it in items:
        if it["text"].casefold() in wanted: it["done"]=True
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store.lock:
        store.db.execute("UPDATE cases SET checklist=?,updated=? WHERE id=?",
                         (json.dumps(items),now,case_id))
        if note:
            store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
                             (case_id,now,actor_label,"patch",note))
        store.db.commit()
    return items

def patch_closure_blockers(patch_success, rescan_pending, reboot_waiting, device_healthy):
    """Auto-close guards: EVERY condition must be verified. Any doubt
    (unknown rescan/health) keeps the case open for a human."""
    blockers=[]
    if not patch_success: blockers.append("patch did not succeed")
    if rescan_pending is None: blockers.append("re-scan result unknown")
    elif int(rescan_pending)>0: blockers.append(f"re-scan still shows {int(rescan_pending)} security update(s) pending")
    if reboot_waiting: blockers.append("reboot still waiting for confirmation")
    if device_healthy is None: blockers.append("device health/reporting unknown")
    elif not device_healthy: blockers.append("device not healthy/reporting after patching")
    return blockers

def _close_patch_case_if_verified(store, case_id, device, ip, actor, patch_success,
                                  rescan_pending, reboot_waiting, device_healthy, job_uid=""):
    label=agent_label(store,device,ip)
    blockers=patch_closure_blockers(patch_success,rescan_pending,reboot_waiting,device_healthy)
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    if blockers:
        status="waiting_reboot" if reboot_waiting and patch_success else "open"
        with store.lock:
            store.db.execute("UPDATE cases SET status=?,assignee=CASE WHEN assignee='' THEN ? ELSE assignee END,updated=? WHERE id=?",
                             (status,actor,now,case_id))
            store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
              (case_id,now,label,"verification",
               "Not auto-closed — "+"; ".join(blockers)+". Case stays open until verified."))
            store.db.commit()
        return {"auto_closed":False,"blockers":blockers,"case_status":status,"agent_label":label}
    closed_by=f"{label} (verified)"
    _tick_patch_checklist(store,case_id,PATCH_CHECKLIST,label)
    resolution=(f"Verified by {closed_by}: patch succeeded, re-scan 0 security updates pending, "
                "no reboot waiting, device healthy/reporting. (Phase 1 sample — simulated.)")
    with store.lock:
        store.db.execute("UPDATE cases SET status='closed',resolution=?,closed_by=?,closed_at=?,updated=? WHERE id=?",
                         (resolution,closed_by,now,now,case_id))
        store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
                         (case_id,now,closed_by,"closed","Case auto-closed. "+resolution))
        store.db.commit()
    audit(store,closed_by,"patch.case.auto_closed",
          f"agent={label} case={case_id} job={job_uid} verified=rescan0,no-reboot,healthy")
    log_agent_action(store,device,"case_closed","completed",
      f"Patch case #{case_id} auto-closed by {closed_by} — verified complete",
      actor=actor,job_uid=job_uid,case_id=case_id,device_ip=ip,
      detail={"agent_label":label,"closed_by":closed_by,"rescan_pending":0,
              "reboot_waiting":False,"device_healthy":True})
    return {"auto_closed":True,"blockers":[],"case_status":"closed",
            "closed_by":closed_by,"agent_label":label}

def _age_human(hours):
    hours=max(0.0,float(hours or 0))
    if hours<1: return f"{int(round(hours*60))} minute(s)"
    if hours<48: return f"{hours:.1f} hour(s)"
    return f"{hours/24:.1f} day(s)"

def pending_actions(store, now=None):
    """Persistent Action Needed queue: reboot confirmations waiting.
    Snoozed items stay listed (age keeps counting); popup only when due."""
    now=now or datetime.now(timezone.utc)
    rows=store.query(
      "SELECT j.*,c.title case_title,c.status case_status FROM patch_jobs j "
      "LEFT JOIN cases c ON c.id=j.case_id WHERE j.status='completed_reboot_pending' "
      "ORDER BY j.created ASC")
    out=[]
    for r in rows:
        if str(r.get("case_status") or "") in HANDLED_CASE_STATUSES:
            continue  # resolved/closed/false-alarm/ignored: leaves Action Needed now; reopen returns it
        try: created=datetime.fromisoformat(str(r.get("created") or "").replace("Z","+00:00"))
        except Exception: created=now
        if created.tzinfo is None: created=created.replace(tzinfo=timezone.utc)
        age_h=max(0.0,(now-created).total_seconds()/3600)
        snooze_until=str(r.get("snooze_until") or "")
        snoozed=False
        if snooze_until:
            try:
                until=datetime.fromisoformat(snooze_until.replace("Z","+00:00"))
                if until.tzinfo is None: until=until.replace(tzinfo=timezone.utc)
                snoozed=until>now
            except Exception: snoozed=False
        try: pkgs=json.loads(r.get("packages") or "[]")
        except Exception: pkgs=[]
        label=agent_label(store,r.get("device",""),r.get("device_ip",""))
        out.append({
          "id":r["id"],"job_id":r.get("job_uid",""),"kind":"reboot_confirmation",
          "device":r.get("device",""),"device_ip":r.get("device_ip",""),
          "agent_label":label,"case_id":r.get("case_id"),
          "case_title":r.get("case_title",""),"case_status":r.get("case_status",""),
          "packages":pkgs,"created":r.get("created",""),
          "age_hours":round(age_h,2),"age_human":_age_human(age_h),
          "snooze_until":snooze_until,"snoozed":snoozed,"popup_due":not snoozed,
          "decision":r.get("reboot_decision",""),
          "why":(f"{label} patched {len(pkgs)} package(s) ({', '.join(pkgs) or 'updates'}) "
                 "and needs a reboot to finish. Nothing reboots until you confirm."),
          "plain":(f"Action Needed: confirm reboot for {label} — waiting {_age_human(age_h)}"
                   + (f", snoozed until {snooze_until}" if snoozed else "") + "."),
          "sample":bool(r.get("sample",1)),
        })
    return out

def snooze_reboot(store, job_id, choice, actor, now=None):
    choice=str(choice or "").strip().lower()
    if choice not in ("1h","tonight","later"):
        return {"ok":False,"error":"choice must be 1h, tonight or later"}
    rows=store.query("SELECT * FROM patch_jobs WHERE id=? AND status='completed_reboot_pending'",(job_id,))
    if not rows: return {"ok":False,"error":"No reboot confirmation is waiting for that job."}
    job=rows[0]; now=now or datetime.now(timezone.utc)
    if choice=="1h": until=now+timedelta(hours=1)
    elif choice=="later": until=now+timedelta(hours=24)
    else:
        local=now.astimezone(); tonight=local.replace(hour=22,minute=0,second=0,microsecond=0)
        if tonight<=local: tonight+=timedelta(days=1)
        until=tonight.astimezone(timezone.utc)
    until_s=until.isoformat(timespec="seconds"); now_s=now.isoformat(timespec="seconds")
    label=agent_label(store,job.get("device",""),job.get("device_ip",""))
    with store.lock:
        store.db.execute("UPDATE patch_jobs SET snooze_until=?,reboot_decision=?,reboot_decided_by=?,reboot_decided_at=? WHERE id=?",
                         (until_s,choice,actor,now_s,job_id)); store.db.commit()
    audit(store,actor,"patch.reboot.snoozed",
          f"agent={label} job={job.get('job_uid','')} choice={choice} until={until_s} case={job.get('case_id')}")
    log_agent_action(store,job.get("device",""),"reboot_snoozed","pending",
      f"Reboot for {label} snoozed ({choice}) by {actor} — still in Action Needed",
      actor=actor,job_uid=job.get("job_uid",""),case_id=job.get("case_id"),
      device_ip=job.get("device_ip",""),
      detail={"agent_label":label,"choice":choice,"snooze_until":until_s})
    if job.get("case_id"):
        with store.lock:
            store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
              (job["case_id"],now_s,actor,"reboot",
               f"Reboot confirmation for {label} snoozed ({choice}) until {until_s}. Case stays open in Action Needed."))
            store.db.commit()
    return {"ok":True,"choice":choice,"snooze_until":until_s,"agent_label":label,
            "case_id":job.get("case_id"),
            "message":f"Reboot for {label} snoozed ({choice}) until {until_s}. It stays in Action Needed; the case stays open."}

def run_patch_sample(store, cfg, device, scope, actor, case_id=None, cfg_path=None,
                     ip="", patch_success=True, rescan_pending=0, device_healthy=True,
                     failure_reason="", platform="linux", disk_free_gb=None):
    """Create/link patch case, sign + mock-run job, verify, auto-close only
    when every guard passes. Caller checked consent + step-up. Reboot is
    never bundled: pending Action Needed item + separate confirmation."""
    hostname, found_ip = device_identity(store, device, ip)
    label = agent_label(store, hostname, found_ip)
    platform = "windows" if str(platform).lower().startswith("win") else "linux"
    if scope not in ("security", "all", "apps"): scope = "security"
    if platform == "linux" and scope == "apps": scope = "security"
    action = PATCH_ACTIONS[(platform, scope)]
    dry = patch_dry_run(hostname, scope, platform, disk_free_gb)
    pkgs = dry["packages"]; updates = dry["updates"]; disk = dry["disk_precheck"]
    key, ver, revoked = patch_device_key(store, cfg, hostname, cfg_path)
    case_info = ensure_patch_case(store, hostname, actor, scope, case_id, found_ip)
    cid = case_info["case_id"]
    _tick_patch_checklist(store, cid, PATCH_CHECKLIST[:2], label,
        f"Consent confirmed by {actor}; dry-run packages for {label}: {', '.join(pkgs)} (sample).")
    if not disk["ok"]:
        reason = disk["plain"]
        audit(store, actor, "patch.run.disk_blocked", f"agent={label} case={cid} free={disk['free_gb']} required={disk['required_gb']}")
        log_agent_action(store, hostname, "patch", "blocked",
          f"Patch blocked for {label}: not enough free disk space ({disk['free_gb']:.1f} GB free, needs about {disk['required_gb']:.1f} GB). Case #{cid} stays open.",
          actor=actor, case_id=cid, device_ip=found_ip,
          detail={"agent_label":label,"platform":platform,"scope":scope,"error":reason,
          "disk_precheck":disk,"updates":updates,
          "mitigation":"Free space first: Disk Cleanup, empty Downloads/Recycle Bin, move large files, or fit a bigger drive (HomeHUB C: plan). Then dry-run again."})
        return {"ok": False, "error": reason, "case_id": cid, "agent_label": label,
                "case_created": case_info["created"], "auto_closed": False,
                "platform": platform, "disk_precheck": disk, "updates": updates}
    if revoked:
        reason = "This device's patch key was revoked — re-pair the agent first."
        audit(store, actor, "patch.run.key_revoked", f"agent={label} case={cid}")
        log_agent_action(store, hostname, "patch", "blocked",
          f"Patch blocked for {label}: {reason}", actor=actor, case_id=cid,
          device_ip=found_ip, detail={"agent_label":label,"error":reason,
          "mitigation":"Re-pair the device agent / rotate its key, then retry with fresh consent + step-up."})
        _close_patch_case_if_verified(store,cid,hostname,found_ip,actor,False,None,False,None)
        return {"ok": False, "error": reason, "case_id": cid, "agent_label": label,
                "case_created": case_info["created"], "auto_closed": False}
    now = datetime.now(timezone.utc)
    payload = {"job_id": secrets.token_hex(8), "device": hostname, "device_ip": found_ip,
               "agent_label": label, "action": action, "scope": scope, "packages": pkgs,
               "nonce": secrets.token_hex(16), "expires_at": time.time() + 900,
               "reboot": False, "key_version": ver, "sample": True, "case_id": cid,
               "platform": platform, "updates": updates}
    job = sign_patch_job(payload, key)
    expect = hmac.new(key.encode(), patch_canonical(payload), hashlib.sha256).hexdigest()
    assert hmac.compare_digest(job["signature"], expect)
    reboot = bool(patch_success and any(u.get("reboot") for u in updates))
    if not patch_success:
        status = "failed"
    elif reboot:
        status = "completed_reboot_pending"
    elif patch_closure_blockers(True, rescan_pending, False, device_healthy):
        status = "completed_unverified"
    else:
        status = "completed"
    reason = failure_reason or ("Mock executor reported failure (sample simulation)." if not patch_success else "")
    result = {"ok": bool(patch_success), "sample": True,
              "patched": pkgs if patch_success else [], "reboot_required": reboot,
              "reboot_done": False, "rescan_pending": rescan_pending,
              "device_healthy": device_healthy, "error": reason,
              "message": (f"SAMPLE: simulated {scope} patch of {len(pkgs)} package(s) by {label}; nothing changed."
                          if patch_success else
                          f"SAMPLE: simulated patch failure for {label}: {reason} Nothing changed."),
              "platform": platform, "updates": updates, "disk_precheck": disk,
              "rollback_note": ("Sample — no rollback needed. Real Windows runs: restore point first where System Protection is on, plus Windows Update uninstall history; no automatic rollback promise."
                                if platform == "windows" else
                                "Sample — no rollback needed. Real runs: apt history + snapshot/backup; no automatic rollback promise.")}
    with store.lock:
        cur = store.db.execute(
          "INSERT INTO patch_jobs(job_uid,device,device_ip,scope,action,status,packages,case_id,created_by,created,nonce,result,reboot_required,rescan_pending,device_healthy,sample)"
          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
          (payload["job_id"], hostname, found_ip, scope, action, status, json.dumps(pkgs),
           cid, actor, now.isoformat(timespec="seconds"), payload["nonce"],
           json.dumps(result), 1 if reboot else 0, rescan_pending,
           None if device_healthy is None else (1 if device_healthy else 0)))
        jid = cur.lastrowid
        row = patch_consent_row(store, hostname)
        if row and row.get("scope") == "once":
            store.db.execute("UPDATE patch_consents SET once_consumed=1 WHERE device_key=?",
                             (hostname.casefold(),))
        store.db.commit()
    audit(store, actor, "patch.run.sample",
          f"agent={label} scope={scope} job={payload['job_id']} case={cid} packages={','.join(pkgs)} reboot_required={reboot} status={status}")
    consent_row = patch_consent_row(store, hostname) or {}
    if patch_success:
        _tick_patch_checklist(store, cid, [PATCH_CHECKLIST[2]], label)
        if rescan_pending == 0:
            _tick_patch_checklist(store, cid, [PATCH_CHECKLIST[3]], label)
        if not reboot:
            _tick_patch_checklist(store, cid, [PATCH_CHECKLIST[4]], label)
        if device_healthy:
            _tick_patch_checklist(store, cid, [PATCH_CHECKLIST[5]], label)
        headline = (f"Patched {len(pkgs)} {scope} update(s) on {hostname}" + (", reboot needed" if reboot else "")
          + f" — approved by {actor} ({str(consent_row.get('scope','')).replace('_',' ')} consent, sample)")
    else:
        headline = f"Patch failed for {label}: {reason} Case #{cid} stays open."
    log_agent_action(store, hostname, "patch", status, headline,
      actor=actor, consent_scope=consent_row.get("scope",""), job_uid=payload["job_id"],
      case_id=cid, device_ip=found_ip,
      detail={"agent_label":label,"job_id":payload["job_id"],
        "consent_scope":consent_row.get("scope",""),"step_up_by":actor,
        "dry_run_packages":pkgs,"packages":pkgs if patch_success else [],
        "versions_before_after":"sample — real agent reports versions before/after",
        "exit_result":"ok (mock executor)" if patch_success else "failed (mock executor)",
        "errors":reason,"reboot_required":reboot,"reboot_done":False,
        "rescan_pending":rescan_pending,"device_healthy":device_healthy,
        "case_id":cid,"rollback_note":result["rollback_note"],
        "platform":platform,"updates":updates,"disk_precheck":disk,
        "restore_point": platform == "windows",
        "mitigation":("" if patch_success else
          ("Check device online/free disk space, Windows Update service and restore point, review update history, snapshot/backup before retry; do not force-remove updates."
           if platform == "windows" else
           "Check device online/disk space/package locks, review apt history, snapshot/backup before retry; do not force-remove packages."))})
    closure = _close_patch_case_if_verified(
        store, cid, hostname, found_ip, actor, patch_success,
        rescan_pending, reboot, device_healthy, payload["job_id"])
    pending = [x for x in pending_actions(store) if x["id"] == jid]
    plain = ("Reboot required — NOT done. It is in Action Needed; confirm reboot separately when ready."
             if reboot else
             "Case auto-closed (verified, sample)." if closure["auto_closed"] else
             "Case stays open: " + "; ".join(closure["blockers"]) + ".")
    return {"ok": bool(patch_success), "sample": True, "job_id": payload["job_id"], "id": jid,
            "status": status, "packages": pkgs, "reboot_required": reboot,
            "reboot_done": False, "message": result["message"], "plain": plain,
            "case_id": cid, "case_created": case_info["created"],
            "case_linked": case_info["linked"], "case_status": closure["case_status"],
            "auto_closed": closure["auto_closed"], "blockers": closure["blockers"],
            "agent_label": label, "device": hostname, "device_ip": found_ip,
            "platform": platform, "updates": updates, "disk_precheck": disk,
            "pending_action": pending[0] if pending else None,
            **({"error": reason} if not patch_success else {})}

def run_reboot_sample(store, cfg, job_id, actor, cfg_path=None,
                      rescan_pending=0, device_healthy=True):
    """Signed allowlisted MOCK reboot for a pending patch job. Step-up is
    checked by the caller. Verifies healthy + re-scan, then auto-closes."""
    rows=store.query("SELECT * FROM patch_jobs WHERE id=?",(job_id,))
    if not rows: return {"ok":False,"error":"patch job not found"}
    job=rows[0]; hostname, found_ip=device_identity(store,job.get("device",""),job.get("device_ip",""))
    label=agent_label(store,hostname,found_ip)
    if job.get("status")!="completed_reboot_pending" or not job.get("reboot_required"):
        return {"ok":False,"error":f"No reboot confirmation is waiting for {label}.","agent_label":label}
    key,ver,revoked=patch_device_key(store,cfg,hostname,cfg_path)
    if revoked:
        return {"ok":False,"error":f"Patch key revoked for {label} — re-pair the agent first.","agent_label":label}
    payload={"job_id":secrets.token_hex(8),"device":hostname,"device_ip":found_ip,
             "agent_label":label,"action":"reboot_device","scope":"reboot","packages":[],
             "nonce":secrets.token_hex(16),"expires_at":time.time()+900,
             "reboot":True,"key_version":ver,"sample":True,
             "patch_job_id":job.get("job_uid",""),"case_id":job.get("case_id")}
    signed=sign_patch_job(payload,key)
    expect=hmac.new(key.encode(),patch_canonical(payload),hashlib.sha256).hexdigest()
    assert hmac.compare_digest(signed["signature"],expect)
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    verified=not patch_closure_blockers(True,rescan_pending,False,device_healthy)
    status="reboot_completed_sample_verified" if verified else "reboot_completed_sample_unverified"
    with store.lock:
        store.db.execute(
          "UPDATE patch_jobs SET status=?,snooze_until='',reboot_decision='reboot_now',"
          "reboot_decided_by=?,reboot_decided_at=?,rescan_pending=?,device_healthy=? WHERE id=?",
          (status,actor,now,rescan_pending,
           None if device_healthy is None else (1 if device_healthy else 0),job_id))
        store.db.commit()
    audit(store,actor,"patch.reboot.approved_sample",
          f"agent={label} patch_job={job.get('job_uid','')} reboot_job={payload['job_id']} case={job.get('case_id')} verified={verified}")
    log_agent_action(store,hostname,"reboot","completed" if verified else "completed_unverified",
      f"Reboot confirmed for {label} by {actor} (sample — not rebooted); "
      + ("device healthy and re-scan clean" if verified else "verification incomplete, case stays open"),
      actor=actor,job_uid=payload["job_id"],case_id=job.get("case_id"),device_ip=found_ip,
      detail={"agent_label":label,"patch_job_id":job.get("job_uid",""),
              "signed_action":"reboot_device","rescan_pending":rescan_pending,
              "device_healthy":device_healthy,"reboot_done":False,"sample":True})
    closure={"auto_closed":False,"blockers":[],"case_status":""}
    if job.get("case_id"):
        _tick_patch_checklist(store,job["case_id"],[PATCH_CHECKLIST[4]],label,
          f"Reboot confirmed for {label} by {actor} (sample — device was NOT rebooted).")
        if rescan_pending==0: _tick_patch_checklist(store,job["case_id"],[PATCH_CHECKLIST[3]],label)
        if device_healthy: _tick_patch_checklist(store,job["case_id"],[PATCH_CHECKLIST[5]],label)
        closure=_close_patch_case_if_verified(store,job["case_id"],hostname,found_ip,actor,
                                              True,rescan_pending,False,device_healthy,payload["job_id"])
    return {"ok":True,"sample":True,"reboot_done":False,"verified":verified,
            "agent_label":label,"case_id":job.get("case_id"),
            "auto_closed":closure["auto_closed"],"blockers":closure["blockers"],
            "case_status":closure["case_status"],
            "message":(f"Reboot approved for {label} (SAMPLE — device was NOT rebooted). "
                       + ("Verified healthy + re-scan clean; patch case auto-closed."
                          if closure["auto_closed"] else
                          "Case stays open: "+"; ".join(closure["blockers"])+"."))}



# ---------------------------------------------------------------- agent actions log
# Rasel 28 Dec: log/report EVERY patch or action done by agents — portal
# plain-English summary + full detail, and in the weekly report.
def log_agent_action(store, device, action, status, headline, actor="",
                     consent_scope="", job_uid="", case_id=None, detail=None,
                     duration_s=0, sample=True, device_ip=""):
    hostname, found_ip = device_identity(store, device, device_ip)
    label = agent_label(store, hostname, found_ip)
    detail = dict(detail or {}); detail.setdefault("agent_label", label)
    headline = str(headline)
    if device and label not in headline:
        headline = f"{label}: {headline}"
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store.lock:
        cur = store.db.execute(
          "INSERT INTO agent_actions(ts,finished,duration_s,device,device_ip,agent_label,action,status,headline,detail,actor,consent_scope,job_uid,case_id,sample)"
          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (now, now, float(duration_s or 0), hostname, found_ip, label, str(action), str(status),
           headline[:300], json.dumps(detail), str(actor or ""),
           str(consent_scope or ""), str(job_uid or ""), case_id or None, 1 if sample else 0))
        store.db.commit(); return cur.lastrowid

def agent_actions_list(store, device="", action="", status="", days=30, limit=200):
    since = (datetime.now(timezone.utc) - timedelta(days=int(days or 30))).isoformat(timespec="seconds")
    where, args = ["ts>=?"], [since]
    if device:
        where.append("(lower(device) LIKE lower(?) OR device_ip LIKE ? OR lower(agent_label) LIKE lower(?))")
        args += ["%"+device+"%", "%"+device+"%", "%"+device+"%"]
    if action: where.append("action=?"); args.append(action)
    if status: where.append("status=?"); args.append(status)
    rows = store.query("SELECT * FROM agent_actions WHERE " + " AND ".join(where) +
                       " ORDER BY id DESC LIMIT ?", (*args, int(limit)))
    for r in rows:
        try: r["detail"] = json.loads(r.get("detail") or "{}")
        except Exception: r["detail"] = {}
        r["agent_label"] = r.get("agent_label") or r["detail"].get("agent_label") or agent_label(store,r.get("device",""),r.get("device_ip",""))
        _h=host_identity(store,r.get("device_ip",""),r.get("device","")) if r.get("device_ip") else None
        r["hostname"]=(_h["hostname"] if _h and _h["hostname"] else (r.get("device") or "Unknown"))
        r["ip_address"]=r.get("device_ip","") or ""
    return rows

def agent_actions_weekly(store, days=7):
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    rows = store.query("SELECT * FROM agent_actions WHERE ts>=? ORDER BY id DESC", (since,))
    patched, patched_labelled, failures, consent_changes, auto_closed = {}, {}, 0, 0, 0
    for r in rows:
        try: det = json.loads(r.get("detail") or "{}")
        except Exception: det = {}
        label = r.get("agent_label") or det.get("agent_label") or agent_label(store,r.get("device",""),r.get("device_ip",""))
        if r["action"] == "patch" and r["status"] in ("completed", "completed_reboot_pending", "completed_unverified"):
            n=len(det.get("packages") or [])
            patched[r["device"]] = patched.get(r["device"], 0) + n
            patched_labelled[label] = patched_labelled.get(label, 0) + n
        if r["status"] in ("failed", "blocked"): failures += 1
        if r["action"].startswith("consent"): consent_changes += 1
        if r["action"] == "case_closed": auto_closed += 1
    pending = pending_actions(store)
    reboots = [{"device":x["device"],"device_ip":x["device_ip"],"agent_label":x["agent_label"],
                "c":1,"age_hours":x["age_hours"],"age_human":x["age_human"],
                "case_id":x["case_id"],"snoozed":x["snoozed"]} for x in pending]
    pending_events = store.query("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='vulnerability'", (since,))[0]["c"]
    total_pkgs = sum(patched.values())
    oldest = max(pending, key=lambda x:x["age_hours"], default=None)
    plain = (f"Agents did {len(rows)} logged action(s) this week: {total_pkgs} package(s) patched "
             f"across {len(patched)} device(s), {auto_closed} patch case(s) auto-closed after verification, "
             f"{failures} failed/blocked, {len(pending)} reboot(s) waiting approval"
             + (f" (oldest {oldest['agent_label']}, waiting {oldest['age_human']})" if oldest else "")
             + f", {consent_changes} consent change(s), {pending_events} patch/vulnerability event(s) still pending review. "
             f"(Phase 1 sample actions are simulated — labelled sample.)")
    recent=[]
    for r in rows[:10]:
        try: det=json.loads(r.get("detail") or "{}")
        except Exception: det={}
        _h=host_identity(store,r.get("device_ip",""),r.get("device","")) if r.get("device_ip") else None
        recent.append({**{k:r.get(k) for k in ("ts","device","device_ip","action","status","headline","actor","sample","case_id")},
                       "hostname":(_h["hostname"] if _h and _h["hostname"] else (r.get("device") or "Unknown")),
                       "ip_address":r.get("device_ip","") or "",
                       "agent_label":r.get("agent_label") or det.get("agent_label") or agent_label(store,r.get("device",""),r.get("device_ip",""))})
    return {"days": days, "total_actions": len(rows), "patched_per_device": patched,
            "patched_per_device_labelled": patched_labelled,
            "packages_patched": total_pkgs, "failures": failures,
            "auto_closed_cases": auto_closed,
            "reboots_waiting": reboots, "reboots_waiting_count": len(pending),
            "pending_actions": pending, "consent_changes": consent_changes,
            "pending_patch_events": pending_events, "plain": plain, "recent": recent}



# ---------------------------------------------------------------- notifications (Kirra standard)
# Email SMTP + Telegram + generic webhook in every Kirra portal; KirraWatch first.
# Secrets are encrypted at rest (encrypt-then-MAC, key in config.json which is
# saved 0600), never returned by the API, never logged. WhatsApp: official
# Business API only, planned — no unofficial bridge (number-ban risk).
NOTIFY_EVENTS = ("critical_alert","action_needed","case_created","case_closed",
                 "patch_done","patch_failed","weekly_report")
NOTIFY_CHANNELS = ("email","telegram","webhook")
SMTP_PRESETS = {
    "gmail": {"host":"smtp.gmail.com","port":587,"tls":"starttls",
              "plain":"Gmail: turn on 2-Step Verification, create an App Password (Google Account > Security > App passwords), paste that 16-character app password here — not your normal Gmail password."},
    "microsoft": {"host":"smtp.office365.com","port":587,"tls":"starttls",
              "plain":"Microsoft 365/Outlook: use your mailbox address; if sign-in fails, your admin may need to allow SMTP AUTH or an app password."},
    "custom": {"host":"","port":587,"tls":"starttls",
              "plain":"Custom/company mail: host, port and TLS from your mail provider. Port 587 = STARTTLS, 465 = SSL/TLS."},
}
def _deep_merge(base, over):
    out = dict(base or {})
    for k, v in (over or {}).items():
        out[k] = _deep_merge(out.get(k), v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out
def notify_cfg(cfg):
    # merge defaults in place so callers holding cfg["notifications"] stay valid
    cur = cfg.get("notifications")
    if not isinstance(cur, dict):
        cur = {}; cfg["notifications"] = cur
    def fill(dst, defaults):
        for k, v in defaults.items():
            if isinstance(v, dict):
                if not isinstance(dst.get(k), dict): dst[k] = {}
                fill(dst[k], v)
            elif k not in dst:
                dst[k] = list(v) if isinstance(v, list) else v
    fill(cur, DEFAULT_CONFIG["notifications"])
    return cur
def _notify_key(cfg, cfg_path=None):
    n = notify_cfg(cfg)
    if not n.get("master_key"):
        n["master_key"] = secrets.token_hex(32)
        if cfg_path:
            try: save_config(cfg, cfg_path)
            except Exception: pass
    return bytes.fromhex(n["master_key"]) if re.fullmatch(r"[0-9a-fA-F]{64}", str(n["master_key"])) else hashlib.sha256(str(n["master_key"]).encode()).digest()
def encrypt_secret(cfg, plain, cfg_path=None):
    if not plain: return ""
    key = _notify_key(cfg, cfg_path); nonce = secrets.token_bytes(16); data = str(plain).encode()
    stream = b""; ctr = 0
    while len(stream) < len(data):
        stream += hmac.new(key, b"enc"+nonce+ctr.to_bytes(4,"big"), hashlib.sha256).digest(); ctr += 1
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, b"mac"+nonce+cipher, hashlib.sha256).digest()
    return "enc:v1:" + base64.b64encode(nonce+cipher+tag).decode()
def decrypt_secret(cfg, stored):
    if not stored: return ""
    if not str(stored).startswith("enc:v1:"): return ""  # never accept/use plaintext secrets
    try:
        raw = base64.b64decode(str(stored)[7:]); nonce, tag, cipher = raw[:16], raw[-32:], raw[16:-32]
        key = _notify_key(cfg)
        if not hmac.compare_digest(tag, hmac.new(key, b"mac"+nonce+cipher, hashlib.sha256).digest()): return ""
        stream = b""; ctr = 0
        while len(stream) < len(cipher):
            stream += hmac.new(key, b"enc"+nonce+ctr.to_bytes(4,"big"), hashlib.sha256).digest(); ctr += 1
        return bytes(a ^ b for a, b in zip(cipher, stream)).decode()
    except Exception:
        return ""
def mask_secret(stored):
    return "•••••••• (saved, encrypted)" if stored else ""
def public_notifications(cfg):
    n = notify_cfg(cfg); e, t, w = n["email"], n["telegram"], n["webhook"]
    return {"portal_url": n.get("portal_url",""),
      "email": {"enabled": bool(e.get("enabled")), "preset": e.get("preset","custom"),
        "host": e.get("host",""), "port": int(e.get("port") or 587), "tls": e.get("tls","starttls"),
        "username": e.get("username",""), "password": "", "password_saved": bool(e.get("password_enc")),
        "password_masked": mask_secret(e.get("password_enc")), "from_name": e.get("from_name","KirraWatch"),
        "from_address": e.get("from_address",""), "recipients": list(e.get("recipients") or []),
        "presets": SMTP_PRESETS},
      "telegram": {"enabled": bool(t.get("enabled")), "bot_token": "",
        "bot_token_saved": bool(t.get("bot_token_enc")), "bot_token_masked": mask_secret(t.get("bot_token_enc")),
        "chat_id": t.get("chat_id",""),
        "plain": "Telegram: message @BotFather, /newbot, copy the bot token; message your bot once, then get your chat ID from @userinfobot or the getUpdates page. Paste both here and Send test."},
      "webhook": {"enabled": bool(w.get("enabled")), "url": w.get("url",""), "secret": "",
        "secret_saved": bool(w.get("secret_enc")), "secret_masked": mask_secret(w.get("secret_enc")),
        "plain": "Generic webhook for Discord/Slack/Teams/n8n/Home Assistant: paste the incoming-webhook URL. Optional secret signs each message (HMAC-SHA256 header X-KirraWatch-Signature)."},
      "whatsapp": {"enabled": False, "status": "planned_official_business_api_only",
        "plain": "WhatsApp is planned via the official WhatsApp Business API only (Meta/Twilio, template messages). No unofficial bridge — those risk your number being banned. Use Telegram/email/webhook today."},
      "events": {k: bool(n["events"].get(k, True)) for k in NOTIFY_EVENTS},
      "weekly": {"enabled": bool(n["weekly"].get("enabled")), "weekday": int(n["weekly"].get("weekday") or 0),
        "time": n["weekly"].get("time","08:00"), "last_sent_date": n["weekly"].get("last_sent_date",""),
        "channels": {k: bool(n["weekly"]["channels"].get(k, True)) for k in NOTIFY_CHANNELS}},
      "plain": "Alerts and the weekly report can go by email, Telegram and webhook. Every send/failure is logged in Agent Actions. Passwords/tokens are encrypted, never shown again."}
def _clean_recipients(v):
    if isinstance(v, str): v = re.split(r"[\s,;]+", v)
    return [x.strip() for x in (v or []) if x and "@" in x][:20]
def save_notifications(cfg, body, cfg_path=None):
    """Returns (changed_secret_fields, public). Blank secret = keep saved one."""
    n = notify_cfg(cfg); changed = []
    if "portal_url" in body: n["portal_url"] = str(body.get("portal_url") or "")[:300]
    e = body.get("email") or {}
    if e:
        preset = e.get("preset") if e.get("preset") in SMTP_PRESETS else "custom"
        n["email"]["preset"] = preset
        # preset fills host/port/tls unless user typed their own host
        host = str(e.get("host") or "").strip() or SMTP_PRESETS[preset]["host"]
        n["email"].update({"enabled": bool(e.get("enabled")), "host": host[:200],
            "port": max(1, min(65535, int(e.get("port") or SMTP_PRESETS[preset]["port"]))),
            "tls": e.get("tls") if e.get("tls") in ("starttls","ssl","none") else "starttls",
            "username": str(e.get("username") or "")[:200],
            "from_name": str(e.get("from_name") or "KirraWatch")[:80],
            "from_address": str(e.get("from_address") or e.get("username") or "")[:200],
            "recipients": _clean_recipients(e.get("recipients"))})
        if e.get("password"):
            n["email"]["password_enc"] = encrypt_secret(cfg, e["password"], cfg_path); changed.append("email password")
        if e.get("clear_password"):
            n["email"]["password_enc"] = ""; changed.append("email password cleared")
    t = body.get("telegram") or {}
    if t:
        n["telegram"].update({"enabled": bool(t.get("enabled")), "chat_id": str(t.get("chat_id") or "")[:64]})
        if t.get("bot_token"):
            n["telegram"]["bot_token_enc"] = encrypt_secret(cfg, t["bot_token"], cfg_path); changed.append("telegram bot token")
        if t.get("clear_bot_token"):
            n["telegram"]["bot_token_enc"] = ""; changed.append("telegram bot token cleared")
    w = body.get("webhook") or {}
    if w:
        n["webhook"].update({"enabled": bool(w.get("enabled")), "url": str(w.get("url") or "")[:500]})
        if w.get("secret"):
            n["webhook"]["secret_enc"] = encrypt_secret(cfg, w["secret"], cfg_path); changed.append("webhook secret")
        if w.get("clear_secret"):
            n["webhook"]["secret_enc"] = ""; changed.append("webhook secret cleared")
    if isinstance(body.get("events"), dict):
        for k in NOTIFY_EVENTS:
            if k in body["events"]: n["events"][k] = bool(body["events"][k])
    wk = body.get("weekly") or {}
    if wk:
        n["weekly"]["enabled"] = bool(wk.get("enabled"))
        try: n["weekly"]["weekday"] = max(0, min(6, int(wk.get("weekday", 0))))
        except Exception: n["weekly"]["weekday"] = 0
        tm = str(wk.get("time") or "08:00")
        n["weekly"]["time"] = tm if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", tm) else "08:00"
        if isinstance(wk.get("channels"), dict):
            for k in NOTIFY_CHANNELS:
                if k in wk["channels"]: n["weekly"]["channels"][k] = bool(wk["channels"][k])
    if cfg_path: save_config(cfg, cfg_path)
    return changed, public_notifications(cfg)
def _scrub(text, cfg):
    out = str(text or "")
    n = notify_cfg(cfg)
    for enc in (n["email"].get("password_enc"), n["telegram"].get("bot_token_enc"), n["webhook"].get("secret_enc")):
        plain = decrypt_secret(cfg, enc)
        if plain: out = out.replace(plain, "••••")
    return out[:500]
def plain_notify_error(channel, exc, cfg):
    raw = _scrub(str(exc), cfg); low = raw.lower()
    if channel == "email" and any(x in low for x in ("auth", "535", "username and password", "login")):
        return "Email login failed — check username and use an App Password (Gmail/Microsoft), not your normal password. Detail: " + raw
    if any(x in low for x in ("timed out", "timeout", "name or service", "nodename", "connection refused", "unreachable")):
        return f"Could not reach the {channel} server — check internet/DNS, host and port. Detail: " + raw
    if channel == "telegram" and ("401" in raw or "unauthorized" in low):
        return "Telegram rejected the bot token — copy it again from @BotFather. Detail: " + raw
    if channel == "telegram" and "chat not found" in low:
        return "Telegram chat not found — message your bot once first, then check the chat ID. Detail: " + raw
    return f"{channel.title()} send failed: " + raw
# --- transports (tests replace these; no real send in tests) ---
def _smtp_send(cfg, payload, pdf_bytes=None, filename=""):
    e = notify_cfg(cfg)["email"]
    msg = EmailMessage()
    msg["Subject"] = payload["title"]; msg["From"] = formataddr((e.get("from_name") or "KirraWatch", e.get("from_address") or e.get("username")))
    msg["To"] = ", ".join(payload.get("recipients") or e.get("recipients") or [])
    body = payload.get("body") or (payload["plain"] + "\n\nTechnical detail:\n" + json.dumps(payload.get("detail") or {}, indent=2, default=str))
    msg.set_content(body + "\n\nKirraWatch by KirraSyncAU — Syncing Technology for You\nConcept, idea and project management — Rasel Mahmud")
    if pdf_bytes:
        if str(filename).endswith(".csv"):
            msg.add_attachment(pdf_bytes, maintype="text", subtype="csv", filename=filename)
        else:
            msg.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename=filename or "kirrawatch-weekly-report.pdf")
    host, port, tls = e.get("host"), int(e.get("port") or 587), e.get("tls") or "starttls"
    cls = smtplib.SMTP_SSL if tls == "ssl" else smtplib.SMTP
    with cls(host, port, timeout=20) as smtp:
        if tls == "starttls": smtp.starttls(context=ssl.create_default_context())
        if e.get("username"): smtp.login(e["username"], decrypt_secret(cfg, e.get("password_enc")))
        smtp.send_message(msg)
    return {"recipients": payload.get("recipients") or e.get("recipients") or [], "subject": payload["title"], "attachment": filename or ""}
def _http_post(url, data, headers, timeout=15):
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(2000).decode(errors="replace")
def _telegram_send(cfg, payload, pdf_bytes=None, filename=""):
    t = notify_cfg(cfg)["telegram"]; token = decrypt_secret(cfg, t.get("bot_token_enc"))
    text = payload["title"] + "\n\n" + payload["plain"]
    if pdf_bytes:
        boundary = "kirra" + secrets.token_hex(8)
        parts = []
        for name, val in (("chat_id", str(t.get("chat_id"))), ("caption", text[:1000])):
            parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n".encode())
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename or 'kirrawatch-weekly-report.pdf'}\"\r\nContent-Type: application/pdf\r\n\r\n".encode() + pdf_bytes + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        status, body = _http_post(f"https://api.telegram.org/bot{token}/sendDocument", b"".join(parts),
                                  {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    else:
        status, body = _http_post(f"https://api.telegram.org/bot{token}/sendMessage",
            json.dumps({"chat_id": t.get("chat_id"), "text": text[:4000]}).encode(),
            {"Content-Type": "application/json"})
    if status >= 300: raise RuntimeError(f"Telegram HTTP {status}: {body[:200]}")
    return {"chat_id": str(t.get("chat_id")), "document": filename or "", "http_status": status}
def webhook_payload(payload):
    text = payload["title"] + "\n" + payload["plain"]
    return {"source": "kirrawatch", "event": payload.get("event_type"), "title": payload["title"],
            "plain": payload["plain"], "detail": payload.get("detail") or {},
            "text": text, "content": text,  # Slack/Teams read text, Discord reads content
            "case_id": payload.get("case_id"), "portal_url": payload.get("portal_url",""),
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}
def webhook_signature(secret, body_bytes):
    return "sha256=" + hmac.new(str(secret).encode(), body_bytes, hashlib.sha256).hexdigest()
def _webhook_send(cfg, payload, pdf_bytes=None, filename=""):
    w = notify_cfg(cfg)["webhook"]
    body = json.dumps(webhook_payload(payload)).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "KirraWatch-Notifications/1.0"}
    secret = decrypt_secret(cfg, w.get("secret_enc"))
    if secret: headers["X-KirraWatch-Signature"] = webhook_signature(secret, body)
    status, resp = _http_post(payload.get("webhook_url") or w.get("url"), body, headers)
    if status >= 300: raise RuntimeError(f"Webhook HTTP {status}: {resp[:200]}")
    return {"http_status": status, "signed": bool(secret), "url_host": urlparse(payload.get("webhook_url") or w.get("url") or "").netloc}
NOTIFY_TRANSPORTS = {"email": _smtp_send, "telegram": _telegram_send, "webhook": _webhook_send}
def _channel_ready(cfg, channel):
    n = notify_cfg(cfg)
    if channel == "email":
        e = n["email"]; return bool(e.get("enabled") and e.get("host") and e.get("recipients"))
    if channel == "telegram":
        t = n["telegram"]; return bool(t.get("enabled") and t.get("bot_token_enc") and t.get("chat_id"))
    if channel == "webhook":
        w = n["webhook"]; return bool(w.get("enabled") and str(w.get("url") or "").startswith(("http://","https://")))
    t = n.get("ticketing") or {}
    if channel == "ticketing_email":
        e = n["email"]; return bool(t.get("enabled") and t.get("email_enabled", True)
            and e.get("enabled") and e.get("host") and (t.get("recipients") or []))
    if channel == "ticketing_webhook":
        return bool(t.get("enabled") and t.get("webhook_enabled")
            and str(t.get("webhook_url") or "").startswith(("http://","https://")))
    return False
def enqueue_notification(store, cfg, event_type, title, plain, detail=None, channels=None,
                         dedupe_key="", case_id=None, device="", actor="", attach_pdf=False,
                         force=False, now=None, payload_extra=None):
    """Queue one message per ready channel. Dedupe + event tickboxes honoured
    unless force (test/send-now). Returns list of queue ids."""
    n = notify_cfg(cfg); now = now or datetime.now(timezone.utc)
    if not force and event_type in NOTIFY_EVENTS and not n["events"].get(event_type, True):
        return []
    ids = []
    for channel in (channels or NOTIFY_CHANNELS):
        if channel not in NOTIFY_CHANNELS + ("ticketing_email","ticketing_webhook") or not _channel_ready(cfg, channel): continue
        dk = f"{channel}|{event_type}|{dedupe_key}" if dedupe_key else ""
        if dk:
            since = (now - timedelta(hours=24)).isoformat(timespec="seconds")
            dup = store.query("SELECT id FROM notification_queue WHERE dedupe_key=? AND created>=? "
                              "AND status IN ('pending','sent') LIMIT 1", (dk, since))
            if dup: continue
        payload = {"event_type": event_type, "title": str(title)[:200], "plain": str(plain)[:3000],
                   "detail": detail or {}, "case_id": case_id, "device": device, "actor": actor,
                   "attach_pdf": bool(attach_pdf), "portal_url": n.get("portal_url",""),
                   **(payload_extra or {})}
        with store.lock:
            cur = store.db.execute("INSERT INTO notification_queue(created,channel,event_type,dedupe_key,payload,status,next_attempt,case_id)"
                " VALUES(?,?,?,?,?,'pending',?,?)",
                (now.isoformat(timespec="seconds"), channel, event_type, dk, json.dumps(payload),
                 now.isoformat(timespec="seconds"), case_id))
            store.db.commit(); ids.append(cur.lastrowid)
    return ids
def notify_event(store, cfg, event_type, title, plain, detail=None, dedupe_key="",
                 case_id=None, device="", actor="", channels=None, attach_pdf=False, force=False, transports=None,
                 payload_extra=None):
    ids = enqueue_notification(store, cfg, event_type, title, plain, detail, channels,
                               dedupe_key, case_id, device, actor, attach_pdf, force, payload_extra=payload_extra)
    if ids: process_notification_queue(store, cfg, transports=transports)
    return ids
def process_notification_queue(store, cfg, now=None, transports=None, limit=20):
    """Send due queue rows; retry with backoff (1m,2m,4m,8m), max 5 attempts,
    rate-limit 20 sent/channel/hour. Every outcome -> Agent Actions."""
    now = now or datetime.now(timezone.utc); transports = transports or NOTIFY_TRANSPORTS
    rows = store.query("SELECT * FROM notification_queue WHERE status='pending' AND next_attempt<=? "
                       "ORDER BY id LIMIT ?", (now.isoformat(timespec="seconds"), int(limit)))
    results = []
    for r in rows:
        channel = r["channel"]
        sent_hour = store.query("SELECT COUNT(*) c FROM notification_queue WHERE channel=? AND status='sent' AND sent_at>=?",
                                (channel, (now-timedelta(hours=1)).isoformat(timespec="seconds")))[0]["c"]
        if sent_hour >= 20:
            nxt = (now + timedelta(minutes=15)).isoformat(timespec="seconds")
            with store.lock:
                store.db.execute("UPDATE notification_queue SET next_attempt=?,last_error=? WHERE id=?",
                                 (nxt, "Rate limit: 20/hour for this channel — deferred, not dropped.", r["id"])); store.db.commit()
            results.append({"id": r["id"], "channel": channel, "status": "deferred_rate_limit"}); continue
        try: payload = json.loads(r.get("payload") or "{}")
        except Exception: payload = {}
        started = time.time()
        try:
            pdf_bytes = filename = None
            fmt = payload.get("attach_format") or ("pdf" if payload.get("attach_pdf") else "")
            if fmt == "csv":
                filename = "kirrawatch-os-logs-" + now.strftime("%Y%m%d") + ".csv"
                pdf_bytes = os_logs_csv(store)
            elif fmt == "pdf" or payload.get("attach_pdf"):
                filename = _report_data(store, cfg)["filename"]; pdf_bytes = report_pdf(store, cfg)
            info = transports[channel](cfg, payload, pdf_bytes, filename or "")
            with store.lock:
                store.db.execute("UPDATE notification_queue SET status='sent',attempts=attempts+1,sent_at=?,last_error='' WHERE id=?",
                                 (now.isoformat(timespec="seconds"), r["id"])); store.db.commit()
            log_agent_action(store, payload.get("device",""), f"notification_{channel}", "completed",
                f"Notification sent by {channel}: {payload.get('title','')}",
                actor=payload.get("actor",""), case_id=r.get("case_id"), sample=False,
                duration_s=round(time.time()-started, 2),
                detail={"channel": channel, "event_type": r["event_type"], "plain": payload.get("plain",""),
                        "tech": info, "attempt": int(r["attempts"])+1, "queue_id": r["id"]})
            results.append({"id": r["id"], "channel": channel, "status": "sent", "info": info})
        except Exception as exc:
            attempts = int(r["attempts"]) + 1; plain_err = plain_notify_error(channel, exc, cfg)
            failed = attempts >= 5
            nxt = (now + timedelta(minutes=min(60, 2 ** (attempts-1)))).isoformat(timespec="seconds")
            with store.lock:
                store.db.execute("UPDATE notification_queue SET status=?,attempts=?,next_attempt=?,last_error=? WHERE id=?",
                                 ("failed" if failed else "pending", attempts, nxt, plain_err, r["id"])); store.db.commit()
            log_agent_action(store, payload.get("device",""), f"notification_{channel}",
                "failed" if failed else "blocked",
                f"Notification by {channel} {'failed after 5 tries' if failed else 'will retry'}: {payload.get('title','')} — {plain_err}",
                actor=payload.get("actor",""), case_id=r.get("case_id"), sample=False,
                duration_s=round(time.time()-started, 2),
                detail={"channel": channel, "event_type": r["event_type"], "plain": plain_err,
                        "tech": {"attempt": attempts, "next_attempt": "" if failed else nxt, "queue_id": r["id"]}})
            results.append({"id": r["id"], "channel": channel, "status": "failed" if failed else "retry",
                            "error": plain_err, "attempts": attempts, "next_attempt": nxt})
    return results
def weekly_report_payload(store, cfg):
    sm = plain_summary(store, cfg); aa = agent_actions_weekly(store); n = notify_cfg(cfg)
    link = (n.get("portal_url") or "").rstrip("/")
    plain = (sm["soc"]["weekly"]["plain"] + "\n" + aa["plain"]
             + ("\nWeekly report PDF is attached." if True else "")
             + (f"\nOpen KirraWatch: {link}/report" if link else "\nOpen KirraWatch > Report for the full weekly report."))
    return {"title": "KirraWatch weekly report", "plain": plain,
            "detail": {"agent_actions": aa["total_actions"], "failures": aa["failures"],
                       "reboots_waiting": aa["reboots_waiting_count"], "portal_url": link}}
def send_weekly_report(store, cfg, actor="", force_channels=None, now=None, transports=None):
    n = notify_cfg(cfg)
    channels = force_channels or [k for k in NOTIFY_CHANNELS if n["weekly"]["channels"].get(k)]
    p = weekly_report_payload(store, cfg)
    day = (now or datetime.now()).strftime("%Y-%m-%d")
    return notify_event(store, cfg, "weekly_report", p["title"], p["plain"], p["detail"],
                        dedupe_key=f"weekly-{day}", actor=actor, channels=channels,
                        attach_pdf=True, force=bool(force_channels), transports=transports)
def weekly_due(cfg, now_local=None):
    n = notify_cfg(cfg); wk = n["weekly"]
    if not wk.get("enabled"): return False
    now_local = now_local or datetime.now().astimezone()
    if now_local.weekday() != int(wk.get("weekday") or 0): return False
    if now_local.strftime("%H:%M") < str(wk.get("time") or "08:00"): return False
    return wk.get("last_sent_date") != now_local.strftime("%Y-%m-%d")
def maybe_send_weekly(store, cfg, cfg_path=None, now_local=None):
    if not weekly_due(cfg, now_local): return []
    ids = send_weekly_report(store, cfg, actor="schedule", now=now_local)
    notify_cfg(cfg)["weekly"]["last_sent_date"] = (now_local or datetime.now().astimezone()).strftime("%Y-%m-%d")
    if cfg_path: save_config(cfg, cfg_path)
    return ids


# ---------------------------------------------------------------- OS Logs + ticketing
# One OS Logs menu for every operating system. Live agent capture:
# Windows Event Log, Linux journald/auth, macOS Unified Log. Mobile is
# honest import/health only: Android/iOS sandboxes do not allow a normal
# app to stream the whole system log — bugreport/logcat and
# sysdiagnose/logarchive text/ndjson exports are imported instead.
OS_KINDS = ("windows", "linux", "macos", "android", "ios", "other")
OS_LABELS = {"windows": "Windows", "linux": "Linux", "macos": "macOS",
             "android": "Android", "ios": "iOS", "other": "Other OS"}
WINDOWS_CHANNELS = ("Security", "System", "Application", "Setup",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WindowsUpdateClient/Operational")
WINDOWS_EVENT_PLAIN = {
 4624: ("Successful logon", "authentication", 2), 4625: ("Failed logon — wrong password or unknown user", "authentication", 6),
 4634: ("Logoff", "authentication", 1), 4648: ("Logon with explicit credentials (run-as / scheduled task)", "authentication", 5),
 4672: ("Admin-equivalent privileges assigned at logon", "authentication", 5),
 4720: ("New user account created", "account", 7), 4722: ("User account enabled", "account", 5),
 4724: ("Password reset attempted by another account", "account", 6),
 4728: ("User added to a security group", "account", 7), 4732: ("User added to a local group", "account", 7),
 4740: ("Account locked out after repeated failures", "authentication", 8),
 4768: ("Kerberos ticket requested (domain logon)", "authentication", 2),
 4776: ("Domain controller checked credentials", "authentication", 3),
 5140: ("Network share accessed", "file", 3), 7045: ("New Windows service installed — check it is expected", "service", 8),
 7036: ("Service started or stopped", "service", 2), 7034: ("Service crashed unexpectedly", "service", 7),
 6005: ("Event Log service started (boot)", "system", 1), 6006: ("Event Log service stopped (shutdown)", "system", 1),
 6008: ("Previous shutdown was unexpected (crash/power loss)", "system", 7),
 41: ("Kernel-Power: system rebooted without clean shutdown", "system", 8),
 7: ("Disk has a bad block — drive may be failing", "disk", 8),
 51: ("Disk paging error — drive/controller problem", "disk", 8),
 55: ("File system structure corrupt — run check disk", "disk", 8),
 1000: ("Application crashed", "application", 5), 1001: ("Windows Error Reporting / crash dump", "application", 4),
 4104: ("PowerShell script block executed — review if unexpected", "powershell", 6),
 1116: ("Defender detected malware", "endpoint", 9), 1117: ("Defender took action on malware", "endpoint", 8),
 5007: ("Defender configuration changed", "endpoint", 6),
 2004: ("Firewall rule added", "firewall", 6), 2006: ("Firewall rule deleted", "firewall", 6),
 21: ("Remote Desktop session logon", "rdp", 4), 24: ("Remote Desktop session disconnected", "rdp", 3),
 106: ("Scheduled task registered", "task", 6), 129: ("Scheduled task process created", "task", 4),
 19: ("Windows Update installed successfully", "patch", 2), 20: ("Windows Update failed to install", "patch", 6),
 1102: ("Security audit log was cleared — investigate who and why", "audit", 10),
}
LINUX_PLAIN = [
 (r"Failed password|authentication failure|Invalid user", "Failed SSH/login attempt", "authentication", 6),
 (r"Accepted (password|publickey)", "Successful SSH/login", "authentication", 2),
 (r"sudo:.*COMMAND=", "Sudo command run with admin rights", "privilege", 5),
 (r"sudo:.*(incorrect password|NOT in sudoers)", "Failed sudo attempt", "privilege", 7),
 (r"useradd|new user|adduser", "New user account created", "account", 7),
 (r"passwd.*password changed|password changed for", "Password changed", "account", 4),
 (r"systemd.*(Failed|failed to start)|unit .* failed", "System service failed to start", "service", 7),
 (r"kernel:.*(I/O error|EXT4-fs error|BTRFS.*error|nvme.*error|ata\d+.*error)", "Kernel disk/filesystem error — drive may be failing", "disk", 8),
 (r"kernel:.*Out of memory|oom-kill", "Out of memory — kernel killed a process", "system", 8),
 (r"apt|dpkg|dnf|yum|pacman", "Package installed/updated/removed", "package", 3),
 (r"CRON|crond", "Scheduled cron job ran", "task", 2),
 (r"UFW BLOCK|iptables|nftables|DROP.*IN=", "Firewall blocked traffic", "firewall", 5),
 (r"segfault|core dumped", "Program crashed (segfault)", "application", 6),
 (r"session opened|New session", "Login session opened", "authentication", 2),
]
MACOS_PLAIN = [
 (r"authd|loginwindow.*(login|auth)", "macOS authentication event", "authentication", 3),
 (r"sshd.*(Accepted|Failed)", "macOS SSH login event", "authentication", 5),
 (r"installd|softwareupdated|com\.apple\.install", "macOS install/update event", "patch", 3),
 (r"crash|ReportCrash|panic", "macOS app crash or kernel panic", "application", 7),
 (r"network|WiFi|airport|configd", "macOS network change", "network", 3),
 (r"kernel.*(disk|I/O)", "macOS kernel disk event", "disk", 7),
 (r"sudo", "macOS sudo/admin command", "privilege", 5),
 (r"Gatekeeper|spctl|XProtect|malware", "macOS Gatekeeper/XProtect security event", "endpoint", 7),
]
MOBILE_PLAIN = [
 (r"FATAL EXCEPTION|AndroidRuntime", "Android app crashed (fatal exception)", "application", 6),
 (r"ANR in|not responding", "Android app not responding (ANR)", "application", 6),
 (r"lowmemorykiller|lmkd|OutOfMemory", "Android killed apps for low memory", "system", 6),
 (r"panic|jetsam|watchdog", "iOS panic/jetsam/watchdog event", "system", 7),
 (r"crash|CrashReporter", "Mobile crash report", "application", 5),
]

def _os_norm(v):
    v = str(v or "").strip().lower()
    return {"win32": "windows", "win": "windows", "darwin": "macos", "mac": "macos",
            "osx": "macos", "iphone": "ios", "ipad": "ios"}.get(v, v if v in OS_KINDS else "other")

def _privacy_scrub(text):
    """Mask secrets that must never be stored from OS logs."""
    t = str(text or "")
    t = re.sub(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\s*[:=]\s*\S+", r"\1=••••", t)
    t = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}", "Bearer ••••", t)
    return t[:4000]

def explain_os_event(os_kind, channel, code, subsystem, message):
    """Plain-English explanation + category + severity for one OS event."""
    os_kind = _os_norm(os_kind); msg = str(message or ""); blob = f"{channel} {subsystem} {msg}"
    if os_kind == "windows":
        try: cid = int(re.sub(r"\D", "", str(code or "")) or 0)
        except Exception: cid = 0
        if cid in WINDOWS_EVENT_PLAIN:
            plain, cat, sev = WINDOWS_EVENT_PLAIN[cid]
            return (f"Windows Event {cid} ({channel or 'Event Log'}): {plain}. "
                    + ("Check the user/device and whether this was expected." if sev >= 6 else "Normal if expected."), cat, sev)
        low = blob.lower()
        if "defender" in low or "malware" in low: return ("Windows Defender security event — review the detection and action taken.", "endpoint", 8)
        if "failed" in low or "error" in low: return (f"Windows {channel or 'Event Log'} error — open the detail; repeated errors on one device need a Case.", "system", 6)
        return (f"Windows {channel or 'Event Log'} event {code or ''} — recorded for the device timeline; investigate if it repeats or matches a user complaint.", "system", 3)
    table = LINUX_PLAIN if os_kind == "linux" else MACOS_PLAIN if os_kind == "macos" else MOBILE_PLAIN if os_kind in ("android", "ios") else []
    for pat, plain, cat, sev in table:
        if re.search(pat, blob, re.I):
            label = OS_LABELS[os_kind]
            note = " Apple may redact private values (<private>)." if os_kind == "macos" else ""
            return (f"{label}: {plain}. " + ("Check user/device and whether expected." if sev >= 6 else "Normal if expected.") + note, cat, sev)
    if os_kind == "macos":
        return (f"macOS Unified Log ({subsystem or channel or 'system'}): recorded for the device timeline. "
                "Apple redacts some private values — a <private> marker means macOS hid it, not that data is missing.", "system", 3)
    if os_kind in ("android", "ios"):
        return (f"{OS_LABELS[os_kind]} imported log line — mobile sandboxes do not stream full system logs live, "
                "so this came from an import/health report. Search the timeline around the reported problem time.", "system", 3)
    return ("OS log event recorded for the device timeline in plain English; investigate repeats or serious severity.", "system", 3)

def normalize_os_log(item, device="", os_kind="", source="KirraWatch Agent — OS Logs"):
    item = dict(item or {})
    os_kind = _os_norm(item.get("os") or os_kind)
    channel = str(item.get("channel") or item.get("log") or item.get("source_channel") or "")[:160]
    code = str(item.get("event_id") if item.get("event_id") is not None else item.get("code") or item.get("event_code") or "")[:32]
    subsystem = str(item.get("subsystem") or item.get("provider") or item.get("unit") or item.get("process") or "")[:160]
    message = _privacy_scrub(item.get("message") or item.get("msg") or item.get("raw") or "")
    user = str(item.get("user") or item.get("user_name") or item.get("account") or "")[:120]
    if not user:
        m = re.search(r"(?i)(?:Account Name|user(?:name)?)[:=]\s*([A-Za-z0-9._\\-]+)", message)
        if m: user = m.group(1)
    explanation, category, severity = explain_os_event(os_kind, channel, code, subsystem, message)
    if item.get("category"): category = str(item["category"])[:40]
    try: severity = max(1, min(10, int(item.get("severity") or severity)))
    except Exception: pass
    raw = _privacy_scrub(item.get("raw") or json.dumps({k: item.get(k) for k in
        ("ts", "os", "channel", "event_id", "subsystem", "user", "message") if item.get(k) is not None}, default=str))
    dev = str(item.get("device") or item.get("hostname") or device or "")[:160]
    return {"vendor": "os-log", "source": source, "device": dev, "os": os_kind,
            "os_channel": channel, "event_code": code, "subsystem": subsystem,
            "user_name": user, "action": "blocked" if category in ("endpoint", "firewall") and severity >= 7 else "info",
            "src_ip": str(item.get("src_ip") or ""), "dst_ip": "", "src_port": None, "dst_port": None,
            "protocol": "", "country": "", "threat": category if severity >= 8 else "",
            "message": (message or explanation)[:500], "raw": raw, "severity": severity,
            "category": category, "mitre": "", "service": subsystem, "src_scope": "",
            "risk": severity * 10, "bytes": 0, "packets": 0,
            "format": f"OS Log ({OS_LABELS[os_kind]})", "explanation": explanation,
            "_ts": str(item.get("ts") or item.get("timestamp") or item.get("time") or ""),
            "_record_id": str(item.get("record_id") or item.get("bookmark") or item.get("cursor") or "")}

def ingest_os_logs(store, items, device="", os_kind="", source="KirraWatch Agent — OS Logs", limit=1000):
    """Store OS events (dedupe by device+channel+record id / raw hash)."""
    received = stored = duplicates = 0; by_os, by_cat = {}, {}
    for item in list(items or [])[:int(limit)]:
        if not isinstance(item, dict): continue
        received += 1
        ev = normalize_os_log(item, device, os_kind, source)
        ts = ev.pop("_ts", ""); rid = ev.pop("_record_id", "")
        key = rid or hashlib.sha256(ev["raw"].encode()).hexdigest()[:24]
        dup = store.query("SELECT id FROM events WHERE vendor='os-log' AND device=? AND os_channel=? "
                          "AND raw LIKE ? LIMIT 1", (ev["device"], ev["os_channel"], f"%{key}%")) if rid else []
        if dup: duplicates += 1; continue
        if rid: ev["raw"] = (ev["raw"] + f" [record:{key}]")[:4000]
        store.add(ev, ts=ts or None); stored += 1
        by_os[ev["os"]] = by_os.get(ev["os"], 0) + 1
        by_cat[ev["category"]] = by_cat.get(ev["category"], 0) + 1
    return {"received": received, "stored": stored, "duplicates": duplicates,
            "by_os": by_os, "categories": by_cat,
            "plain": f"{stored} OS log event(s) stored in plain English"
                     + (f", {duplicates} duplicate(s) skipped by bookmark/record id" if duplicates else "")
                     + ". Open OS Logs to search by device, user or category."}

def parse_mobile_import(text, os_kind, device=""):
    """Android bugreport/logcat + iOS sysdiagnose/logarchive text/ndjson.
    Import only — no live-stream claim for mobile sandboxes."""
    os_kind = _os_norm(os_kind); items = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line: continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    items.append({"os": os_kind, "device": device,
                        "channel": obj.get("subsystem") or obj.get("channel") or ("logcat" if os_kind == "android" else "unified-log"),
                        "subsystem": obj.get("subsystem") or obj.get("process") or obj.get("tag") or "",
                        "event_id": obj.get("event_id") or obj.get("code") or "",
                        "user": obj.get("user") or "", "message": obj.get("message") or obj.get("eventMessage") or line,
                        "ts": obj.get("timestamp") or obj.get("ts") or "", "raw": line}); continue
            except Exception: pass
        # logcat: MM-DD HH:MM:SS.mmm pid tid level tag: message
        m = re.match(r"\d\d-\d\d\s+\d\d:\d\d:\d\d\.\d+\s+\d+\s+\d+\s+([VDIWEF])\s+([^:]+):\s*(.*)", line)
        if m:
            items.append({"os": os_kind, "device": device, "channel": "logcat",
                          "subsystem": m.group(2).strip(), "message": m.group(3), "raw": line,
                          "severity": {"F": 8, "E": 6, "W": 4}.get(m.group(1), 2)}); continue
        items.append({"os": os_kind, "device": device,
                      "channel": "bugreport" if os_kind == "android" else "sysdiagnose",
                      "message": line, "raw": line})
        if len(items) >= 2000: break
    return items

def os_logs_list(store, os_kind="", device="", q="", category="", days=7, limit=200):
    since = (datetime.now(timezone.utc) - timedelta(days=int(days or 7))).isoformat(timespec="seconds")
    where, args = ["vendor='os-log'", "ts>=?"], [since]
    if os_kind: where.append("os=?"); args.append(_os_norm(os_kind))
    if device: where.append("lower(device)=lower(?)"); args.append(device)
    if category: where.append("category=?"); args.append(category)
    if q:
        where.append("(message LIKE ? OR raw LIKE ? OR device LIKE ? OR user_name LIKE ? OR category LIKE ? OR os_channel LIKE ? OR subsystem LIKE ? OR event_code LIKE ? OR explanation LIKE ?)")
        args += ["%" + q + "%"] * 9
    rows = store.query("SELECT id,ts,device,src_ip,os,os_channel,event_code,subsystem,user_name,category,severity,"
                       "message,explanation,raw,source,format FROM events WHERE " + " AND ".join(where) +
                       " ORDER BY id DESC LIMIT ?", (*args, min(int(limit or 200), 1000)))
    devices = store.query("SELECT device,os,MAX(src_ip) src_ip,COUNT(*) c,MAX(ts) last FROM events WHERE vendor='os-log' AND ts>=? "
                          "GROUP BY device,os ORDER BY c DESC LIMIT 100", (since,))
    decorate_hosts(store,rows,dst_key=None); decorate_hosts(store,devices,dst_key=None)
    for r in rows+devices:
        r["hostname"]=r.get("src_host") or r.get("device","")
        r["label"]=r.get("src_label") or r.get("device","")
    return {"ok": True, "events": rows, "devices": devices, "weekly": os_weekly_summary(store),
            "capability": {"windows": "live agent — Event Log channels", "linux": "live agent — journald/auth",
                           "macos": "live agent — Unified Log (Apple may redact private values)",
                           "android": "import bugreport/logcat + device health — no live system-log stream (sandbox)",
                           "ios": "import sysdiagnose/logarchive text/ndjson + device health — no live system-log stream (sandbox)",
                           "other": "syslog/API/file import"},
            "plain": "OS Logs: every device timeline in plain English. Filter by OS/device, search user/category/Event ID, Investigate or Create Case from any row."}

def os_weekly_summary(store, days=7):
    since = (datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat(timespec="seconds")
    total = store.query("SELECT COUNT(*) c FROM events WHERE vendor='os-log' AND ts>=?", (since,))[0]["c"]
    by_os = {r["os"] or "other": r["c"] for r in store.query(
        "SELECT os,COUNT(*) c FROM events WHERE vendor='os-log' AND ts>=? GROUP BY os", (since,))}
    by_cat = {r["category"]: r["c"] for r in store.query(
        "SELECT category,COUNT(*) c FROM events WHERE vendor='os-log' AND ts>=? GROUP BY category ORDER BY c DESC", (since,))}
    serious = store.query("SELECT COUNT(*) c FROM events WHERE vendor='os-log' AND ts>=? AND severity>=8", (since,))[0]["c"]
    top = store.query("SELECT device,os,COUNT(*) c FROM events WHERE vendor='os-log' AND ts>=? "
                      "GROUP BY device,os ORDER BY c DESC LIMIT 5", (since,))
    plain = (f"OS Logs this week: {total} event(s) across {len(top)} busiest device(s) "
             f"({', '.join(f'{OS_LABELS.get(k,k)} {v}' for k, v in by_os.items()) or 'none yet'}), "
             f"{serious} serious (severity 8+). Top categories: "
             + (", ".join(f"{k} {v}" for k, v in list(by_cat.items())[:5]) or "none")
             + ". Live capture: Windows/Linux/macOS agent. Android/iOS: import + health only.")
    return {"days": int(days), "total": total, "by_os": by_os, "by_category": by_cat,
            "serious": serious, "top_devices": top, "plain": plain}

def os_logs_csv(store, days=7):
    rows = os_logs_list(store, days=days, limit=1000)["events"]
    out = io.StringIO()
    fields = ["ts", "device", "os", "os_channel", "event_code", "subsystem", "user_name",
              "category", "severity", "message", "explanation"]
    w = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
    return out.getvalue().encode()

# --- ticketing: user's own system, reuses notification SMTP/webhook signing ---
TICKET_EVENTS = ("job_complete", "case_created", "case_closed", "critical", "weekly_logs")
def ticketing_cfg(cfg):
    n = notify_cfg(cfg)
    if not isinstance(n.get("ticketing"), dict): n["ticketing"] = {}
    t = n["ticketing"]
    def fill(dst, defaults):
        for k, v in defaults.items():
            if isinstance(v, dict):
                if not isinstance(dst.get(k), dict): dst[k] = {}
                fill(dst[k], v)
            elif k not in dst: dst[k] = list(v) if isinstance(v, list) else v
    fill(t, DEFAULT_CONFIG["notifications"]["ticketing"])
    return t

def public_ticketing(cfg):
    t = ticketing_cfg(cfg); n = notify_cfg(cfg)
    return {"enabled": bool(t.get("enabled")), "email_enabled": bool(t.get("email_enabled", True)),
            "recipients": list(t.get("recipients") or []),
            "webhook_enabled": bool(t.get("webhook_enabled")), "webhook_url": t.get("webhook_url", ""),
            "events": {k: bool((t.get("events") or {}).get(k, True)) for k in TICKET_EVENTS},
            "subject_template": t.get("subject_template", ""), "body_template": t.get("body_template", ""),
            "attach": t.get("attach", "none"),
            "weekly": {"enabled": bool((t.get("weekly") or {}).get("enabled")),
                       "weekday": int((t.get("weekly") or {}).get("weekday") or 0),
                       "time": (t.get("weekly") or {}).get("time", "08:30"),
                       "last_sent_date": (t.get("weekly") or {}).get("last_sent_date", "")},
            "smtp_ready": bool(n["email"].get("enabled") and n["email"].get("host")),
            "variables": ["{event}", "{case}", "{device}", "{plain}", "{tech}", "{portal}", "{severity}"],
            "plain": "Send job/case/critical/weekly-log updates to your own ticketing system by email (reuses Notifications SMTP) and/or webhook. Queue, retry and Agent Actions logging included."}

def save_ticketing(cfg, body, cfg_path=None):
    t = ticketing_cfg(cfg)
    t["enabled"] = bool(body.get("enabled"))
    t["email_enabled"] = bool(body.get("email_enabled", True))
    t["recipients"] = _clean_recipients(body.get("recipients"))
    t["webhook_enabled"] = bool(body.get("webhook_enabled"))
    url = str(body.get("webhook_url") or "")[:500]
    t["webhook_url"] = url if url.startswith(("http://", "https://")) or not url else ""
    if isinstance(body.get("events"), dict):
        for k in TICKET_EVENTS:
            if k in body["events"]: t["events"][k] = bool(body["events"][k])
    if body.get("subject_template") is not None: t["subject_template"] = str(body["subject_template"])[:300]
    if body.get("body_template") is not None: t["body_template"] = str(body["body_template"])[:4000]
    if body.get("attach") in ("none", "pdf", "csv"): t["attach"] = body["attach"]
    wk = body.get("weekly") or {}
    if wk:
        t["weekly"]["enabled"] = bool(wk.get("enabled"))
        try: t["weekly"]["weekday"] = max(0, min(6, int(wk.get("weekday", 0))))
        except Exception: t["weekly"]["weekday"] = 0
        tm = str(wk.get("time") or "08:30")
        t["weekly"]["time"] = tm if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", tm) else "08:30"
    if cfg_path: save_config(cfg, cfg_path)
    return public_ticketing(cfg)

def _render_template(tpl, values):
    out = str(tpl or "")
    for k, v in values.items(): out = out.replace("{" + k + "}", str(v if v is not None else ""))
    return out

def ticketing_event(store, cfg, event, plain, detail=None, case_id=None, device="",
                    actor="", severity="", dedupe_key="", force=False, transports=None):
    """Queue a ticketing email/webhook. Returns queue ids (empty if off)."""
    t = ticketing_cfg(cfg)
    if not force and (not t.get("enabled") or not (t.get("events") or {}).get(event, True)):
        return []
    n = notify_cfg(cfg)
    values = {"event": event.replace("_", " "), "case": f"#{case_id}" if case_id else "-",
              "device": device or "-", "plain": plain,
              "tech": json.dumps(detail or {}, indent=2, default=str),
              "portal": n.get("portal_url", ""), "severity": severity or "-"}
    subject = _render_template(t.get("subject_template"), values)[:200] or f"[KirraWatch] {event}"
    body = _render_template(t.get("body_template"), values)[:6000] or plain
    channels = []
    if t.get("email_enabled", True): channels.append("ticketing_email")
    if t.get("webhook_enabled"): channels.append("ticketing_webhook")
    attach = t.get("attach") if t.get("attach") in ("pdf", "csv") else ""
    return notify_event(store, cfg, f"ticketing_{event}", subject, plain, detail,
        dedupe_key=dedupe_key, case_id=case_id, device=device, actor=actor,
        channels=channels, force=True, transports=transports,
        payload_extra={"body": body, "recipients": list(t.get("recipients") or []),
                       "webhook_url": t.get("webhook_url", ""), "attach_format": attach,
                       "ticketing_event": event})

def send_ticketing_weekly(store, cfg, actor="", force=False, transports=None, now=None):
    wk = os_weekly_summary(store)
    day = (now or datetime.now()).strftime("%Y-%m-%d")
    return ticketing_event(store, cfg, "weekly_logs", wk["plain"], wk, actor=actor,
                           dedupe_key=f"ticket-weekly-{day}", force=force, transports=transports)

def maybe_send_ticketing_weekly(store, cfg, cfg_path=None, now_local=None):
    t = ticketing_cfg(cfg); wk = t.get("weekly") or {}
    if not t.get("enabled") or not wk.get("enabled"): return []
    now_local = now_local or datetime.now().astimezone()
    if now_local.weekday() != int(wk.get("weekday") or 0): return []
    if now_local.strftime("%H:%M") < str(wk.get("time") or "08:30"): return []
    if wk.get("last_sent_date") == now_local.strftime("%Y-%m-%d"): return []
    ids = send_ticketing_weekly(store, cfg, actor="schedule", now=now_local)
    wk["last_sent_date"] = now_local.strftime("%Y-%m-%d")
    if cfg_path: save_config(cfg, cfg_path)
    return ids

NOTIFY_TRANSPORTS["ticketing_email"] = _smtp_send
NOTIFY_TRANSPORTS["ticketing_webhook"] = _webhook_send



# ---------------------------------------------------------------- apps inventory + alert disposition + log forwarder
# Rasel 28 Dec 2026: (1) agent lists installed apps and suggests unused/
# rubbish with reasons — NEVER auto-uninstall, user confirms Keep / Ignore /
# Review later / Remove confirmed; (2) alert/case Confirm, False alarm,
# Ignore/suppress (scoped + expiring), Resolve, Reopen with audit;
# (3) Log Forwarder: a gateway/firewall often allows only ONE SIEM/syslog
# destination, so KirraWatch receives once and fans out a filtered copy to
# many SIEM/SOC destinations (syslog/CEF/JSON/webhook), queue + retry.
APP_STATUSES = ("review", "keep", "ignore", "review_later", "remove_confirmed")
_RUBBISH_RE = re.compile(r"(toolbar|browser helper|updater service|trial|free scanner|"
                         r"registry cleaner|driver booster|coupon|shopping assistant|"
                         r"adware|bundled|web companion|search protect)", re.I)
def _app_date(v):
    s=str(v or "").strip()
    for fmt in ("%Y-%m-%d","%Y/%m/%d","%Y%m%d","%d/%m/%Y","%m/%d/%Y"):
        try: return datetime.strptime(s[:10],fmt).date()
        except Exception: pass
    try: return datetime.fromisoformat(s.replace("Z","+00:00")).date()
    except Exception: return None
def app_suggestion(app, duplicates=0, now=None):
    """Score 0-100 + plain-English reasons. Suggestion only — a person decides."""
    now=(now or datetime.now(timezone.utc)).date(); score=0; reasons=[]
    name=str(app.get("name") or ""); size=float(app.get("size_mb") or 0)
    last=_app_date(app.get("last_used")); inst=_app_date(app.get("install_date"))
    if last:
        days=(now-last).days
        if days>=365: score+=45; reasons.append(f"Not used for {days} days (last used {last})")
        elif days>=180: score+=35; reasons.append(f"Not used for {days} days (last used {last})")
        elif days>=90: score+=18; reasons.append(f"Not used for {days} days")
    elif inst and (now-inst).days>=365:
        score+=15; reasons.append(f"Installed {inst}, no last-used evidence — check if anyone still uses it")
    if size>=2000: score+=20; reasons.append(f"Very large: {size:,.0f} MB — removing frees real space before imaging")
    elif size>=500: score+=12; reasons.append(f"Large: {size:,.0f} MB")
    if app.get("startup"):
        score+=15; reasons.append("Starts automatically at logon/boot — slows start-up")
    if duplicates>0:
        score+=15; reasons.append(f"Duplicate/older version also installed ({duplicates} other copy/copies)")
    if _RUBBISH_RE.search(name):
        score+=30; reasons.append("Name matches common bundled/rubbish software (toolbar/trial/cleaner/helper)")
    if not str(app.get("publisher") or "").strip():
        score+=8; reasons.append("Publisher unknown — verify where it came from")
    if not str(app.get("version") or "").strip():
        score+=5; reasons.append("Version unknown — hard to patch, check if supported")
    score=min(100,score)
    label=("Likely unused/rubbish — review for removal" if score>=50 else
           "Check if still needed" if score>=25 else "Looks in use / low concern")
    return score, reasons, label
def _app_key(app):
    base="|".join(str(app.get(k) or "").strip().casefold() for k in ("name","publisher","version"))
    return hashlib.sha256(base.encode()).hexdigest()[:24]
def ingest_apps(store, items, device="", os_kind="", actor="agent"):
    device=str(device or "unknown device")[:160]; os_kind=_os_norm(os_kind or "other")
    items=[x for x in (items or []) if isinstance(x,dict) and str(x.get("name") or "").strip()][:2000]
    names={}
    for x in items: names[str(x["name"]).casefold()]=names.get(str(x["name"]).casefold(),0)+1
    now=datetime.now(timezone.utc).isoformat(timespec="seconds"); stored=0
    with store.lock:
        for x in items:
            app={"name":str(x["name"])[:200],"publisher":str(x.get("publisher") or "")[:160],
                 "version":str(x.get("version") or "")[:80],
                 "size_mb":float(x.get("size_mb") or x.get("size") or 0),
                 "install_date":str(x.get("install_date") or "")[:40],
                 "last_used":str(x.get("last_used") or "")[:40],
                 "startup":1 if x.get("startup") else 0,
                 "uninstall_hint":str(x.get("uninstall_hint") or x.get("uninstall") or "")[:300],
                 "install_location":str(x.get("install_location") or x.get("location") or "")[:500],
                 "startup_name":str(x.get("startup_name") or "")[:160],
                 "winget_id":str(x.get("winget_id") or "")[:120]}
            dup=max(0,names.get(app["name"].casefold(),1)-1)
            score,reasons,label=app_suggestion(app,dup)
            key=_app_key(app)
            # Preserve last winget check across agent re-reports.
            _old=store.query("SELECT raw FROM installed_apps WHERE device_key=? AND app_key=?",
                             (device.casefold(),key))
            if _old:
                try: _oraw=json.loads(_old[0].get("raw") or "{}")
                except Exception: _oraw={}
                for _k in ("latest_version","update_available","update_checked_at"):
                    if _k in _oraw: app[_k]=_oraw[_k]
                if not app.get("winget_id") and _oraw.get("winget_id"):
                    app["winget_id"]=_oraw["winget_id"]
            # Preserve a human decision across agent re-reports.
            store.db.execute(
              "INSERT INTO installed_apps(device_key,device,os,app_key,name,publisher,version,size_mb,"
              "install_date,last_used,startup,uninstall_hint,suggestion_score,reasons,status,first_seen,last_seen,raw)"
              " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'review',?,?,?)"
              " ON CONFLICT(device_key,app_key) DO UPDATE SET device=excluded.device,os=excluded.os,"
              "size_mb=excluded.size_mb,install_date=excluded.install_date,last_used=excluded.last_used,"
              "startup=excluded.startup,uninstall_hint=excluded.uninstall_hint,"
              "suggestion_score=excluded.suggestion_score,reasons=excluded.reasons,"
              "last_seen=excluded.last_seen,raw=excluded.raw",
              (device.casefold(),device,os_kind,key,app["name"],app["publisher"],app["version"],
               app["size_mb"],app["install_date"],app["last_used"],app["startup"],app["uninstall_hint"],
               score,json.dumps(reasons),now,now,json.dumps({**app,"label":label})))
            stored+=1
        store.db.commit()
    if stored:
        log_agent_action(store,device,"apps_inventory","completed",
            f"Installed-apps inventory received for {device}: {stored} app(s), "
            f"{sum(1 for x in items if app_suggestion(x,max(0,names.get(str(x['name']).casefold(),1)-1))[0]>=50)} likely unused/rubbish suggestion(s). Nothing was uninstalled.",
            actor=actor,sample=False,detail={"apps":stored,"os":os_kind,
            "plain":"Suggestions only — a person confirms Keep / Ignore / Review later / Remove. KirraWatch never auto-uninstalls."})
    return {"stored":stored,"device":device,"os":os_kind,
            "plain":f"{stored} installed app(s) recorded for {device}. Suggestions only — nothing uninstalled."}
def apps_list(store, device="", os_kind="", status="", q="", min_score=0, limit=500):
    where,args=["1=1"],[]
    if device: where.append("lower(device)=lower(?)"); args.append(device)
    if os_kind: where.append("os=?"); args.append(_os_norm(os_kind))
    if status: where.append("status=?"); args.append(status)
    if q:
        where.append("(name LIKE ? OR publisher LIKE ? OR device LIKE ?)")
        args += ["%"+q+"%"]*3
    if int(min_score or 0)>0: where.append("suggestion_score>=?"); args.append(int(min_score))
    rows=store.query("SELECT * FROM installed_apps WHERE "+" AND ".join(where)+
                     " ORDER BY suggestion_score DESC,size_mb DESC,name LIMIT ?",
                     (*args,min(2000,int(limit or 500))))
    for r in rows:
        try: r["reasons"]=json.loads(r.get("reasons") or "[]")
        except Exception: r["reasons"]=[]
        r["label"]=("Likely unused/rubbish — review for removal" if r["suggestion_score"]>=50 else
                    "Check if still needed" if r["suggestion_score"]>=25 else "Looks in use / low concern")
        try: _raw=json.loads(r.get("raw") or "{}")
        except Exception: _raw={}
        r["winget_id"]=winget_id_for({**r,**_raw})
        r["latest_version"]=_raw.get("latest_version","")
        r["update_available"]=_raw.get("update_available")
        r["update_checked_at"]=_raw.get("update_checked_at","")
        r["install_location"]=_raw.get("install_location","")
        r["startup_name"]=_raw.get("startup_name","")
        r.pop("raw",None)
    _dev_ips={}
    try:
        for _r in store.query("SELECT device,src_ip,MAX(id) mid FROM events WHERE device!='' AND src_ip!='' GROUP BY device,src_ip ORDER BY mid DESC"):
            _dev_ips.setdefault(str(_r["device"]).casefold(),_r["src_ip"])
    except Exception: pass
    for r in rows:
        r["device_ip"]=_dev_ips.get(str(r.get("device","")).casefold(),"")
        _h=host_identity(store,r["device_ip"],r.get("device","")) if r["device_ip"] else None
        r["hostname"]=(_h["hostname"] if _h else r.get("device",""))
        r["device_label"]=(_h["label"] if _h else r.get("device",""))
    total_mb=sum(float(r.get("size_mb") or 0) for r in rows)
    reclaim=sum(float(r.get("size_mb") or 0) for r in rows
                if r["suggestion_score"]>=50 and r["status"] in ("review","remove_confirmed"))
    summary={"apps":len(rows),"total_mb":round(total_mb,1),
             "likely_unused":sum(1 for r in rows if r["suggestion_score"]>=50),
             "reclaimable_mb":round(reclaim,1),
             "plain":(f"{len(rows)} app(s), {total_mb:,.0f} MB total. "
                      f"{sum(1 for r in rows if r['suggestion_score']>=50)} likely unused/rubbish; "
                      f"about {reclaim:,.0f} MB could be freed if you confirm removal. "
                      "KirraWatch never auto-uninstalls — you decide each app.")}
    return {"ok":True,"apps":rows,"summary":summary}

# --- grouped searchable filter dropdowns (Rasel 28 Dec 2026) ---
# Options are built automatically from live data (events, apps, agent
# actions, cases, patch jobs) — no manual list to maintain. The portal
# renders searchable comboboxes (datalist + grouped panel) with counts,
# an All option, recent/favourite (browser-local) and free-text fallback.
_OS_LABEL={"windows":"Windows","linux":"Linux","macos":"macOS","android":"Android","ios":"iOS","other":"Other / unknown"}
def _filter_ts_age_days(ts):
    try:
        dt=datetime.fromisoformat(str(ts).replace("Z","+00:00"))
        if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone.utc)
        return max(0.0,(datetime.now(timezone.utc)-dt).total_seconds()/86400)
    except Exception: return None
def _grouped(rows):
    groups={}
    for r in rows: groups.setdefault(r.pop("group","Other"),[]).append(r)
    return [{"group":g,"options":groups[g]} for g in sorted(groups)]
def filter_options(store):
    devices={}
    def dev(name,os_kind="",ip="",count=0,last="",source=""):
        name=str(name or "").strip()
        if not name: return
        d=devices.setdefault(name.casefold(),{"value":name,"os":"","ip":"","count":0,"last":"","sources":{}})
        if os_kind and _os_norm(os_kind)!="other": d["os"]=_os_norm(os_kind)
        elif os_kind and not d["os"]: d["os"]=_os_norm(os_kind)
        if ip and not d["ip"]: d["ip"]=str(ip)
        d["count"]+=int(count or 0)
        if str(last or "")>d["last"]: d["last"]=str(last)
        if source: d["sources"][source]=d["sources"].get(source,0)+int(count or 0)
    for r in store.query("SELECT device,os,src_ip,COUNT(*) c,MAX(ts) last FROM events WHERE device!='' GROUP BY device,os,src_ip"):
        dev(r["device"],r.get("os"),r.get("src_ip"),r["c"],r["last"],"events")
    for r in store.query("SELECT device,os,COUNT(*) c,MAX(last_seen) last FROM installed_apps GROUP BY device,os"):
        dev(r["device"],r.get("os"),"",r["c"],r["last"],"apps")
    for r in store.query("SELECT device,device_ip,COUNT(*) c,MAX(ts) last FROM agent_actions WHERE device!='' GROUP BY device,device_ip"):
        dev(r["device"],"",r.get("device_ip"),r["c"],r["last"],"agent_actions")
    for r in store.query("SELECT device,device_ip,COUNT(*) c,MAX(created) last FROM cases WHERE device!='' GROUP BY device,device_ip"):
        dev(r["device"],"",r.get("device_ip"),r["c"],r["last"],"cases")
    dev_rows=[]
    for d in devices.values():
        age=_filter_ts_age_days(d["last"])
        status="reporting" if age is not None and age<=1 else "recent" if age is not None and age<=7 else "stale" if age is not None else "seen"
        os_label=_OS_LABEL.get(d["os"] or "other","Other / unknown")
        dev_rows.append({"group":f"{os_label} · {status}","value":d["value"],
          "label":d["value"]+(f" ({d['ip']})" if d["ip"] else ""),"count":d["count"],
          "os":d["os"] or "other","ip":d["ip"],"status":status,"last_seen":d["last"],"sources":d["sources"]})
    dev_rows.sort(key=lambda x:(x["group"],-x["count"],x["value"].casefold()))
    cat_group=lambda c: ("Security" if c in ("authentication","malware","intrusion","vulnerability","file-integrity","policy","threat","recon") else
        "Network" if c in ("network","firewall","dns","dhcp","vpn","flow","device") else
        "Apps & patching" if c in ("patch","application","apps","inventory","endpoint") else "System")
    categories=[{"group":cat_group(r["category"]),"value":r["category"],"label":r["category"],"count":r["c"]}
        for r in store.query("SELECT category,COUNT(*) c FROM events WHERE vendor='os-log' AND category!='' GROUP BY category ORDER BY c DESC")]
    if not categories:
        categories=[{"group":cat_group(c),"value":c,"label":c,"count":0} for c in
                    ("authentication","system","service","patch","malware","network")]
    users=[{"group":"Users seen in OS Logs","value":r["user_name"],"label":r["user_name"],"count":r["c"]}
        for r in store.query("SELECT user_name,COUNT(*) c FROM events WHERE vendor='os-log' AND user_name!='' GROUP BY user_name ORDER BY c DESC LIMIT 100")]
    event_codes=[{"group":f"{_OS_LABEL.get(r['os'] or 'other','Other')} · {r['os_channel'] or 'channel'}",
                  "value":str(r["event_code"]),"label":f"Event {r['event_code']} · {r['os_channel'] or ''}","count":r["c"]}
        for r in store.query("SELECT os,os_channel,event_code,COUNT(*) c FROM events WHERE vendor='os-log' AND event_code!='' GROUP BY os,os_channel,event_code ORDER BY c DESC LIMIT 100")]
    channels=[{"group":_OS_LABEL.get(r["os"] or "other","Other"),"value":r["os_channel"],"label":r["os_channel"],"count":r["c"]}
        for r in store.query("SELECT os,os_channel,COUNT(*) c FROM events WHERE vendor='os-log' AND os_channel!='' GROUP BY os,os_channel ORDER BY c DESC LIMIT 100")]
    os_counts={r["os"] or "other":r["c"] for r in store.query(
        "SELECT os,COUNT(*) c FROM events WHERE vendor='os-log' GROUP BY os")}
    os_opts=[{"group":"Live capture" if k in ("windows","linux","macos") else "Import / other",
              "value":k,"label":_OS_LABEL[k],"count":os_counts.get(k,0)}
             for k in ("windows","linux","macos","android","ios","other")]
    status_counts={r["status"]:r["c"] for r in store.query("SELECT status,COUNT(*) c FROM installed_apps GROUP BY status")}
    app_statuses=[{"group":"Needs decision" if k=="review" else "Decided","value":k,
                   "label":k.replace("_"," ").title(),"count":status_counts.get(k,0)}
                  for k in ("review","keep","ignore","review_later","remove_confirmed")]
    score_bands=[]
    for lo,lab in ((0,"All scores"),(25,"Check if still needed (25+)"),(50,"Likely unused/rubbish (50+)"),(75,"Strong suggestion (75+)")):
        c=store.query("SELECT COUNT(*) c FROM installed_apps WHERE suggestion_score>=?",(lo,))[0]["c"]
        score_bands.append({"group":"Suggestion score","value":str(lo),"label":lab,"count":c})
    app_names=[{"group":"Apps seen","value":r["name"],"label":r["name"],"count":r["c"]}
        for r in store.query("SELECT name,COUNT(*) c FROM installed_apps GROUP BY name ORDER BY c DESC,name LIMIT 200")]
    publishers=[{"group":"Publishers seen","value":r["publisher"],"label":r["publisher"],"count":r["c"]}
        for r in store.query("SELECT publisher,COUNT(*) c FROM installed_apps WHERE publisher!='' GROUP BY publisher ORDER BY c DESC LIMIT 100")]
    act_group=lambda a: ("Patching" if a.startswith("patch") else "Consent" if a.startswith("consent") else
        "Reboot" if a.startswith("reboot") else "Cases & alerts" if a.startswith(("case","alert")) else
        "Apps" if a.startswith("apps") else "Notifications & ticketing" if a.startswith(("notification","ticketing","weekly")) else
        "Log forwarding" if a.startswith("forward") else "Other agent work")
    aa_actions=[{"group":act_group(r["action"]),"value":r["action"],"label":r["action"].replace("_"," "),"count":r["c"]}
        for r in store.query("SELECT action,COUNT(*) c FROM agent_actions GROUP BY action ORDER BY c DESC")]
    for a in ("patch","consent_granted","consent_revoked","reboot","reboot_snoozed","case_closed","key_revoked"):
        if a not in {x["value"] for x in aa_actions}:
            aa_actions.append({"group":act_group(a),"value":a,"label":a.replace("_"," "),"count":0})
    st_group=lambda x: ("Done" if x.startswith("completed") else "Waiting" if x in ("pending","snoozed") else "Problem")
    aa_statuses=[{"group":st_group(r["status"]),"value":r["status"],"label":r["status"].replace("_"," "),"count":r["c"]}
        for r in store.query("SELECT status,COUNT(*) c FROM agent_actions GROUP BY status ORDER BY c DESC")]
    for x in ("completed","completed_reboot_pending","completed_unverified","pending","blocked","failed"):
        if x not in {y["value"] for y in aa_statuses}:
            aa_statuses.append({"group":st_group(x),"value":x,"label":x.replace("_"," "),"count":0})
    plat_counts={}
    for d in dev_rows:
        k=d["os"] if d["os"] in ("windows","linux") else "linux"
        plat_counts[k]=plat_counts.get(k,0)+1
    platforms=[{"group":"Patch platform","value":"linux","label":"Linux (apt)","count":plat_counts.get("linux",0)},
               {"group":"Patch platform","value":"windows","label":"Windows (Update + winget)","count":plat_counts.get("windows",0)}]
    scope_counts={r["scope"]:r["c"] for r in store.query("SELECT scope,COUNT(*) c FROM patch_jobs GROUP BY scope")}
    scopes=[{"group":"Operating system" if k in ("security","all") else "Applications","value":k,
             "label":{"security":"Security updates","all":"All updates","apps":"App updates (winget, Windows)"}[k],
             "count":scope_counts.get(k,0)} for k in ("security","all","apps")]
    total_devices=len(dev_rows)
    return {"ok":True,"generated":"live data — no manual list to maintain",
      "plain":"Type to search, pick from grouped suggestions with counts, choose All to clear, star a favourite, or type free text if it is not listed yet.",
      "devices":_grouped(dev_rows),"device_total":total_devices,
      "os":_grouped(os_opts),"os_categories":_grouped(categories),
      "os_users":_grouped(users),"os_event_codes":_grouped(event_codes),"os_channels":_grouped(channels),
      "apps_statuses":_grouped(app_statuses),"apps_scores":_grouped(score_bands),
      "apps_names":_grouped(app_names),"apps_publishers":_grouped(publishers),
      "agent_actions":_grouped(aa_actions),"agent_statuses":_grouped(aa_statuses),
      "patch_platforms":_grouped(platforms),"patch_scopes":_grouped(scopes)}

def app_status_action(store, app_id, status, actor="", note=""):
    if status not in APP_STATUSES:
        return {"ok":False,"error":"status must be one of: "+", ".join(APP_STATUSES)}
    rows=store.query("SELECT * FROM installed_apps WHERE id=?",(int(app_id or 0),))
    if not rows: return {"ok":False,"error":"app not found"}
    r=rows[0]; now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store.lock:
        store.db.execute("UPDATE installed_apps SET status=?,status_by=?,status_at=? WHERE id=?",
                         (status,str(actor or ""),now,r["id"])); store.db.commit()
    plain={"keep":"kept — suggestion dismissed by user","ignore":"ignored — will not be suggested again for this device",
           "review_later":"marked review later","review":"back to review",
           "remove_confirmed":"removal confirmed by user — uninstall it in the OS (KirraWatch does not auto-uninstall), then re-run inventory"}[status]
    audit(store,actor,"apps.status",f"device={r['device']} app={r['name']} status={status} {note}"[:500])
    log_agent_action(store,r["device"],"apps_status","completed",
        f"App decision on {r['device']}: {r['name']} — {plain}.",actor=actor,sample=False,
        detail={"app_id":r["id"],"app":r["name"],"version":r["version"],"status":status,
                "score":r["suggestion_score"],"note":str(note or "")[:300]})
    return {"ok":True,"id":r["id"],"status":status,
            "message":f"{r['name']} on {r['device']}: {plain}."}


# --- Apps row Action menu: Check update / Update / Uninstall (winget) ---
# Rasel 28 Dec 2026. Check is read-only. Update/Uninstall run ONLY with
# explicit consent (once, or always app updates for Update; Uninstall is
# always one-time) + Confirm-it's-you step-up (checked by caller), as a
# signed allowlisted agent job — no arbitrary shell/PowerShell from the
# portal. SAMPLE mock executor like patching: nothing is really updated
# or uninstalled until the real executor is enabled on a named test
# device. Every action: Case + Agent Actions + audit, plain English.
WINGET_ID_MAP = {
 "google chrome":"Google.Chrome","microsoft edge":"Microsoft.Edge",
 "mozilla firefox":"Mozilla.Firefox","firefox":"Mozilla.Firefox",
 "visual studio code":"Microsoft.VisualStudioCode","sharex":"ShareX.ShareX",
 "openshot video editor":"OpenShot.OpenShot","openshot":"OpenShot.OpenShot",
 "vlc media player":"VideoLAN.VLC","vlc":"VideoLAN.VLC","7-zip":"7zip.7zip",
 "notepad++":"Notepad++.Notepad++","zoom":"Zoom.Zoom","zoom workplace":"Zoom.Zoom",
 "obs studio":"OBSProject.OBSStudio","git":"Git.Git",
 "capture one":"CaptureOne.CaptureOne","terabox":"Flextech.TeraBox",
 "microsoft teams":"Microsoft.Teams","teams":"Microsoft.Teams",
 "adobe acrobat reader":"Adobe.Acrobat.Reader.64-bit","acrobat reader":"Adobe.Acrobat.Reader.64-bit",
 "winrar":"RARLab.WinRAR","putty":"PuTTY.PuTTY","winscp":"WinSCP.WinSCP",
 "filezilla":"FileZilla.FileZilla","libreoffice":"TheDocumentFoundation.LibreOffice",
 "microsoft onedrive":"Microsoft.OneDrive","onedrive":"Microsoft.OneDrive",
 "brave":"Brave.Brave","opera":"Opera.Opera","thunderbird":"Mozilla.Thunderbird",
 "mozilla thunderbird":"Mozilla.Thunderbird","spotify":"Spotify.Spotify",
 "discord":"Discord.Discord","telegram":"Telegram.TelegramDesktop",
 "telegram desktop":"Telegram.TelegramDesktop","signal":"OpenWhisperSystems.Signal",
 "slack":"SlackTechnologies.Slack","dropbox":"Dropbox.Dropbox",
 "google drive":"Google.GoogleDrive","python":"Python.Python.3.12",
 "node.js":"OpenJS.NodeJS.LTS","docker desktop":"Docker.DockerDesktop",
 "handbrake":"HandBrake.HandBrake","audacity":"Audacity.Audacity",
 "gimp":"GIMP.GIMP","inkscape":"Inkscape.Inkscape","blender":"BlenderFoundation.Blender",
 "steam":"Valve.Steam","epic games launcher":"EpicGames.EpicGamesLauncher",
 "wireshark":"WiresharkFoundation.Wireshark","rufus":"Rufus.Rufus",
 "balenaetcher":"Balena.Etcher","tailscale":"Tailscale.Tailscale",
 "wireguard":"WireGuard.WireGuard","openvpn":"OpenVPNTechnologies.OpenVPN",
 "virtualbox":"Oracle.VirtualBox","oracle vm virtualbox":"Oracle.VirtualBox",
 "itunes":"Apple.iTunes","adobe creative cloud":"Adobe.CreativeCloud",
 "lightroom":"Adobe.Lightroom","adobe lightroom":"Adobe.Lightroom",
 "photoshop":"Adobe.Photoshop","adobe photoshop":"Adobe.Photoshop",
 "davinci resolve":"BlackmagicDesign.DaVinciResolve",
 "microsoft visual c++ 2015-2022 redistributable":"Microsoft.VCRedist.2015+.x64",
 "microsoft visual c++ redistributable":"Microsoft.VCRedist.2015+.x64",
 "microsoft .net runtime":"Microsoft.DotNet.Runtime.8",
 "microsoft windows desktop runtime":"Microsoft.DotNet.DesktopRuntime.8",
 "microsoft asp.net core runtime":"Microsoft.DotNet.AspNetCore.8",
}
WINGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*(\.[A-Za-z0-9][A-Za-z0-9+._-]*)+$")
# SAMPLE latest-version catalogue for the mock check only (labelled).
WINGET_SAMPLE_LATEST = {"Google.Chrome":"131.0.6778.86","Microsoft.VisualStudioCode":"1.96.2",
 "ShareX.ShareX":"17.0.0","OpenShot.OpenShot":"3.3.0","Mozilla.Firefox":"133.0"}
APP_ACTION_KINDS = {"check":"winget_check_update","update":"winget_app_update",
                    "uninstall":"winget_app_uninstall",
                    "startup_toggle":"app_startup_toggle",
                    "open_location":"app_open_location",
                    "investigate":None,"create_case":None}
# Device-changing / device-touching kinds: one-time consent + step-up.
APP_STEPUP_KINDS = ("update","uninstall","startup_toggle","open_location")
def _norm_app_name(name):
    """Normalise a registry DisplayName for winget mapping: drop ™/®,
    (x64)/(64-bit) arch tags, trailing version numbers and punctuation."""
    n=str(name or "").strip().casefold()
    n=n.replace("™","").replace("®","").replace("©","")
    n=re.sub(r"\((x64|x86|arm64|64-bit|32-bit|64 bit|32 bit)\)","",n)
    n=re.sub(r"\b(x64|x86|arm64|64-bit|32-bit)\b","",n)
    n=re.sub(r"\s+-\s+\d+(\.\d+)*.*$","",n)          # "Runtime - 7.0.2"
    n=re.sub(r"\s+v?\d+(\.\d+)+.*$","",n)             # "ShareX 16.1.0"
    n=re.sub(r"\s+\d{4}\b.*$","",n)                    # "Capture One 23" handled below too
    n=re.sub(r"[^a-z0-9+#. -]+"," ",n)
    return re.sub(r"\s+"," ",n).strip()
def winget_id_for(app):
    wid=str((app or {}).get("winget_id") or "").strip()
    if WINGET_ID_RE.match(wid): return wid
    raw=str((app or {}).get("name") or "")
    arch="x86" if re.search(r"\b(x86|32-bit)\b",raw,re.I) else "x64"
    if "visual c++" in raw.casefold() and "redistributable" in raw.casefold():
        return f"Microsoft.VCRedist.2015+.{arch}"
    name=_norm_app_name(raw)
    if name in WINGET_ID_MAP: return WINGET_ID_MAP[name]
    # longest prefix match wins ("microsoft teams" before "teams")
    for k in sorted(WINGET_ID_MAP,key=len,reverse=True):
        if name==k or name.startswith(k+" "): return WINGET_ID_MAP[k]
    return ""
def _app_case(store, app, actor, kind):
    label=agent_label(store,app["device"],"")
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows=store.query("SELECT * FROM cases WHERE status NOT IN ('closed','resolved') "
      "AND lower(device)=lower(?) AND category='apps' AND title LIKE ? ORDER BY id DESC LIMIT 1",
      (app["device"],"%"+app["name"][:60]+"%"))
    checklist=[{"text":t,"done":False} for t in (
      "Investigate: score reasons, publisher/version, related Events + OS Logs checked",
      "Decide Keep / Ignore / Review later / Update / Uninstall / startup off",
      "Consent + Confirm-it's-you recorded for any device action",
      "Signed allowlisted agent job verified (no arbitrary shell)",
      "Result reported in plain English + Agent Actions",
      "Re-check inventory/version/startup verified before closing",
      "Close only when verified; reopen if it returns")]
    if rows:
        cid=rows[0]["id"]
        with store.lock:
            store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
              (cid,now,label,"apps",f"App {kind} linked to this open case for {app['name']} on {label} — no duplicate."))
            store.db.commit()
        return cid, False, label
    with store.lock:
        cur=store.db.execute(
          "INSERT INTO cases(created,updated,title,severity,status,assignee,notes,event_ref,due,evidence,source,device,device_ip,category,event_fingerprint,checklist)"
          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (now,now,f"App {kind}: {app['name']} — {label}","medium","open",actor,
           "Mitigation: Investigate first (score reasons, related Events/OS Logs); Keep/Ignore/Review, "
           "or check winget update; update/uninstall/startup/open-location only with consent + "
           "Confirm-it's-you, signed allowlisted job; verify inventory after; close only when verified.",
           f"apps:{app['device'].casefold()}:{app['id']}","",
           f"App: {app['name']} {app.get('version','')}\nDevice: {label}\nWinget: {winget_id_for(app) or 'unknown'}",
           label,app["device"],"","apps",f"apps:{app['device'].casefold()}:{app['id']}",
           json.dumps(checklist)))
        cid=cur.lastrowid
        store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
          (cid,now,label,"created",f"App case auto-created for {app['name']} on {label}. Auto-closes only when verified."))
        store.db.commit()
    return cid, True, label
def app_investigate(store, app):
    """Plain-English app investigation: score reasons, duplicates, related
    Events/OS Logs on the device, update state, next steps. Read-only."""
    label=agent_label(store,app["device"],"")
    try: raw=json.loads(app.get("raw") or "{}")
    except Exception: raw={}
    try: reasons=json.loads(app.get("reasons") or "[]")
    except Exception: reasons=[]
    wid=winget_id_for({**app,**raw})
    like="%"+str(app["name"])[:80]+"%"
    ev=store.query("SELECT COUNT(*) c,MAX(ts) last FROM events WHERE lower(device)=lower(?) "
                   "AND (message LIKE ? OR raw LIKE ? OR explanation LIKE ?)",
                   (app["device"],like,like,like))[0]
    osl=store.query("SELECT COUNT(*) c,MAX(ts) last FROM events WHERE vendor='os-log' "
                    "AND lower(device)=lower(?) AND (message LIKE ? OR raw LIKE ? OR explanation LIKE ?)",
                    (app["device"],like,like,like))[0]
    dups=store.query("SELECT device,version,status FROM installed_apps WHERE lower(name)=lower(?) "
                     "AND id!=? ORDER BY device,version LIMIT 50",(app["name"],app["id"]))
    score=int(app.get("suggestion_score") or 0)
    verdict=("Likely unused/rubbish — review for removal" if score>=50 else
             "Check if still needed" if score>=25 else "Looks in use / low concern")
    steps=[]
    if raw.get("update_available"):
        steps.append(f"Update available ({app.get('version','?')} -> {raw.get('latest_version','?')}): Action > Update with consent + Confirm-it's-you.")
    elif wid:
        steps.append("Action > Check update (winget, read-only) to see if a newer version exists.")
    else:
        steps.append("No known winget id: update/uninstall in Windows Settings > Apps; KirraWatch will not guess commands.")
    if app.get("startup"):
        steps.append("Starts at logon: Action > Turn startup off (consent + Confirm-it's-you, sample) if it slows sign-in.")
    steps.append("Decide Keep / Ignore / Review later, or Create Case to track removal before imaging.")
    if ev["c"] or osl["c"]:
        steps.append("Related activity found: Action > Search Events / Search OS Logs for the timeline.")
    plain=(f"{app['name']} {app.get('version') or '(version unknown)'} on {label} "
           f"({app.get('os') or 'unknown OS'}), publisher {app.get('publisher') or 'unknown'}, "
           f"{float(app.get('size_mb') or 0):,.0f} MB, installed {app.get('install_date') or 'unknown'}, "
           f"last used {app.get('last_used') or 'unknown'}, "
           f"{'starts at logon' if app.get('startup') else 'does not start at logon'}, "
           f"decision: {app.get('status','review')}. Score {score}/100 — {verdict}. "
           +(("Reasons: "+"; ".join(reasons)+". ") if reasons else "No suggestion reasons. ")
           +f"Related on this device: {ev['c']} event(s), {osl['c']} OS Log event(s) mentioning it. "
           +f"Same app elsewhere/other versions: {len(dups)}. "
           +(f"Install location: {raw.get('install_location')}. " if raw.get("install_location") else
             "Install location not reported yet (agent update + inventory refresh fills it). ")
           +(f"Winget: {wid}." if wid else "Winget: no known id."))
    copy_text=(plain+"\nNext steps:\n"+"\n".join("- "+s for s in steps)
               +f"\nDevice: {app['device']}  App id: {app['id']}  Agent: {label}")
    return {"ok":True,"kind":"investigate","agent_label":label,"winget_id":wid,
            "score":score,"verdict":verdict,"reasons":reasons,
            "related_events":ev["c"],"related_events_last":ev["last"] or "",
            "related_os_logs":osl["c"],"related_os_logs_last":osl["last"] or "",
            "duplicates":dups,"next_steps":steps,
            "install_location":raw.get("install_location",""),
            "startup":bool(app.get("startup")),"status":app.get("status","review"),
            "message":plain,"copy_text":copy_text}
def record_agent_status(store, device, os_kind="", version="", interval_minutes=5):
    device=str(device or "").strip()[:160]
    if not device: return
    try: iv=max(1,min(1440,int(interval_minutes or 5)))
    except Exception: iv=5
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store.lock:
        store.db.execute(
          "INSERT INTO agent_status(device_key,device,os,version,interval_minutes,last_seen)"
          " VALUES(?,?,?,?,?,?) ON CONFLICT(device_key) DO UPDATE SET device=excluded.device,"
          "os=excluded.os,version=excluded.version,interval_minutes=excluded.interval_minutes,"
          "last_seen=excluded.last_seen",
          (device.casefold(),device,_os_norm(os_kind or "other"),str(version or "")[:40],iv,now))
        store.db.commit()
def agent_status_list(store):
    rows=store.query("SELECT * FROM agent_status ORDER BY device")
    _dev_ips={}
    try:
        for _r in store.query("SELECT device,src_ip,MAX(id) mid FROM events WHERE device!='' AND src_ip!='' GROUP BY device,src_ip ORDER BY mid DESC"):
            _dev_ips.setdefault(str(_r["device"]).casefold(),_r["src_ip"])
    except Exception: pass
    for r in rows:
        r.pop("device_key",None)
        r["device_ip"]=_dev_ips.get(str(r.get("device","")).casefold(),"")
        _h=host_identity(store,r["device_ip"],r.get("device","")) if r["device_ip"] else None
        r["hostname"]=(_h["hostname"] if _h else r.get("device",""))
        r["label"]=(_h["label"] if _h else r.get("device",""))
        r["agent_label"]=agent_label(store,r.get("device",""),r["device_ip"])
        r["plain"]=(f"{r['agent_label']}: checks in every "
                    f"{r['interval_minutes']} min, last seen {r['last_seen'] or 'unknown'}"
                    +(f", agent {r['version']}" if r.get("version") else "")+".")
    return {"ok":True,"agents":rows,
            "plain":"Agent check-in interval per machine. Rescan requests are picked up on the next check-in."}
def request_rescan(store, device, actor, kind="both"):
    device=str(device or "").strip()[:160]; kind=str(kind or "both").lower()
    if kind not in ("apps","oslogs","both"):
        return {"ok":False,"error":"kind must be apps, oslogs or both"}
    if not device:
        return {"ok":False,"error":"Pick a machine first (device dropdown), then Rescan machine."}
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    label=agent_label(store,device,"")
    with store.lock:
        pend=store.db.execute("SELECT id FROM agent_commands WHERE device_key=? AND kind=? "
                              "AND status IN ('pending','sent') ORDER BY id LIMIT 1",
                              (device.casefold(),kind)).fetchone()
        if pend:
            cid=pend[0]; created=False
        else:
            cur=store.db.execute("INSERT INTO agent_commands(device_key,device,kind,status,created,requested_by)"
                                 " VALUES(?,?,?,'pending',?,?)",(device.casefold(),device,kind,now,actor))
            cid=cur.lastrowid; created=True
        store.db.commit()
    st=store.query("SELECT interval_minutes,last_seen FROM agent_status WHERE device_key=?",
                   (device.casefold(),))
    iv=st[0]["interval_minutes"] if st else 5
    plain=(f"Rescan requested for {label} ({kind}) — the agent picks it up on its next "
           f"check-in (every {iv} min) and sends fresh "
           +("apps inventory + OS logs" if kind=="both" else
             "apps inventory" if kind=="apps" else "OS logs")
           +". Refresh this tab after that; result lands in Agent Actions.")
    audit(store,actor,"agent.rescan.request",f"device={device} kind={kind} command={cid}")
    log_agent_action(store,device,"agent_rescan","pending" if created else "completed",
        plain,actor=actor,sample=False,
        detail={"agent_label":label,"command_id":cid,"kind":kind,"interval_minutes":iv,"plain":plain})
    return {"ok":True,"command_id":cid,"created":created,"device":device,
            "agent_label":label,"kind":kind,"interval_minutes":iv,"message":plain,"plain":plain}
def pending_agent_commands(store, device):
    device=str(device or "").strip()
    if not device: return []
    # Requeue a command stuck in 'sent' >2h (agent died mid-patch; winget
    # upgrade/schedule re-run is idempotent) so it is never lost silently.
    try:
        cutoff=(datetime.now(timezone.utc)-timedelta(hours=2)).isoformat(timespec="seconds")
        with store.lock:
            store.db.execute("UPDATE agent_commands SET status='pending' WHERE device_key=? "
                             "AND status='sent' AND sent_at!='' AND sent_at<?",(device.casefold(),cutoff))
            store.db.commit()
    except Exception: pass
    rows=store.query("SELECT id,kind,created,payload,requested_by FROM agent_commands WHERE device_key=? "
                     "AND status='pending' ORDER BY id",(device.casefold(),))
    if rows:
        now=datetime.now(timezone.utc).isoformat(timespec="seconds")
        with store.lock:
            store.db.execute("UPDATE agent_commands SET status='sent',sent_at=?,attempts=COALESCE(attempts,0)+1 "
                             "WHERE device_key=? AND status='pending'",(now,device.casefold()))
            store.db.commit()
    for r in rows:
        try: r["payload"]=json.loads(r.get("payload") or "{}")
        except Exception: r["payload"]={}
        if r.get("kind")=="postinstall" and isinstance(r["payload"],dict):
            r["policy"]=r["payload"].get("policy",{}); r["script"]=r["payload"].get("script","")
    return rows
def complete_agent_command(store, command_id, device, result=None):
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    _ok=bool((result or {}).get("ok",True)) if isinstance(result,dict) else True
    with store.lock:
        cur=store.db.execute("UPDATE agent_commands SET status=?,completed=? "
                             "WHERE id=? AND device_key=? AND status IN ('pending','sent')",
                             ("done" if _ok else "failed",now,int(command_id or 0),
                             str(device or "").casefold()))
        store.db.commit()
    if cur.rowcount and isinstance(result,dict) and result:
        ok=bool(result.get("ok",True))
        rows=store.query("SELECT payload,requested_by FROM agent_commands WHERE id=?",(int(command_id or 0),))
        try: payload=json.loads(rows[0].get("payload") or "{}") if rows else {}
        except Exception: payload={}
        is_patch=(payload.get("policy") or {}).get("scope")=="patch"
        action="patch_machine" if is_patch else "postinstall"
        label="Patch machine" if is_patch else "Post-Install"
        log_agent_action(store,device,action,"completed" if ok else "failed",
            label+" finished: "+str(result.get("plain") or result.get("summary") or ("done" if ok else "failed"))[:220],
            actor=str((rows[0].get("requested_by") if rows else "") or result.get("actor") or "agent"),sample=False,
            detail={"command_id":int(command_id or 0),"result":result,
                    "who_sent":(rows[0].get("requested_by") if rows else "") or result.get("actor",""),
                    "apps":result.get("apps") or [a.get("name") or a.get("id") for a in ((payload.get("policy") or {}).get("patch_pick") or [])],
                    "reboot_needed":bool(result.get("reboot_needed")),
                    "technical":str(result.get("technical") or "")[-2000:],
                    "policy_summary":(payload.get("policy") or {}).get("summary","")})
        audit(store,str((rows[0].get("requested_by") if rows else "") or result.get("actor") or "agent"),action+".result",
              f"device={device} command={int(command_id or 0)} ok={ok} reboot_needed={bool(result.get('reboot_needed'))} apps={result.get('apps') or []}")
    return {"ok":bool(cur.rowcount),"command_id":int(command_id or 0)}

# --- Post-Install tab (Rasel 31 Dec 2026): same policy as KirraRescue
# portable Post-Install, pushed to the KirraWatch agent. Agent runs the
# generated script (restore point first), reports progress/log back via
# command-done; every push/result lands in Agent Actions + audit.
def _postinstall_module():
    import postinstall as _pi
    return _pi
def postinstall_catalogue(store):
    _pi=_postinstall_module(); cat=_pi.catalogue()
    cat["guide"]=["Pick a machine (agent must be reporting), tick what to apply, Preview, then Push to agent.",
      "Three separate segments in the left submenu: Install, Patch, Remove — each applies only that segment. Debloat / Customise / KirraSecure are not in the KirraWatch server portal (they stay in KirraRescue / KirraDeploy / agent-local Post-Install).",
      "Restore point first (ticked default). Protected/system apps are refused. Agent picks the job up on next check-in and reports progress + log to Agent Actions.",
      "Admin only + Confirm-it's-you step-up to push. Nothing runs until you push."]
    cat["devices"]=agent_status_list(store).get("agents",[])
    apps=store.query("SELECT device,name,publisher,version,raw FROM installed_apps ORDER BY device,name LIMIT 1000")
    out=[]
    for a in apps:
        try: raw=json.loads(a.get("raw") or "{}")
        except Exception: raw={}
        wid=winget_id_for({**a,**raw})
        out.append({"device":a["device"],"name":a["name"],"id":wid or a["name"],
          "publisher":a.get("publisher",""),"version":a.get("version",""),
          "protected":_pi.is_protected(a["name"],wid or ""),
          "category":_pi.categorise(a["name"])})
    # dedupe same app per device (registry/Appx/winget duplicates merged)
    seen=set(); ded=[]
    for a in out:
        k=(a["device"],_pi._norm_name(a["name"]))
        if k in seen: continue
        seen.add(k); ded.append(a)
    cat["installed_apps"]=ded
    cat["recent"]=agent_actions_list(store,action="postinstall",limit=20)
    cat["recent_patch"]=agent_actions_list(store,action="patch_machine",limit=20)
    return cat
def postinstall_preview(form):
    _pi=_postinstall_module()
    form=dict(form or {}); form["source"]="kirrawatch-policy"
    policy=_pi.build_policy(form)
    return {"ok":True,"policy":policy,"summary":policy.get("summary",""),
            "steps":policy.get("steps",[]),"refused_protected":policy.get("refused_protected",[]),
            "script_lines":len(_pi.script(policy).splitlines())}
def queue_postinstall(store, device, form, actor):
    device=str(device or "").strip()[:160]
    if not device:
        return {"ok":False,"error":"Pick a machine first (device dropdown), then Push to agent."}
    _pi=_postinstall_module()
    form=dict(form or {}); form["source"]="kirrawatch-policy"
    policy=_pi.build_policy(form)
    payload={"kind":"kirra-postinstall","policy":policy,"script":_pi.script(policy)}
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    label=agent_label(store,device,"")
    with store.lock:
        cur=store.db.execute("INSERT INTO agent_commands(device_key,device,kind,status,created,requested_by,payload)"
                             " VALUES(?,?,'postinstall','pending',?,?,?)",
                             (device.casefold(),device,now,actor,json.dumps(payload)))
        cid=cur.lastrowid; store.db.commit()
    st=store.query("SELECT interval_minutes FROM agent_status WHERE device_key=?",(device.casefold(),))
    iv=st[0]["interval_minutes"] if st else 5
    plain=(f"Post-Install pushed to {label}: {policy.get('summary','')} — agent picks it up on its next "
           f"check-in (every {iv} min), creates a restore point first, runs it and reports progress/log to Agent Actions.")
    audit(store,actor,"postinstall.push",f"device={device} command={cid} steps={len(policy.get('steps',[]))}")
    log_agent_action(store,device,"postinstall","pending",plain,actor=actor,sample=False,
        detail={"agent_label":label,"command_id":cid,"policy_summary":policy.get("summary",""),
                "steps":policy.get("steps",[]),"refused_protected":policy.get("refused_protected",[]),"plain":plain})
    return {"ok":True,"command_id":cid,"device":device,"agent_label":label,
            "interval_minutes":iv,"summary":policy.get("summary",""),
            "refused_protected":policy.get("refused_protected",[]),
            "message":plain,"plain":plain}

def _patch_machine_form(form):
    """Normalise dedicated Patch-machine form; selected OR all + schedule."""
    form=dict(form or {}); mode=str(form.get("mode") or "").lower()
    pick=[]
    for a in form.get("patch_pick") or form.get("selected") or []:
        if isinstance(a,dict) and a.get("id"):
            pick.append({"id":str(a["id"])[:160],"name":str(a.get("name") or a["id"])[:160]})
        elif isinstance(a,str) and a:
            pick.append({"id":a[:160],"name":a[:160]})
    if mode not in ("selected","all"):
        mode="selected" if pick else "all"
    sched=dict(form.get("patch_schedule") or form.get("schedule") or {})
    return {"scope":"patch","restore_point":bool(form.get("restore_point",True)),
      "patch_apps":mode=="all","patch_pick":pick if mode=="selected" else [],
      "patch_schedule":{"enabled":bool(sched.get("enabled")),
        "frequency":sched.get("frequency") if sched.get("frequency") in ("daily","weekly") else "weekly",
        "day":sched.get("day") if sched.get("day") in ("Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday") else "Sunday",
        "time":sched.get("time") if re.match(r"^([01]\d|2[0-3]):[0-5]\d$",str(sched.get("time") or "")) else "03:00"},
      "source":"kirrawatch-policy"},mode
def patch_machine_preview(form):
    _pi=_postinstall_module(); norm,mode=_patch_machine_form(form)
    invalid=[a["id"] for a in norm["patch_pick"] if not _pi._valid_winget_id(a["id"])]
    if mode=="selected" and not norm["patch_pick"] and not norm["patch_schedule"]["enabled"]:
        return {"ok":False,"error":"Pick at least one app to patch, choose Patch ALL, or enable a schedule."}
    if invalid:
        return {"ok":False,"error":"Invalid winget id(s): "+", ".join(invalid[:8])}
    policy=_pi.build_policy(norm)
    return {"ok":True,"mode":mode,"policy":policy,"summary":policy.get("summary",""),
      "steps":policy.get("steps",[]),"selected":norm["patch_pick"],
      "schedule":norm["patch_schedule"],"script_lines":len(_pi.script(policy).splitlines())}
def queue_patch_machine(store,device,form,actor):
    prev=patch_machine_preview(form)
    if not prev.get("ok"): return prev
    norm,mode=_patch_machine_form(form)
    r=queue_postinstall(store,device,norm,actor)
    if not r.get("ok"): return r
    plain=(f"Patch command sent to {r.get('agent_label') or device}: "
      +("patch ALL apps" if mode=="all" else f"patch {len(norm['patch_pick'])} selected app(s)")
      +(f"; schedule {norm['patch_schedule']['frequency']} {norm['patch_schedule']['day']} {norm['patch_schedule']['time']}" if norm["patch_schedule"]["enabled"] else "")
      +f". Agent picks it up on next check-in (every {r.get('interval_minutes',5)} min); progress/result in Agent Actions.")
    audit(store,actor,"patch_machine.push",
      f"device={device} command={r['command_id']} mode={mode} selected={len(norm['patch_pick'])} schedule={norm['patch_schedule']['enabled']}")
    log_agent_action(store,device,"patch_machine","pending",plain,actor=actor,sample=False,
      detail={"command_id":r["command_id"],"mode":mode,"selected":norm["patch_pick"],
              "schedule":norm["patch_schedule"],"policy_summary":r.get("summary",""),"plain":plain})
    return {**r,"mode":mode,"selected":norm["patch_pick"],"schedule":norm["patch_schedule"],
            "message":plain,"plain":plain,"progress":10,"status":"pending"}
def patch_machine_status(store,command_id=0,device=""):
    if int(command_id or 0):
        rows=store.query("SELECT * FROM agent_commands WHERE id=?",(int(command_id),))
    elif device:
        rows=store.query("SELECT * FROM agent_commands WHERE device_key=? AND kind='postinstall' ORDER BY id DESC LIMIT 1",(str(device).casefold(),))
    else:
        rows=store.query("SELECT * FROM agent_commands WHERE kind='postinstall' ORDER BY id DESC LIMIT 1")
    if not rows: return {"ok":False,"error":"No patch command found yet."}
    r=rows[0]
    try: payload=json.loads(r.get("payload") or "{}")
    except Exception: payload={}
    policy=payload.get("policy") or {}
    if policy.get("scope")!="patch":
        return {"ok":False,"error":"That command is not a patch-only command.","command_id":r["id"]}
    status=r.get("status") or "pending"
    progress={"pending":10,"sent":55,"done":100,"failed":100}.get(status,25)
    stale=False
    if status=="sent" and r.get("sent_at"):
        try:
            age=(datetime.now(timezone.utc)-datetime.fromisoformat(r["sent_at"])).total_seconds()/60
            progress=min(90,55+int(age//10)*5); stale=age>30
        except Exception: pass
    result=None
    for a in agent_actions_list(store,action="patch_machine",limit=50):
        d=a.get("detail") or {}
        if isinstance(d,str):
            try: d=json.loads(d)
            except Exception: d={}
        if d.get("command_id")==r["id"] and a.get("status") in ("completed","failed"):
            result={"status":a["status"],"headline":a.get("headline",""),"detail":d}; break
    plain=("Waiting for agent check-in…" if status=="pending" else
           ("Agent received it over 30 min ago — still patching or agent offline; it auto-requeues after 2h. Check the PC/agent." if stale else "Agent received it — patching on the machine…") if status=="sent" else
           (result or {}).get("headline") or "Patch command finished — see Agent Actions.")
    return {"ok":True,"command_id":r["id"],"device":r.get("device",""),
      "status":status,"progress":progress,"plain":plain,"created":r.get("created",""),
      "completed":r.get("completed",""),"requested_by":r.get("requested_by",""),
      "summary":policy.get("summary",""),"selected":policy.get("patch_pick",[]),
      "patch_all":bool(policy.get("patch_apps")),"schedule":policy.get("patch_schedule",{}),
      "attempts":r.get("attempts",0),"sent_at":r.get("sent_at",""),"stale":stale,"result":result}
def app_action(store, cfg, app_id, kind, actor, consent="", cfg_path=None):
    """kind investigate|create_case|check|update|uninstall|startup_toggle|
    open_location. Caller verified admin session and, for APP_STEPUP_KINDS,
    Confirm-it's-you step-up. Consent enforced here. Investigate/Create
    Case/Keep-Ignore-Review (status endpoint) need no winget id."""
    kind=str(kind or "").strip().lower()
    if kind not in APP_ACTION_KINDS:
        return {"ok":False,"error":"action must be investigate, create_case, check, update, uninstall, startup_toggle or open_location"}
    rows=store.query("SELECT * FROM installed_apps WHERE id=?",(int(app_id or 0),))
    if not rows: return {"ok":False,"error":"app not found"}
    app=rows[0]; label=agent_label(store,app["device"],"")
    try: _raw0=json.loads(app.get("raw") or "{}")
    except Exception: _raw0={}
    wid=winget_id_for({**app,**_raw0})
    if kind=="investigate":
        r=app_investigate(store,app)
        audit(store,actor,"apps.investigate",f"agent={label} app={app['name']} score={r['score']}")
        log_agent_action(store,app["device"],"apps_investigate","completed",
          f"App investigated: {app['name']} on {label} — score {r['score']}/100, {r['verdict']}. "
          f"{r['related_events']} related event(s), {r['related_os_logs']} OS Log event(s). Read-only, nothing changed.",
          actor=actor,sample=False,detail={"agent_label":label,"app_id":app["id"],
          "app":app["name"],"winget_id":wid,"plain":r["message"]})
        return r
    if kind=="create_case":
        cid,created,_=_app_case(store,app,actor,"review")
        plain=(f"Case #{cid} {'created' if created else 'already open — linked, no duplicate'} for "
               f"{app['name']} on {label}. Checklist: investigate, decide Keep/Ignore/Review/Update/"
               "Uninstall/startup, consent + Confirm-it's-you for any device action, verify before closing.")
        audit(store,actor,"apps.create_case",f"agent={label} app={app['name']} case={cid} created={created}")
        log_agent_action(store,app["device"],"apps_create_case","completed",
          f"App case #{cid} {'auto-created' if created else 'linked (already open)'}: {app['name']} on {label} by {actor}.",
          actor=actor,case_id=cid,sample=False,
          detail={"agent_label":label,"app_id":app["id"],"app":app["name"],"plain":plain})
        return {"ok":True,"kind":kind,"case_id":cid,"case_created":created,
                "auto_closed":False,"agent_label":label,"message":plain}
    if str(app.get("os") or "")!="windows":
        return {"ok":False,"agent_label":label,
          "error":f"{app['name']} is on {label} ({app.get('os') or 'unknown OS'}). Winget/startup/open-location actions are Windows-only for now; "
                  "use the OS package manager / Patching for Linux/macOS. Nothing was changed."}
    if kind in ("startup_toggle","open_location"):
        pass  # no winget id needed; validated below
    elif not wid:
        log_agent_action(store,app["device"],"apps_"+kind,"blocked",
          f"Cannot {kind} {app['name']} on {label}: no known winget id, so no safe allowlisted job can be built. Nothing was changed.",
          actor=actor,sample=False,detail={"app_id":app["id"],"app":app["name"],
          "mitigation":"Update/uninstall it in Windows Settings > Apps, or wait until the agent reports its winget id."})
        verb={"check":"check updates for","update":"update","uninstall":"uninstall"}.get(kind,kind)
        return {"ok":False,"agent_label":label,"winget_id":"",
          "error":(f"Can't {verb} {app['name']} from KirraWatch yet — no winget id is known for it, "
                   "so there is no safe signed job to run. Nothing was changed. "
                   f"To remove it now: Windows Settings > Apps > Installed apps > {app['name']} > Uninstall. "
                   "Or press Rescan machine (Apps tab) — an updated agent reports real winget ids "
                   "from winget list, then try again. Logged in Agent Actions."),
          "plain":f"No winget id known for {app['name']} on {label}. Nothing changed.",
          "next_steps":["Windows Settings > Apps > Installed apps > Uninstall",
                        "Rescan machine in Apps tab (updated agent reports winget ids)",
                        "Check Agent Actions for the blocked log entry"]}
    # Consent: check read-only; update once/always_apps; uninstall,
    # startup toggle and open-location always one-time only.
    if kind=="update" and consent not in ("once","always_apps"):
        return {"ok":False,"error":"Choose consent first: update this once, or always app updates for this device."}
    if kind in ("uninstall","startup_toggle","open_location") and consent!="once":
        return {"ok":False,"error":f"{kind.replace('_',' ').title()} is always one-time consent for this app only — there is no always-{kind.replace('_','-')}."}
    if kind=="open_location" and not str(_raw0.get("install_location") or "").strip():
        log_agent_action(store,app["device"],"apps_open_location","blocked",
          f"Cannot open location for {app['name']} on {label}: agent has not reported an install location yet. Nothing was changed.",
          actor=actor,sample=False,detail={"app_id":app["id"],"app":app["name"],
          "mitigation":"Update the agent and re-run apps inventory; location is then reported from the uninstall registry."})
        return {"ok":False,"agent_label":label,
          "error":f"No install location reported for {app['name']} yet — update the agent and re-run inventory, then try again. Logged in Agent Actions."}
    if kind in ("update","uninstall"):
        # Record/verify device consent row for always_apps; once is this job.
        if consent=="always_apps":
            cok,cerr=consent_covers(patch_consent_row(store,app["device"]),"apps")
            if not cok:
                return {"ok":False,"error":"Always app updates is not consented for this device yet — grant it in Patching (always app updates) with Confirm-it's-you, or choose update this once. "+cerr}
    cid,created,_=_app_case(store,app,actor,kind)
    key,ver,revoked=patch_device_key(store,cfg,app["device"],cfg_path)
    if revoked:
        log_agent_action(store,app["device"],"apps_"+kind,"blocked",
          f"App {kind} blocked for {app['name']} on {label}: device patch key revoked — re-pair the agent first.",
          actor=actor,case_id=cid,sample=False,detail={"app_id":app["id"],"winget_id":wid})
        return {"ok":False,"case_id":cid,"agent_label":label,
          "error":"This device's patch key was revoked — re-pair the agent first. Case stays open."}
    scope={"check":"apps_check","update":"apps","uninstall":"apps_uninstall",
           "startup_toggle":"apps_startup","open_location":"apps_open_location"}[kind]
    startup_entry=str(_raw0.get("startup_name") or app["name"])[:160]
    install_location=str(_raw0.get("install_location") or "")[:500]
    job_packages=([wid] if kind in ("check","update","uninstall") else
                  [startup_entry] if kind=="startup_toggle" else [install_location])
    payload={"job_id":secrets.token_hex(8),"device":app["device"],"device_ip":"",
      "agent_label":label,"action":APP_ACTION_KINDS[kind],"scope":scope,
      "packages":job_packages,"app_id":app["id"],"app_name":app["name"],
      "startup_entry":startup_entry if kind=="startup_toggle" else "",
      "startup_enabled":(not bool(app.get("startup"))) if kind=="startup_toggle" else None,
      "install_location":install_location if kind=="open_location" else "",
      "version_before":app.get("version",""),"nonce":secrets.token_hex(16),
      "expires_at":time.time()+900,"reboot":False,"key_version":ver,
      "sample":True,"case_id":cid,"platform":"windows","consent":consent or "read-only"}
    job=sign_patch_job(payload,key)
    assert hmac.compare_digest(job["signature"],
      hmac.new(key.encode(),patch_canonical(payload),hashlib.sha256).hexdigest())
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    # SAMPLE mock executor result (real executor disabled until named test device).
    latest=WINGET_SAMPLE_LATEST.get(wid,"")
    cur=str(app.get("version") or "")
    def _vt(v):
        return tuple(int(x) for x in re.findall(r"\d+",str(v))[:4]) or (0,)
    update_avail=bool(latest and _vt(latest)>_vt(cur)) if kind=="check" else None
    if kind=="check":
        status="completed"
        plain=(f"SAMPLE check: {app['name']} {cur or '(version unknown)'} on {label} — "
               +(f"update available to {latest} (sample catalogue). Use Action > Update with consent + Confirm-it's-you."
                 if update_avail else
                 "no newer version in the sample catalogue; real agent check reports the live winget version."))
        # store check result on the app row raw
        try: raw=json.loads(app.get("raw") or "{}")
        except Exception: raw={}
        raw.update({"winget_id":wid,"latest_version":latest,
                    "update_available":update_avail,"update_checked_at":now})
        with store.lock:
            store.db.execute("UPDATE installed_apps SET raw=? WHERE id=?",(json.dumps(raw),app["id"]))
            store.db.commit()
    elif kind=="update":
        status="completed"
        plain=(f"SAMPLE: signed winget update job for {app['name']} ({wid}) on {label} approved by {actor} "
               f"({consent.replace('_',' ')} consent). Mock executor — nothing was really updated; "
               "real run verifies the new version in inventory before closing.")
    elif kind=="uninstall":
        status="completed"
        plain=(f"SAMPLE: signed winget uninstall job for {app['name']} ({wid}) on {label} approved by {actor} "
               "(one-time consent). Mock executor — nothing was really uninstalled; "
               "real run verifies it is gone from inventory before closing.")
    elif kind=="startup_toggle":
        status="completed"
        plain=(f"SAMPLE: signed startup-toggle job for {app['name']} on {label} approved by {actor} "
               f"(one-time consent) — would turn startup {'OFF' if app.get('startup') else 'ON'} "
               f"for entry '{startup_entry}'. Mock executor — nothing was really changed; "
               "real run verifies the startup entry in the next inventory before closing.")
    else:  # open_location
        status="completed"
        plain=(f"SAMPLE: signed open-location job for {app['name']} on {label} approved by {actor} "
               f"(one-time consent) — would open {install_location} in Explorer on that device. "
               "Mock executor — nothing was really opened.")
    result={"ok":True,"sample":True,"kind":kind,"winget_id":wid,"latest_version":latest,
            "update_available":update_avail,"message":plain}
    with store.lock:
        cur2=store.db.execute(
          "INSERT INTO patch_jobs(job_uid,device,device_ip,scope,action,status,packages,case_id,created_by,created,nonce,result,reboot_required,rescan_pending,device_healthy,sample)"
          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,0,1,1)",
          (payload["job_id"],app["device"],"",scope,payload["action"],status,
           json.dumps(job_packages),cid,actor,now,payload["nonce"],json.dumps(result)))
        jid=cur2.lastrowid; store.db.commit()
    audit(store,actor,f"apps.{kind}.sample",
          f"agent={label} app={app['name']} winget={wid} consent={consent or 'read-only'} job={payload['job_id']} case={cid}")
    log_agent_action(store,app["device"],"apps_"+kind,status,
      f"App {kind} {'checked' if kind=='check' else 'approved (sample)'}: {app['name']} on {label}"
      +(f" — update available {cur} -> {latest}" if update_avail else "")+f" by {actor}.",
      actor=actor,consent_scope=consent,job_uid=payload["job_id"],case_id=cid,
      detail={"agent_label":label,"app_id":app["id"],"app":app["name"],"winget_id":wid,
        "version_before":cur,"latest_version":latest,"update_available":update_avail,
        "signed_action":payload["action"],"scope":scope,"consent":consent or "read-only",
        "startup_entry":payload.get("startup_entry",""),
        "startup_enabled":payload.get("startup_enabled"),
        "install_location":payload.get("install_location",""),
        "step_up_by":actor if kind!="check" else "","sample":True,
        "plain":plain,"no_arbitrary_shell":True})
    # Tick checklist + auto-close only when verified (sample verification).
    rows2=store.query("SELECT checklist FROM cases WHERE id=?",(cid,))
    try: items=json.loads(rows2[0].get("checklist") or "[]") if rows2 else []
    except Exception: items=[]
    for it in items: it["done"]=True
    closed_by=f"{label} (verified)"
    with store.lock:
        store.db.execute("UPDATE cases SET status='closed',checklist=?,resolution=?,closed_by=?,closed_at=?,updated=? WHERE id=?",
          (json.dumps(items),plain,closed_by,now,now,cid))
        store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
          (cid,now,closed_by,"closed","Case auto-closed (sample verified). "+plain))
        store.db.commit()
    log_agent_action(store,app["device"],"case_closed","completed",
      f"App case #{cid} auto-closed by {closed_by} — verified complete (sample)",
      actor=actor,job_uid=payload["job_id"],case_id=cid,
      detail={"agent_label":label,"closed_by":closed_by,"sample":True})
    return {"ok":True,"sample":True,"kind":kind,"id":jid,"job_id":payload["job_id"],
      "case_id":cid,"case_created":created,"auto_closed":True,"agent_label":label,
      "winget_id":wid,"latest_version":latest,"update_available":update_avail,
      "version":cur,"message":plain}

# --- alert / case disposition ---
ALERT_ACTIONS=("confirm","false_alarm","ignore","suppress","resolve","close","reopen")
def _suppression_rows(store):
    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    return store.query("SELECT * FROM alert_suppressions WHERE active=1 AND (expires='' OR expires>?)",(now,))
def alert_suppressed(store, alert):
    """True if an active user suppression matches this alert. Scope is
    explicit: rule, device, category, or device+category — never global
    by accident (a scope with no fields matches nothing)."""
    rule=str(alert.get("rule") or ""); device=str(alert.get("device") or alert.get("src_ip") or "")
    cat=str(alert.get("category") or "")
    for s in _suppression_rows(store):
        if s["scope"]=="rule" and s["rule"] and s["rule"]==rule: return s
        if s["scope"]=="device" and s["device"] and s["device"].casefold()==device.casefold(): return s
        if s["scope"]=="category" and s["category"] and s["category"]==cat: return s
        if (s["scope"]=="device_category" and s["device"] and s["category"]
                and s["device"].casefold()==device.casefold() and s["category"]==cat): return s
    return None
def suppressions_list(store):
    return {"ok":True,"suppressions":_suppression_rows(store),
            "plain":"Ignored/suppressed alerts are hidden until expiry; events stay stored and searchable. Remove a rule to see them again."}
def suppression_remove(store, sid, actor=""):
    rows=store.query("SELECT * FROM alert_suppressions WHERE id=?",(int(sid or 0),))
    if not rows: return {"ok":False,"error":"suppression not found"}
    with store.lock:
        store.db.execute("UPDATE alert_suppressions SET active=0 WHERE id=?",(rows[0]["id"],))
        store.db.commit()
    audit(store,actor,"alert.suppression.removed",f"id={rows[0]['id']} scope={rows[0]['scope']}")
    log_agent_action(store,rows[0].get("device",""),"alert_suppression_removed","completed",
        f"Alert suppression removed (scope {rows[0]['scope']}) — matching alerts will show again.",
        actor=actor,sample=False,detail={"suppression_id":rows[0]["id"]})
    return {"ok":True,"message":"Suppression removed — matching alerts will show again."}
def alert_disposition(store, cfg, action, actor="", case_id=None, event_id=None,
                      rule="", device="", category="", scope="", expiry_days=30,
                      reason=""):
    """Confirm / False alarm / Ignore-suppress / Resolve / Reopen for an
    alert or case, e.g. a red endpoint-manager login alert that is expected.
    Every choice is audited + Agent Actions; suppression is scoped/expiring."""
    action=str(action or "").strip().lower()
    if action not in ALERT_ACTIONS:
        return {"ok":False,"error":"action must be one of: "+", ".join(ALERT_ACTIONS)}
    case=None
    if case_id:
        rows=store.query("SELECT * FROM cases WHERE id=?",(int(case_id),))
        if not rows: return {"ok":False,"error":"case not found"}
        case=rows[0]; device=device or case.get("device",""); category=category or case.get("category","")
    elif event_id:
        rows=store.query("SELECT * FROM events WHERE id=?",(int(event_id),))
        if not rows: return {"ok":False,"error":"event not found"}
        ev=rows[0]; device=device or ev.get("device") or ev.get("src_ip","")
        category=category or ev.get("category","")
        if action in ("confirm","false_alarm","resolve","close","reopen"):
            r=create_case_from_event(store,ev,actor); case_id=r["id"]
            case=store.query("SELECT * FROM cases WHERE id=?",(case_id,))[0]
    now=datetime.now(timezone.utc); now_s=now.isoformat(timespec="seconds")
    status_map={"confirm":"confirmed","false_alarm":"false_alarm","ignore":"ignored",
                "suppress":"ignored","resolve":"resolved","close":"closed","reopen":"open"}
    suppression_id=None
    if action in ("ignore","suppress","false_alarm"):
        scope=scope or ("rule" if rule else "device_category" if device and category else
                        "device" if device else "category" if category else "")
        if scope not in ("rule","device","category","device_category"):
            return {"ok":False,"error":"Choose a suppression scope: rule, device, category, or device+category."}
        if scope=="rule" and not rule: return {"ok":False,"error":"rule required for rule scope"}
        if scope in ("device","device_category") and not device: return {"ok":False,"error":"device required for that scope"}
        if scope in ("category","device_category") and not category: return {"ok":False,"error":"category required for that scope"}
        days=max(1,min(365,int(expiry_days or 30)))
        expires=(now+timedelta(days=days)).isoformat(timespec="seconds")
        with store.lock:
            cur=store.db.execute(
              "INSERT INTO alert_suppressions(scope,device,category,rule,reason,created_by,created,expires,active)"
              " VALUES(?,?,?,?,?,?,?,?,1)",
              (scope,str(device or ""),str(category or ""),str(rule or ""),
               str(reason or ("False alarm confirmed by user" if action=="false_alarm" else "Ignored by user"))[:300],
               str(actor or ""),now_s,expires))
            suppression_id=cur.lastrowid; store.db.commit()
    if case_id:
        new_status=status_map[action]
        with store.lock:
            store.db.execute("UPDATE cases SET status=?,updated=?,closed_by=?,closed_at=? WHERE id=?",
                (new_status,now_s,actor if new_status in ("closed","resolved","false_alarm","ignored") else "",
                 now_s if new_status in ("closed","resolved","false_alarm","ignored") else "",int(case_id)))
            store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
                (int(case_id),now_s,actor,"disposition",
                 f"{action.replace('_',' ').title()} by {actor or 'user'}."
                 +(f" Reason: {reason}" if reason else "")
                 +(f" Suppression #{suppression_id} scope={scope} expires in {expiry_days} day(s); events stay searchable." if suppression_id else "")))
            store.db.commit()
    plain={"confirm":"Confirmed as real — case stays open for fix/verification.",
           "false_alarm":"Marked false alarm — matching alerts suppressed for the chosen scope/expiry; events stay searchable.",
           "ignore":"Ignored — matching alerts suppressed for the chosen scope/expiry; events stay searchable.",
           "suppress":"Suppressed for the chosen scope/expiry; events stay searchable.",
           "resolve":"Resolved — removed from Action Needed/warnings now; reopen brings it back. Record verification in the case timeline.",
           "close":"Closed — removed from Action Needed/warnings now; reopen brings it back.",
           "reopen":"Reopened — back in the open list and Action Needed/warnings."}[action]
    audit(store,actor,f"alert.{action}",
          f"case={case_id or ''} rule={rule} device={device} category={category} scope={scope} suppression={suppression_id or ''} {reason}"[:500])
    log_agent_action(store,device,f"alert_{action}","completed",
        f"Alert {action.replace('_',' ')} by {actor or 'user'}"
        +(f" — Case #{case_id}" if case_id else "")+f": {plain}",
        actor=actor,case_id=case_id,sample=False,
        detail={"action":action,"rule":rule,"category":category,"scope":scope,
                "suppression_id":suppression_id,"reason":str(reason or "")[:300]})
    _STATS_CACHE.update(at=0.0,data=None)
    return {"ok":True,"action":action,"case_id":case_id,"suppression_id":suppression_id,
            "status":status_map[action],"message":plain,
            "action_needed_count":len(pending_actions(store)),
            "warnings_count":len([w for w in plain_summary(store,cfg)["warnings"] if not w.get("handled")])}

# --- log forwarder: receive once, fan-out to many SIEM/SOC ---
FORWARD_FORMATS=("syslog","cef","json","webhook")
def forwarder_cfg(cfg):
    f=cfg.setdefault("log_forwarder",dict(DEFAULT_CONFIG["log_forwarder"]))
    f.setdefault("enabled",False); f.setdefault("destinations",[])
    return f
def _clean_destination(d, cfg, existing=None):
    d=dict(d or {}); old=dict(existing or {})
    fmt=str(d.get("format") or old.get("format") or "syslog").lower()
    if fmt not in FORWARD_FORMATS: fmt="syslog"
    proto=str(d.get("protocol") or old.get("protocol") or ("https" if fmt=="webhook" else "udp")).lower()
    if proto not in ("udp","tcp","tls","https","http"): proto="udp"
    def _list(v):
        if isinstance(v,str): return [x.strip() for x in v.split(",") if x.strip()]
        return [str(x).strip() for x in (v or []) if str(x).strip()]
    out={"id":str(d.get("id") or old.get("id") or secrets.token_hex(4))[:40],
         "name":str(d.get("name") or old.get("name") or "SIEM destination")[:80],
         "enabled":bool(d.get("enabled",old.get("enabled",True))),
         "format":fmt,"protocol":proto,
         "host":str(d.get("host") or old.get("host") or "")[:200],
         "port":max(1,min(65535,int(d.get("port") or old.get("port") or 514))),
         "url":str(d.get("url") or old.get("url") or "")[:500],
         "secret_enc":old.get("secret_enc",""),
         "min_severity":max(1,min(10,int(d.get("min_severity") or old.get("min_severity") or 1))),
         "categories":_list(d.get("categories",old.get("categories"))),
         "vendors":_list(d.get("vendors",old.get("vendors"))),
         "actions":_list(d.get("actions",old.get("actions"))),
         "rate_per_minute":max(1,min(60000,int(d.get("rate_per_minute") or old.get("rate_per_minute") or 6000)))}
    if d.get("secret"):
        out["secret_enc"]=encrypt_secret(cfg,str(d["secret"]))
    elif d.get("clear_secret"):
        out["secret_enc"]=""
    return out
def public_forwarder(cfg, store=None):
    f=forwarder_cfg(cfg); dests=[]
    for d in f.get("destinations") or []:
        p={k:v for k,v in d.items() if k!="secret_enc"}
        p["secret_saved"]=bool(d.get("secret_enc")); p["secret"]="•••••••• (saved, encrypted)" if d.get("secret_enc") else ""
        if store is not None:
            q=store.query("SELECT status,COUNT(*) c FROM forward_queue WHERE destination=? GROUP BY status",(d.get("id",""),))
            p["queue"]={r["status"]:r["c"] for r in q}
            last=store.query("SELECT status,last_error,sent_at FROM forward_queue WHERE destination=? ORDER BY id DESC LIMIT 1",(d.get("id",""),))
            p["last"]=last[0] if last else {}
        dests.append(p)
    return {"ok":True,"enabled":bool(f.get("enabled")),"destinations":dests,
            "plain":("Point the gateway/firewall at KirraWatch once (its only SIEM destination), "
                     "then KirraWatch forwards a filtered copy to every destination below. "
                     "Queue + retry, rate limit per destination, every test/failure in Agent Actions. "
                     "Gateway APIs usually give device/client inventory and health, not the full "
                     "event log — events arrive by syslog/flow push, so the relay is the reliable path.")}
def save_forwarder(cfg, body, cfg_path=None):
    f=forwarder_cfg(cfg); old={d.get("id"):d for d in f.get("destinations") or []}
    if "enabled" in (body or {}): f["enabled"]=bool(body["enabled"])
    if isinstance((body or {}).get("destinations"),list):
        f["destinations"]=[_clean_destination(d,cfg,old.get(str((d or {}).get("id") or "")))
                           for d in body["destinations"][:20] if isinstance(d,dict)]
    if cfg_path: save_config(cfg,cfg_path)
    return public_forwarder(cfg)
def destination_matches(dest, ev):
    if not dest.get("enabled",True): return False
    try: sev=int(ev.get("severity") or ev.get("severity_hint") or 1)
    except Exception: sev=1
    if sev<int(dest.get("min_severity") or 1): return False
    for field,key in (("categories","category"),("vendors","vendor"),("actions","action")):
        allowed=[str(x).casefold() for x in dest.get(field) or []]
        if allowed and str(ev.get(key) or "").casefold() not in allowed: return False
    return True
def format_forward_event(ev, fmt):
    fmt=str(fmt or "syslog").lower()
    if fmt=="cef": return format_syslog_cef(ev)
    if fmt in ("json","webhook"):
        keys=("ts","vendor","source","device","user_name","action","src_ip","dst_ip","src_port",
              "dst_port","protocol","country","threat","message","severity","category","mitre",
              "service","format","explanation","os","os_channel","event_code","raw")
        return json.dumps({"kirrawatch_forwarder":1,
                           "event":{k:ev.get(k,"") for k in keys}},default=str)
    ts=datetime.now().strftime("%b %d %H:%M:%S")
    msg=str(ev.get("message") or ev.get("raw") or "event").replace("\n"," ")[:500]
    return (f"<134>{ts} kirrawatch KirraWatch: device={ev.get('device','')} "
            f"category={ev.get('category','')} action={ev.get('action','')} "
            f"severity={ev.get('severity','')} src={ev.get('src_ip','')} dst={ev.get('dst_ip','')} "
            f"dpt={ev.get('dst_port','')} msg={msg}")
def enqueue_forward(store, cfg, ev, force_destination=""):
    """Queue one copy per matching destination. Returns queue ids."""
    f=forwarder_cfg(cfg)
    if not f.get("enabled") and not force_destination: return []
    ids=[]; now=datetime.now(timezone.utc).isoformat(timespec="seconds")
    for dest in f.get("destinations") or []:
        if force_destination and dest.get("id")!=force_destination: continue
        if not force_destination and not destination_matches(dest,ev): continue
        with store.lock:
            cur=store.db.execute(
              "INSERT INTO forward_queue(created,destination,event_json,status,next_attempt)"
              " VALUES(?,?,?,'pending',?)",(now,dest.get("id",""),json.dumps(ev,default=str),now))
            store.db.commit(); ids.append(cur.lastrowid)
    return ids
def _forward_send(cfg, dest, ev):
    fmt=dest.get("format","syslog"); proto=dest.get("protocol","udp")
    body=format_forward_event(ev,fmt)
    if fmt=="webhook" or proto in ("https","http"):
        url=dest.get("url") or ""
        if not url: raise ValueError("webhook URL missing")
        headers={"Content-Type":"application/json","X-KirraWatch-Forwarder":"1"}
        secret=decrypt_secret(cfg,dest.get("secret_enc","")) if dest.get("secret_enc") else ""
        if secret: headers["X-KirraWatch-Signature"]=webhook_signature(secret,body.encode())
        _http_post(url,body.encode(),headers)
        return {"destination":dest.get("name"),"format":fmt,"protocol":proto,"bytes":len(body)}
    host=dest.get("host") or ""; port=int(dest.get("port") or 514)
    if not host: raise ValueError("destination host missing")
    data=(body+"\n").encode()
    if proto=="udp":
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s: s.sendto(data,(host,port))
    elif proto=="tls":
        ctx=ssl.create_default_context()
        with socket.create_connection((host,port),timeout=15) as raw:
            with ctx.wrap_socket(raw,server_hostname=host) as s: s.sendall(data)
    else:
        with socket.create_connection((host,port),timeout=15) as s: s.sendall(data)
    return {"destination":dest.get("name"),"format":fmt,"protocol":proto,
            "host":host,"port":port,"bytes":len(data)}
def process_forward_queue(store, cfg, now=None, transports=None, limit=50):
    """Send due forwarded copies; retry 1/2/4/8m, max 5, per-destination
    rate limit (deferred, not dropped). Outcomes -> Agent Actions."""
    now=now or datetime.now(timezone.utc)
    dests={d.get("id"):d for d in forwarder_cfg(cfg).get("destinations") or []}
    rows=store.query("SELECT * FROM forward_queue WHERE status='pending' AND next_attempt<=? "
                     "ORDER BY id LIMIT ?",(now.isoformat(timespec="seconds"),int(limit)))
    results=[]
    for r in rows:
        dest=dests.get(r["destination"])
        if not dest:
            with store.lock:
                store.db.execute("UPDATE forward_queue SET status='failed',last_error=? WHERE id=?",
                                 ("Destination was removed from settings.",r["id"])); store.db.commit()
            results.append({"id":r["id"],"status":"failed","error":"destination removed"}); continue
        sent_min=store.query("SELECT COUNT(*) c FROM forward_queue WHERE destination=? AND status='sent' AND sent_at>=?",
                             (r["destination"],(now-timedelta(minutes=1)).isoformat(timespec="seconds")))[0]["c"]
        if sent_min>=int(dest.get("rate_per_minute") or 6000):
            nxt=(now+timedelta(minutes=1)).isoformat(timespec="seconds")
            with store.lock:
                store.db.execute("UPDATE forward_queue SET next_attempt=?,last_error=? WHERE id=?",
                                 (nxt,"Rate limit for this destination — deferred, not dropped.",r["id"]))
                store.db.commit()
            results.append({"id":r["id"],"status":"deferred_rate_limit"}); continue
        try: ev=json.loads(r.get("event_json") or "{}")
        except Exception: ev={}
        started=time.time()
        try:
            sender=(transports or {}).get(dest.get("id")) or (transports or {}).get(dest.get("format")) or _forward_send
            info=sender(cfg,dest,ev)
            with store.lock:
                store.db.execute("UPDATE forward_queue SET status='sent',attempts=attempts+1,sent_at=?,last_error='' WHERE id=?",
                                 (now.isoformat(timespec="seconds"),r["id"])); store.db.commit()
            log_agent_action(store,ev.get("device",""),"log_forward","completed",
                f"Log forwarded to {dest.get('name')} ({dest.get('format')}/{dest.get('protocol')}): {str(ev.get('message',''))[:120]}",
                sample=False,duration_s=round(time.time()-started,2),
                detail={"destination":dest.get("name"),"destination_id":dest.get("id"),
                        "format":dest.get("format"),"protocol":dest.get("protocol"),
                        "queue_id":r["id"],"attempt":int(r["attempts"])+1,"tech":info})
            results.append({"id":r["id"],"destination":dest.get("name"),"status":"sent","info":info})
        except Exception as exc:
            attempts=int(r["attempts"])+1; failed=attempts>=5
            err=_scrub(str(exc)[:300],cfg)
            nxt=(now+timedelta(minutes=min(60,2**(attempts-1)))).isoformat(timespec="seconds")
            with store.lock:
                store.db.execute("UPDATE forward_queue SET status=?,attempts=?,next_attempt=?,last_error=? WHERE id=?",
                                 ("failed" if failed else "pending",attempts,nxt,err,r["id"])); store.db.commit()
            log_agent_action(store,ev.get("device",""),"log_forward","failed" if failed else "blocked",
                f"Log forward to {dest.get('name')} {'failed after 5 tries' if failed else 'will retry'}: {err}",
                sample=False,duration_s=round(time.time()-started,2),
                detail={"destination":dest.get("name"),"destination_id":dest.get("id"),
                        "queue_id":r["id"],"attempt":attempts,"next_attempt":"" if failed else nxt})
            results.append({"id":r["id"],"destination":dest.get("name"),
                            "status":"failed" if failed else "retry","error":err,"attempts":attempts})
    return results
def forwarder_test(store, cfg, destination_id, actor="", transports=None):
    dests={d.get("id"):d for d in forwarder_cfg(cfg).get("destinations") or []}
    dest=dests.get(destination_id)
    if not dest: return {"ok":False,"error":"destination not found — save settings first"}
    ev={"ts":datetime.now(timezone.utc).isoformat(timespec="seconds"),"vendor":"kirrawatch",
        "source":"KirraWatch Log Forwarder test","device":"kirrawatch","action":"info",
        "src_ip":"","dst_ip":"","dst_port":None,"message":"KirraWatch log forwarder test — safe to ignore",
        "raw":"KirraWatch log forwarder test","severity":5,"category":"test","format":"test",
        "explanation":"Test copy from KirraWatch receive-once fan-out forwarder."}
    ids=enqueue_forward(store,cfg,ev,force_destination=destination_id)
    results=process_forward_queue(store,cfg,transports=transports)
    mine=[r for r in results if r["id"] in ids]
    ok=bool(mine and mine[0]["status"]=="sent")
    audit(store,actor,"forwarder.test",f"destination={dest.get('name')} ok={ok}")
    return {"ok":ok,"queued":ids,"results":mine,
            "message":(f"Test sent to {dest.get('name')} — check that SIEM. Logged in Agent Actions."
                       if ok else "Test did not send yet — it will retry; see Agent Actions / queue status.")}
class LogForwarder:
    """Store.add hook: queue fan-out copies + legacy single Wazuh CEF copy.
    Background thread drains the queue so receivers never block ingestion."""
    def __init__(self, store, cfg):
        self.store=store; self.cfg=cfg
        threading.Thread(target=self._run,daemon=True).start()
    def enqueue(self, ev):
        try: enqueue_forward(self.store,self.cfg,ev)
        except Exception as e: print("log forwarder enqueue failed:",e,file=sys.stderr)
        w=self.cfg.get("wazuh",{}) or {}
        if w.get("forward_enabled"):
            try:
                msg=format_syslog_cef(ev).encode()
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                    s.sendto(msg,(w.get("forward_host","127.0.0.1"),int(w.get("forward_port",514))))
            except Exception as e:
                print("wazuh forward failed:",e,file=sys.stderr)
    def _run(self):
        while True:
            time.sleep(15)
            try: process_forward_queue(self.store,self.cfg)
            except Exception as e: print("log forwarder queue failed:",e,file=sys.stderr)


# ---------------------------------------------------------------- stats
def stats(store, cfg=None):
    day_ago = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    def one(sql, args=(day_ago,)):
        r = store.query(sql, args)
        return r[0]["c"] if r else 0
    timeline = store.query(
        "SELECT substr(ts,1,13) h, COUNT(*) c, SUM(action='blocked') b FROM events WHERE ts>=?"
        " GROUP BY h ORDER BY h", (day_ago,))
    _top_src=store.query("SELECT src_ip k, COUNT(*) c FROM events WHERE ts>=? AND src_ip!=''"
                               " GROUP BY src_ip ORDER BY c DESC LIMIT 10", (day_ago,))
    _top_dst=store.query("SELECT dst_ip k,COUNT(*) c FROM events WHERE ts>=? AND dst_ip!='' GROUP BY dst_ip ORDER BY c DESC LIMIT 10",(day_ago,))
    prewarm_hostnames([r["k"] for r in _top_src+_top_dst])
    for _rows in (_top_src,_top_dst):
        for r in _rows:
            _h=host_identity(store,r["k"],wait=0); r["hostname"]=_h["hostname"] or "Unknown"; r["ip_address"]=r["k"]; r["label"]=_h["label"]; r["host_source"]=_h["source"]
    return {
        "events_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=?"),
        "blocked_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND action='blocked'"),
        "allowed_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND action='allowed'"),
        "threats_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND threat!='' AND threat!='auth'"),
        "top_src": _top_src,
        "top_dst_ports": store.query("SELECT dst_port k, COUNT(*) c FROM events WHERE ts>=? AND dst_port IS NOT NULL"
                                     " GROUP BY dst_port ORDER BY c DESC LIMIT 10", (day_ago,)),
        "top_countries": store.query("SELECT country k, COUNT(*) c FROM events WHERE ts>=? AND country!=''"
                                     " GROUP BY country ORDER BY c DESC LIMIT 10", (day_ago,)),
        "vendors": store.query("SELECT vendor k, COUNT(*) c FROM events WHERE ts>=? GROUP BY vendor", (day_ago,)),
        "timeline": timeline,
        "unique_src": one("SELECT COUNT(DISTINCT src_ip) c FROM events WHERE ts>=?"),
        "critical_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND severity>=8"),
        "auth_fail_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='authentication'"),
        "intel_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='threat-intel'"),
        "top_dst": _top_dst,
        "protocols": store.query("SELECT protocol k,COUNT(*) c FROM events WHERE ts>=? AND protocol!='' GROUP BY protocol ORDER BY c DESC",(day_ago,)),
        "categories": store.query("SELECT category k,COUNT(*) c FROM events WHERE ts>=? AND category!='' GROUP BY category ORDER BY c DESC",(day_ago,)),
        "mitre": store.query("SELECT mitre k,COUNT(*) c FROM events WHERE ts>=? AND mitre!='' GROUP BY mitre ORDER BY c DESC LIMIT 10",(day_ago,)),
        "severity": store.query("SELECT severity k,COUNT(*) c FROM events WHERE ts>=? GROUP BY severity ORDER BY severity",(day_ago,)),
        "actions": store.query("SELECT action k,COUNT(*) c FROM events WHERE ts>=? GROUP BY action",(day_ago,)),
        "open_cases": store.query("SELECT COUNT(*) c FROM cases WHERE status!='closed'")[0]["c"],
        "summary": plain_summary(store, cfg),
    }

# ---------------------------------------------------------------- demo seed
def seed_demo(store):
    rng = random.Random(42)
    countries = ["AU", "US", "CN", "RU", "NL", "DE", "SG", "BR"]
    ports = [22, 23, 80, 443, 3389, 53, 8080, 8443, 25, 445]
    now = datetime.now(timezone.utc)
    for i in range(600):
        ts = (now - timedelta(minutes=rng.randint(0, 60 * 23))).isoformat(timespec="seconds")
        src = f"203.0.113.{rng.randint(2, 250)}" if rng.random() < 0.6 else f"192.168.10.{rng.randint(2, 80)}"
        dst = "192.168.10.10"
        port = rng.choice(ports)
        blocked = rng.random() < 0.55
        if rng.random() < 0.5:
            line = (f'kernel: [WAN_LOCAL-10000-D] DESCR="Block all" IN=eth0 OUT= SRC={src} DST={dst} '
                    f'PROTO=TCP SPT={rng.randint(1024,65000)} DPT={port}') if blocked else \
                   (f'kernel: [LAN_IN-10000-A] DESCR="Allow LAN" IN=br0 OUT=eth0 SRC={src} DST=198.51.100.20 '
                    f'PROTO=TCP SPT={rng.randint(1024,65000)} DPT={port}')
        else:
            comp = "Dropped" if blocked else "Allowed"
            line = (f'device="SFW" log_type="Firewall" log_component="{comp}" src_ip={src} dst_ip={dst} '
                    f'src_port={rng.randint(1024,65000)} dst_port={port} protocol=TCP '
                    f'src_country={rng.choice(countries)} message="Firewall rule"')
        ev = parse_line(line)
        if ev:
            store.add(ev, ts=ts)
    # a scanner + auth failures so alerts demo well
    for p in range(20, 45):
        ev = parse_line(f'kernel: [WAN_LOCAL-10000-D] DESCR="Block all" IN=eth0 SRC=203.0.113.99 DST=192.168.10.10 PROTO=TCP SPT=40000 DPT={p}')
        store.add(ev, ts=(now - timedelta(minutes=5)).isoformat(timespec="seconds"))
    INTEL["ips"].add("203.0.113.200")
    for _ in range(6):
        ev=parse_line('kernel: [WAN_LOCAL-10000-D] DESCR="Block all" SRC=203.0.113.200 DST=192.168.10.10 PROTO=TCP SPT=41000 DPT=443')
        store.add(ev,ts=(now-timedelta(minutes=2)).isoformat(timespec="seconds"))
    for src,byts in (("192.168.10.50",850_000_000),("192.168.10.51",420_000_000),("192.168.10.52",95_000_000)):
        store.add(netflow_event({"version":10,"src_ip":src,"dst_ip":"198.51.100.20","src_port":51000,
          "dst_port":443,"protocol_num":6,"bytes":byts,"packets":byts//1200},"192.168.10.1"),
          ts=(now-timedelta(minutes=4)).isoformat(timespec="seconds"))
    for line in (
      '{"category":"dns","action":"blocked","src_ip":"192.168.10.50","dst_ip":"198.51.100.53","dst_port":53,"message":"DNS query blocked (sample)"}',
      'category=dhcp action=allowed device=demo-router message="DHCP lease renewed (sample)"',
      '{"category":"vpn","action":"allowed","user":"demo-user","src_ip":"203.0.113.44","message":"VPN login succeeded (sample)"}',
      'category=radius action=blocked user=demo-user src_ip=192.168.10.60 message="RADIUS access-reject login failed (sample)"',
      '{"category":"web","action":"blocked","src_ip":"203.0.113.45","dst_ip":"192.168.10.10","dst_port":443,"message":"WAF blocked web attack (sample)"}',
      'category=email action=blocked message="Email gateway quarantined phishing message (sample)"',
      '{"category":"endpoint","action":"blocked","device":"demo-pc","message":"Antivirus quarantined malware (sample)"}',
      'unknown diary format from demo-device: something happened (sample, kept raw and searchable)'):
        ev=parse_line(line)
        if ev: store.add(ev,ts=(now-timedelta(minutes=6)).isoformat(timespec="seconds"))
    with store.lock:
        store.db.execute("INSERT INTO cases(created,title,severity,status,assignee,notes) VALUES(?,?,?,?,?,?)",
          (now.isoformat(timespec="seconds"),"Investigate scanner 203.0.113.99","high","open","","Demo case — port scan + auth failures"))
        store.db.commit()
    for _ in range(14):
        ev = parse_line('device="SFW" log_type="Authentication" log_component="Authentication" src_ip=203.0.113.77 dst_ip=192.168.10.10 dst_port=443 protocol=TCP message="auth failure"')
        if ev:
            ev["threat"] = "auth"
            store.add(ev, ts=(now - timedelta(minutes=3)).isoformat(timespec="seconds"))


# ---------------------------------------------------------------- wazuh
FORWARDER = None  # set in main() when forwarding is configured

def _gen_password(n=20):
    alphabet = string.ascii_letters + string.digits + "!@#%*-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(n))

def wazuh_compose(cfg):
    w = cfg["wazuh"]; v = w.get("version", "4.9.2")
    pw = w.get("passwords", {})
    idx_pw = pw.get("indexer", "CHANGE-ME-indexer-password")
    api_pw = pw.get("api", "CHANGE-ME-api-password")
    dash_pw = pw.get("dashboard", "CHANGE-ME-dashboard-password")
    return f"""# KirraWatch-generated Wazuh single-node stack (manager + indexer + dashboard).
# WARNING: needs 4GB+ RAM (8GB recommended) and vm.max_map_count=262144 on the host.
# WARNING: passwords below were generated by KirraWatch and are also stored in
# config.json - CHANGE-ME: rotate them and keep both files private (chmod 600).
# First run: generate indexer certificates per Wazuh docker docs
# (config/wazuh_indexer_ssl_certs) or the indexer will not start.
services:
  wazuh.manager:
    image: wazuh/wazuh-manager:{v}
    container_name: kirrawatch-wazuh-manager
    restart: unless-stopped
    ports:
      - "1514:1514"        # agent events
      - "1515:1515"        # agent enrolment
      - "514:514/udp"      # syslog input (KirraWatch forwards here)
      - "55000:55000"      # Wazuh API
    environment:
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={idx_pw}
      - FILEBEAT_SSL_VERIFICATION_MODE=none
      - SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/root-ca.pem
      - SSL_CERTIFICATE=/etc/ssl/filebeat.pem
      - SSL_KEY=/etc/ssl/filebeat.key
      - API_USERNAME=wazuh-wui
      - API_PASSWORD={api_pw}
    volumes:
      - ./ossec.conf.snippet.xml:/var/ossec/etc/ossec.conf.snippet.xml:ro
      - ./kirrawatch_rules.xml:/var/ossec/etc/rules/kirrawatch_rules.xml:ro
      - wazuh-manager-data:/var/ossec/data
    ulimits:
      memlock: {{soft: -1, hard: -1}}
      nofile: {{soft: 655360, hard: 655360}}
  wazuh.indexer:
    image: wazuh/wazuh-indexer:{v}
    container_name: kirrawatch-wazuh-indexer
    restart: unless-stopped
    ports:
      - "9200:9200"
    environment:
      - OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={idx_pw}
    volumes:
      - wazuh-indexer-data:/var/lib/wazuh-indexer
    ulimits:
      memlock: {{soft: -1, hard: -1}}
      nofile: {{soft: 65536, hard: 65536}}
  wazuh.dashboard:
    image: wazuh/wazuh-dashboard:{v}
    container_name: kirrawatch-wazuh-dashboard
    restart: unless-stopped
    ports:
      - "{w.get('dashboard_port', 5601)}:5601"
    environment:
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={idx_pw}
      - WAZUH_API_URL=https://wazuh.manager
      - API_USERNAME=wazuh-wui
      - API_PASSWORD={api_pw}
      - DASHBOARD_USERNAME=kibanaserver
      - DASHBOARD_PASSWORD={dash_pw}
    depends_on:
      - wazuh.indexer
      - wazuh.manager
volumes:
  wazuh-manager-data:
  wazuh-indexer-data:
"""

OSSEC_SNIPPET = """<!-- KirraWatch: merge into the Wazuh manager ossec.conf, then restart the manager.
     Enables syslog reception (UDP 514) for KirraWatch CEF forwarding and
     firewall syslog sent directly to Wazuh. Restrict allowed-ips to your LAN. -->
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>192.168.0.0/16</allowed-ips>
    <allowed-ips>10.0.0.0/8</allowed-ips>
    <allowed-ips>172.16.0.0/12</allowed-ips>
  </remote>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/kirrawatch-forwarded.log</location>
  </localfile>
</ossec_config>
"""

KIRRAWATCH_RULES = """<!-- KirraWatch CEF rules for Wazuh. CEF:0|KirraSyncAU|KirraWatch|... -->
<group name="kirrawatch,firewall,">
  <rule id="100100" level="3">
    <decoded_as>cef</decoded_as>
    <field name="cef.vendor">KirraSyncAU</field>
    <description>KirraWatch forwarded firewall event</description>
  </rule>
  <rule id="100101" level="7">
    <if_sid>100100</if_sid>
    <field name="cef.act">blocked</field>
    <description>KirraWatch: blocked traffic</description>
  </rule>
  <rule id="100102" level="10">
    <if_sid>100100</if_sid>
    <field name="cef.cs3">.+</field>
    <description>KirraWatch: threat event</description>
  </rule>
</group>
"""

def install_wazuh(cfg, base=BASE, run_docker=True):
    """One-click install: write compose + config snippets, generate passwords,
    enable forwarding, optionally docker compose up. Returns result dict."""
    w = cfg.setdefault("wazuh", dict(DEFAULT_CONFIG["wazuh"]))
    pw = w.setdefault("passwords", {})
    for key in ("indexer", "api", "dashboard"):
        if not pw.get(key):
            pw[key] = _gen_password()
    wdir = os.path.join(base, "wazuh")
    os.makedirs(wdir, exist_ok=True)
    files = {}
    for name, content in (("docker-compose.yml", wazuh_compose(cfg)),
                          ("ossec.conf.snippet.xml", OSSEC_SNIPPET),
                          ("kirrawatch_rules.xml", KIRRAWATCH_RULES)):
        path = os.path.join(wdir, name)
        with open(path, "w") as f:
            f.write(content)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        files[name] = path
    w["installed"] = True
    w["forward_enabled"] = True
    if not w.get("forward_host"):
        w["forward_host"] = "127.0.0.1"
    result = {"ok": True, "files": files, "docker": "not run",
              "warning": "CHANGE-ME: generated passwords are in config.json and wazuh/docker-compose.yml - rotate them and keep both private. Wazuh needs 4GB+ RAM."}
    if run_docker:
        if shutil.which("docker"):
            try:
                r = subprocess.run(["docker", "compose", "-f", files["docker-compose.yml"], "up", "-d"],
                                   capture_output=True, text=True, timeout=300)
                result["docker"] = "started" if r.returncode == 0 else "failed: " + (r.stderr or r.stdout)[-500:]
            except Exception as e:
                result["docker"] = f"failed: {e}"
        else:
            result["docker"] = "docker not found - run: docker compose -f wazuh/docker-compose.yml up -d"
    return result

def wazuh_health(cfg, timeout=2):
    w = cfg.get("wazuh", {})
    host = w.get("manager_host") or w.get("forward_host") or "127.0.0.1"
    url = f"http://{host}:{w.get('dashboard_port', 5601)}/"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return {"reachable": True, "url": url, "status": r.status}
    except urllib.error.HTTPError as e:  # 401/302 still means dashboard is up
        return {"reachable": True, "url": url, "status": e.code}
    except Exception as e:
        return {"reachable": False, "url": url, "error": str(e)}

def wazuh_status(cfg, demo=False, base=BASE):
    w = cfg.get("wazuh", {})
    host = w.get("manager_host") or "<manager-ip>"
    v = w.get("version", "4.9.2")
    status = {
        "installed": bool(w.get("installed")),
        "forward_enabled": bool(w.get("forward_enabled")),
        "forward_host": w.get("forward_host", "127.0.0.1"),
        "forward_port": w.get("forward_port", 514),
        "manager_host": w.get("manager_host", ""),
        "dashboard_port": w.get("dashboard_port", 5601),
        "dashboard_url": f"http://{host}:{w.get('dashboard_port', 5601)}/",
        "version": v,
        "resource_warning": "Wazuh needs 4GB+ RAM (8GB recommended) and vm.max_map_count=262144.",
        "password_warning": "CHANGE-ME: generated passwords live in config.json - rotate and keep private.",
        "agent_debian": (f"curl -so wazuh-agent.deb https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_{v}-1_amd64.deb"
                         f" && sudo WAZUH_MANAGER='{host}' dpkg -i ./wazuh-agent.deb && sudo systemctl enable --now wazuh-agent"),
        "receive_enabled": bool(w.get("receive_enabled", True)),
        "webhook_path": "/api/wazuh/webhook",
        "webhook_token_set": bool(w.get("webhook_token")),
        "agent_token_set": bool((cfg.get("agent",{}) or {}).get("token")),
        "receiver_plain": "Wazuh agents report to the Wazuh manager (1514/1515). The manager forwards alerts to KirraWatch webhook/syslog/CEF — KirraWatch does not speak the agent protocol. KirraWatch Agent sends directly to /api/agent/heartbeat.",
        "agent_windows": (f"Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-{v}-1.msi -OutFile wazuh-agent.msi; "
                          f"msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER='{host}'"),
    }
    if demo:
        status.update({"state": "running (demo)", "installed": True, "forward_enabled": True,
                       "manager_host": "192.0.2.50", "dashboard_url": "http://192.0.2.50:5601/",
                       "health": {"reachable": True, "status": 200, "url": "http://192.0.2.50:5601/"}})
        return status
    compose = os.path.join(base, "wazuh", "docker-compose.yml")
    if not w.get("installed") and not os.path.exists(compose):
        status["state"] = "not installed"
    else:
        status["state"] = "configured"
        if shutil.which("docker"):
            try:
                r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"],
                                   capture_output=True, text=True, timeout=10)
                if "kirrawatch-wazuh" in (r.stdout or ""):
                    status["state"] = "running"
            except Exception:
                pass
        if status["state"] != "running":
            h = wazuh_health(cfg)
            status["health"] = h
            if h["reachable"]:
                status["state"] = "running"
    return status

WAZUH_INTEGRATOR = """#!/usr/bin/env python3
# custom-kirrawatch: Wazuh integrator -> KirraWatch webhook.
# Install on the Wazuh manager: /var/ossec/integrations/custom-kirrawatch (chmod 750, root:wazuh)
# ossec.conf:
# <integration><name>custom-kirrawatch</name>
#   <hook_url>http://KIRRAWATCH-HOST:8767/api/wazuh/webhook</hook_url>
#   <api_key>YOUR-WEBHOOK-TOKEN</api_key><alert_format>json</alert_format></integration>
import json, sys, urllib.request
alert_file, api_key, hook_url = sys.argv[1], sys.argv[2], sys.argv[3]
with open(alert_file) as f: alert = json.load(f)
req = urllib.request.Request(hook_url, data=json.dumps(alert).encode(),
    headers={"Content-Type": "application/json", "X-KirraWatch-Token": api_key})
urllib.request.urlopen(req, timeout=10)
"""
def wazuh_setup_guide(cfg, host="KIRRAWATCH-HOST"):
    """Plain-English setup: agent -> manager -> KirraWatch (honest), plus direct agent."""
    port=cfg.get("web_port",8767); syslog_port=cfg.get("syslog_port",5514)
    return {
      "plain":("Yes — KirraWatch can receive Wazuh client (agent) data, through the Wazuh manager. "
               "Agents send encrypted events to the manager on 1514 (enrol 1515); KirraWatch does not "
               "speak that agent protocol, so the manager forwards alerts to KirraWatch. "
               "For direct app-to-KirraWatch data, use KirraWatch Agent instead."),
      "webhook_url":f"http://{host}:{port}/api/wazuh/webhook",
      "agent_url":f"http://{host}:{port}/api/agent/heartbeat",
      "integrator_ossec":("<integration>\n  <name>custom-kirrawatch</name>\n"
        f"  <hook_url>http://{host}:{port}/api/wazuh/webhook</hook_url>\n"
        "  <api_key>YOUR-WEBHOOK-TOKEN</api_key>\n  <alert_format>json</alert_format>\n</integration>"),
      "syslog_output_ossec":("<syslog_output>\n  <server>"+host+"</server>\n"
        f"  <port>{syslog_port}</port>\n  <format>json</format>\n</syslog_output>"),
      "steps":["1. Install Wazuh manager + agents as normal (agents point to the manager, not KirraWatch).",
               "2. In KirraWatch Integrations, generate a webhook token and save.",
               "3. On the manager, install custom-kirrawatch integrator script (download below) and add the <integration> block to ossec.conf, restart wazuh-manager. OR add <syslog_output> JSON to KirraWatch syslog port.",
               "4. Click Send test alert here — a Wazuh source card should appear on Overview with the agent/device name.",
               "Direct option: install KirraWatch Agent on Windows/Linux/macOS with the agent token; it heartbeats inventory/patch/AV/firewall/login/FIM straight to KirraWatch."],
      "integrator_script":WAZUH_INTEGRATOR}

# ---------------------------------------------------------- CEF forwarding
def _cef_escape(v):
    return str(v or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")

def _ext_escape(v):
    return str(v or "").replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")

def format_cef(ev):
    sev = 8 if ev.get("threat") else (5 if ev.get("action") == "blocked" else 2)
    ext = [f"src={_ext_escape(ev.get('src_ip'))}", f"dst={_ext_escape(ev.get('dst_ip'))}",
           f"act={_ext_escape(ev.get('action'))}", f"cs1={_ext_escape(ev.get('vendor'))} cs1Label=vendor",
           f"cs2={_ext_escape(ev.get('country'))} cs2Label=country",
           f"cs3={_ext_escape(ev.get('threat'))} cs3Label=threat"]
    if ev.get("src_port"):
        ext.append(f"spt={ev['src_port']}")
    if ev.get("dst_port"):
        ext.append(f"dpt={ev['dst_port']}")
    if ev.get("protocol"):
        ext.append(f"proto={_ext_escape(ev['protocol'])}")
    return (f"CEF:0|KirraSyncAU|KirraWatch|1.0|{_cef_escape(ev.get('action'))}|"
            f"{_cef_escape(ev.get('message'))[:120]}|{sev}|" + " ".join(ext))

def format_syslog_cef(ev, hostname="kirrawatch"):
    ts = datetime.now().strftime("%b %d %H:%M:%S")
    return f"<134>{ts} {hostname} KirraWatch: {format_cef(ev)}"

class WazuhForwarder:
    """Background thread forwarding parsed events to Wazuh as syslog/CEF UDP."""
    def __init__(self, cfg):
        self.cfg = cfg
        self.q = queue.Queue(maxsize=10000)
        self.sent = 0; self.errors = 0
        threading.Thread(target=self._run, daemon=True).start()
    def enqueue(self, ev):
        if not self.cfg.get("wazuh", {}).get("forward_enabled"):
            return
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            self.errors += 1
    def send_one(self, ev):
        w = self.cfg["wazuh"]
        msg = format_syslog_cef(ev).encode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(msg, (w.get("forward_host", "127.0.0.1"), int(w.get("forward_port", 514))))
        self.sent += 1
        return msg.decode()
    def _run(self):
        while True:
            ev = self.q.get()
            try:
                self.send_one(ev)
            except Exception as e:
                self.errors += 1
                print("wazuh forward failed:", e, file=sys.stderr)

def save_config(cfg, path):
    if not path:
        return False
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return True

# ---------------------------------------------------------------- syslog

# ---------------------------------------------------------------- NetFlow/IPFIX collector
NF_TEMPLATES={}
NF_FIELDS={1:"bytes",2:"packets",4:"protocol_num",7:"src_port",8:"src_ip",11:"dst_port",12:"dst_ip",
 16:"src_as",17:"dst_as",61:"direction",95:"app_id",96:"app_name"}
def _nf_ip(b): return socket.inet_ntoa(b) if len(b)==4 else ""
def parse_netflow_packet(data, addr=""):
    """NetFlow v5, v9 and IPFIX v10. Returns list of flow dicts. Templates cached per exporter."""
    if len(data)<4: return []
    version,count=struct.unpack("!HH",data[:4]); flows=[]
    if version==5 and len(data)>=24:
        off=24
        for _ in range(count):
            if off+48>len(data): break
            r=data[off:off+48]; off+=48
            flows.append({"src_ip":_nf_ip(r[0:4]),"dst_ip":_nf_ip(r[4:8]),
              "packets":struct.unpack("!I",r[16:20])[0],"bytes":struct.unpack("!I",r[20:24])[0],
              "src_port":struct.unpack("!H",r[32:34])[0],"dst_port":struct.unpack("!H",r[34:36])[0],
              "protocol_num":r[38],"version":5})
        return flows
    if version in (9,10) and len(data)>=16:
        hdr=20 if version==9 else 16
        if version==9: source_id=struct.unpack("!I",data[16:20])[0]
        else: source_id=struct.unpack("!I",data[12:16])[0]
        off=hdr
        while off+4<=len(data):
            set_id,set_len=struct.unpack("!HH",data[off:off+4])
            if set_len<4 or off+set_len>len(data)+4: break
            body=data[off+4:off+set_len]; off+=set_len
            if set_id in (0,2):  # template set (v9=0, IPFIX=2)
                pos=0
                while pos+4<=len(body):
                    tid,nfields=struct.unpack("!HH",body[pos:pos+4]); pos+=4; fields=[]
                    for _ in range(nfields):
                        if pos+4>len(body): break
                        fid,flen=struct.unpack("!HH",body[pos:pos+4]); pos+=4
                        if fid & 0x8000: pos+=4  # enterprise number
                        fields.append((fid & 0x7fff,flen))
                    NF_TEMPLATES[(addr,source_id,tid)]=fields
            elif set_id>=256:  # data set
                fields=NF_TEMPLATES.get((addr,source_id,set_id))
                if not fields: continue
                rec_len=sum(fl for _,fl in fields)
                if not rec_len: continue
                for start in range(0,len(body)-rec_len+1,rec_len):
                    rec=body[start:start+rec_len]; pos=0; flow={"version":version}
                    for fid,flen in fields:
                        val=rec[pos:pos+flen]; pos+=flen; name=NF_FIELDS.get(fid)
                        if not name: continue
                        if name in ("src_ip","dst_ip"): flow[name]=_nf_ip(val)
                        elif name=="app_name": flow[name]=val.decode("utf-8","replace").strip("\x00")
                        else: flow[name]=int.from_bytes(val,"big") if val else 0
                    if flow.get("src_ip") or flow.get("dst_ip"): flows.append(flow)
    return flows
def netflow_event(flow, addr=""):
    proto={6:"TCP",17:"UDP",1:"ICMP"}.get(flow.get("protocol_num"),str(flow.get("protocol_num") or ""))
    ev={"vendor":"ipfix" if flow.get("version")==10 else "netflow","source":"NetFlow/IPFIX","format":f"NetFlow v{flow.get('version')}" if flow.get("version")!=10 else "IPFIX v10","user_name":"",
      "device":"","action":"info","src_ip":flow.get("src_ip",""),"dst_ip":flow.get("dst_ip",""),
      "src_port":flow.get("src_port"),"dst_port":flow.get("dst_port"),"protocol":proto,"country":"",
      "threat":"","bytes":flow.get("bytes",0),"packets":flow.get("packets",0),
      "message":f"NetFlow v{flow.get('version')} flow {_fmt_bytes(flow.get('bytes',0))} / {flow.get('packets',0)} packets"
                +(f" app {flow['app_name']}" if flow.get("app_name") else "")+(f" from exporter {addr}" if addr else ""),
      "raw":f"netflow v{flow.get('version')} {flow.get('src_ip')}:{flow.get('src_port')} -> {flow.get('dst_ip')}:{flow.get('dst_port')} {proto} bytes={flow.get('bytes',0)} packets={flow.get('packets',0)}"}
    enrich(ev); ev["category"]="flow"; ev["severity"]=1; ev["risk"]=10
    return ev
def netflow_udp(store, port, flush_seconds=15, cfg=None):
    """Aggregate flows 15s by src/dst/port/proto so sampled NetFlow does not flood the DB."""
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("0.0.0.0",port)); s.settimeout(1.0)
    agg={}; last=time.time()
    while True:
        try:
            data,addr=s.recvfrom(65535)
            if not _ingest_allowed(cfg,addr[0],len(data)): continue
            for flow in parse_netflow_packet(data,addr[0]):
                key=(flow.get("src_ip"),flow.get("dst_ip"),flow.get("src_port"),flow.get("dst_port"),
                     flow.get("protocol_num"),flow.get("version"),addr[0])
                if key in agg:
                    agg[key]["bytes"]=agg[key].get("bytes",0)+flow.get("bytes",0)
                    agg[key]["packets"]=agg[key].get("packets",0)+flow.get("packets",0)
                else: agg[key]=dict(flow)
        except socket.timeout: pass
        except Exception as e: print("netflow error:",e,file=sys.stderr)
        if time.time()-last>=flush_seconds and agg:
            for key,flow in agg.items(): store.add(netflow_event(flow,key[-1]))
            agg={}; last=time.time()

# ---------------------------------------------------------------- ingestion guardrails
class IngestGuard:
    """Source allowlist + per-sender rate limit for unauthenticated receivers.
    Empty allowlist = any LAN sender (existing behaviour); set ingestion.
    allowed_sources to IPs/CIDRs to restrict. Excess messages are dropped
    (counted here, never stored) so one noisy sender cannot flood the DB."""
    def __init__(self,cfg=None):
        ing=(cfg or {}).get("ingestion",{}) or {}
        self.allowed=[]
        for x in ing.get("allowed_sources",[]) or []:
            try: self.allowed.append(ipaddress.ip_network(str(x),strict=False))
            except ValueError: pass
        self.limit=int(ing.get("rate_limit_per_minute",6000) or 0)
        self.max_bytes=int(ing.get("max_message_bytes",65536) or 65536)
        self.hits={}; self.dropped=0; self.lock=threading.Lock()
    def allow(self, sender_ip, nbytes=0):
        if nbytes and nbytes>self.max_bytes:
            with self.lock: self.dropped+=1
            return False
        if self.allowed:
            try: addr=ipaddress.ip_address(sender_ip or "")
            except ValueError: addr=None
            if not addr or not any(addr in net for net in self.allowed):
                with self.lock: self.dropped+=1
                return False
        if self.limit>0:
            now=int(time.time()//60); key=(sender_ip or "unknown",now)
            with self.lock:
                self.hits={k:v for k,v in self.hits.items() if k[1]>=now-1}
                self.hits[key]=self.hits.get(key,0)+1
                if self.hits[key]>self.limit:
                    self.dropped+=1; return False
        return True
def _guard(cfg):
    return cfg.get("_ingest_guard") if isinstance(cfg,dict) else None
def _ingest_allowed(cfg,sender_ip,nbytes=0):
    g=_guard(cfg)
    return True if g is None else g.allow(sender_ip,nbytes)

def syslog_udp(store, port, cfg=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, addr = s.recvfrom(65535)
        if not _ingest_allowed(cfg,addr[0],len(data)): continue
        for line in data.decode("utf-8", "replace").splitlines():
            ev = parse_line(line, sender_ip=addr[0])
            if ev: store.add(ev)

def syslog_tcp(store, port, cfg=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(50)
    while True:
        conn, addr = s.accept()
        threading.Thread(target=_tcp_client, args=(store, conn, addr[0], cfg), daemon=True).start()

def _tcp_client(store, conn, sender_ip="", cfg=None):
    """Newline syslog + RFC5425 octet-counted framing. Buffer is capped."""
    buf = b""; max_bytes=65536
    try:
        while True:
            chunk = conn.recv(65535)
            if not chunk: break
            buf += chunk
            if len(buf)>max_bytes*4: buf=buf[-max_bytes:]
            while buf:
                m=re.match(rb'^(\d{1,6}) ',buf)
                if m:  # octet-counted frame
                    n=int(m.group(1)); start=len(m.group(0))
                    if len(buf)<start+n: break
                    frame=buf[start:start+n]; buf=buf[start+n:]
                    if _ingest_allowed(cfg,sender_ip,len(frame)):
                        ev=parse_line(frame.decode("utf-8","replace"),sender_ip=sender_ip)
                        if ev: store.add(ev)
                    continue
                if b"\n" not in buf: break
                line, buf = buf.split(b"\n", 1)
                if _ingest_allowed(cfg,sender_ip,len(line)):
                    ev = parse_line(line.decode("utf-8", "replace"), sender_ip=sender_ip)
                    if ev: store.add(ev)
    except OSError:
        pass
    finally:
        conn.close()

# ---------------------------------------------------------------- sFlow v5
def _sflow_packet_header(hdr):
    """Ethernet/IP/TCP/UDP header sample -> flow fields (best effort)."""
    out={}
    if len(hdr)<14: return out
    ethertype=struct.unpack("!H",hdr[12:14])[0]; off=14
    if ethertype==0x8100 and len(hdr)>=18:
        ethertype=struct.unpack("!H",hdr[16:18])[0]; off=18
    if ethertype!=0x0800 or len(hdr)<off+20: return out
    ihl=(hdr[off]&15)*4; proto=hdr[off+9]
    out={"src_ip":socket.inet_ntoa(hdr[off+12:off+16]),"dst_ip":socket.inet_ntoa(hdr[off+16:off+20]),
         "protocol_num":proto}
    toff=off+ihl
    if proto in (6,17) and len(hdr)>=toff+4:
        out["src_port"],out["dst_port"]=struct.unpack("!HH",hdr[toff:toff+4])
    return out
def parse_sflow_packet(data, addr=""):
    """sFlow v5 flow samples. Returns normalised flow dicts; counter samples
    are recognised and skipped (device health, not traffic evidence)."""
    if len(data)<28: return []
    version,ipver=struct.unpack("!II",data[:8])
    if version!=5: return []
    off=8
    if ipver==1:
        agent=socket.inet_ntoa(data[off:off+4]); off+=4
    elif ipver==2:
        agent=socket.inet_ntop(socket.AF_INET6,data[off:off+16]); off+=16
    else: return []
    if len(data)<off+16: return []
    _sub,_seq,_uptime,nsamples=struct.unpack("!IIII",data[off:off+16]); off+=16
    flows=[]
    for _ in range(nsamples):
        if off+8>len(data): break
        fmt,slen=struct.unpack("!II",data[off:off+8]); off+=8
        sample=data[off:off+slen]; off+=slen
        if (fmt & 0xfff)!=1 or len(sample)<32: continue  # flow sample only
        sampling=struct.unpack("!I",sample[8:12])[0] or 1
        nrec=struct.unpack("!I",sample[28:32])[0]; pos=32
        for _r in range(nrec):
            if pos+8>len(sample): break
            rfmt,rlen=struct.unpack("!II",sample[pos:pos+8]); pos+=8
            rec=sample[pos:pos+rlen]; pos+=rlen
            if (rfmt & 0xfff)==1 and len(rec)>=16:  # raw packet header
                _proto,frame_len,_stripped,hdr_len=struct.unpack("!IIII",rec[:16])
                flow=_sflow_packet_header(rec[16:16+hdr_len])
                if flow:
                    flow.update(version=5,bytes=frame_len*sampling,packets=sampling,
                                sampling_rate=sampling,exporter=agent or addr)
                    flows.append(flow)
    return flows
def sflow_event(flow, addr=""):
    proto={6:"TCP",17:"UDP",1:"ICMP"}.get(flow.get("protocol_num"),str(flow.get("protocol_num") or ""))
    ev={"vendor":"sflow","source":"sFlow","format":"sFlow v5","device":"","user_name":"",
      "action":"info","src_ip":flow.get("src_ip",""),"dst_ip":flow.get("dst_ip",""),
      "src_port":flow.get("src_port"),"dst_port":flow.get("dst_port"),"protocol":proto,"country":"",
      "threat":"","bytes":flow.get("bytes",0),"packets":flow.get("packets",0),"category":"flow",
      "message":f"sFlow sampled flow about {_fmt_bytes(flow.get('bytes',0))} / {flow.get('packets',0)} packets "
                f"(sampled 1-in-{flow.get('sampling_rate',1)}, estimate) from exporter {flow.get('exporter') or addr}",
      "raw":f"sflow v5 {flow.get('src_ip')}:{flow.get('src_port')} -> {flow.get('dst_ip')}:{flow.get('dst_port')} {proto} "
            f"bytes~{flow.get('bytes',0)} packets~{flow.get('packets',0)} sampling=1/{flow.get('sampling_rate',1)}"}
    enrich(ev); ev["category"]="flow"; ev["severity"]=1; ev["risk"]=10
    return ev
def sflow_udp(store, port, cfg=None, flush_seconds=15):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("0.0.0.0",port)); s.settimeout(1.0)
    agg={}; last=time.time()
    while True:
        try:
            data,addr=s.recvfrom(65535)
            if _ingest_allowed(cfg,addr[0],len(data)):
                for flow in parse_sflow_packet(data,addr[0]):
                    key=(flow.get("src_ip"),flow.get("dst_ip"),flow.get("src_port"),flow.get("dst_port"),
                         flow.get("protocol_num"),addr[0])
                    if key in agg:
                        agg[key]["bytes"]+=flow.get("bytes",0); agg[key]["packets"]+=flow.get("packets",0)
                    else: agg[key]=dict(flow)
        except socket.timeout: pass
        except Exception as e: print("sflow error:",e,file=sys.stderr)
        if time.time()-last>=flush_seconds and agg:
            for key,flow in agg.items(): store.add(sflow_event(flow,key[-1]))
            agg={}; last=time.time()

# ---------------------------------------------------------------- SNMP traps (sample receiver)
def _ber_read(data,pos):
    if pos>=len(data): raise ValueError("ber eof")
    tag=data[pos]; pos+=1
    if pos>=len(data): raise ValueError("ber len")
    first=data[pos]; pos+=1
    if first & 0x80:
        n=first&0x7f
        if n==0 or n>4 or pos+n>len(data): raise ValueError("ber len")
        length=int.from_bytes(data[pos:pos+n],"big"); pos+=n
    else: length=first
    if pos+length>len(data): raise ValueError("ber body")
    return tag,data[pos:pos+length],pos+length
def _oid_text(body):
    if not body: return ""
    parts=[body[0]//40,body[0]%40]; val=0
    for b in body[1:]:
        val=(val<<7)|(b&0x7f)
        if not (b&0x80): parts.append(val); val=0
    return ".".join(str(x) for x in parts)
def _ber_value(tag,body):
    if tag==0x02: return str(int.from_bytes(body,"big",signed=True)) if body else "0"
    if tag==0x04: return body.decode("utf-8","replace")[:120]
    if tag==0x06: return _oid_text(body)
    if tag==0x40 and len(body)==4: return socket.inet_ntoa(body)
    if tag in (0x41,0x42,0x43): return str(int.from_bytes(body,"big")) if body else "0"
    return body.hex()[:80]
def parse_snmp_trap(data, addr=""):
    """SNMP v1/v2c trap/inform, minimal BER. Community string is never stored."""
    try:
        tag,body,_=_ber_read(data,0)
        if tag!=0x30: return None
        pos=0; _t,ver_b,pos=_ber_read(body,pos)
        version=int.from_bytes(ver_b,"big") if ver_b else 0
        _t,_community,pos=_ber_read(body,pos)  # discarded on purpose
        pdu_tag,pdu,_=_ber_read(body,pos)
        if pdu_tag not in (0xa4,0xa7): return None
        pos=0; fields=[]
        if pdu_tag==0xa4:  # v1: enterprise, agent-addr, generic, specific, timeticks, varbinds
            for _i in range(5):
                t,b,pos=_ber_read(pdu,pos); fields.append((t,b))
            trap_oid=_oid_text(fields[0][1]); agent=socket.inet_ntoa(fields[1][1]) if len(fields[1][1])==4 else addr
            generic=int.from_bytes(fields[2][1],"big") if fields[2][1] else 6
            specific=int.from_bytes(fields[3][1],"big") if fields[3][1] else 0
            names={0:"coldStart",1:"warmStart",2:"linkDown",3:"linkUp",4:"authenticationFailure",5:"egpNeighborLoss"}
            trap_name=names.get(generic,f"enterpriseSpecific.{specific}")
        else:              # v2c: request-id, error-status, error-index, varbinds
            for _i in range(3):
                t,b,pos=_ber_read(pdu,pos)
            trap_oid=""; trap_name="trap"; agent=addr
        _t,varbinds,_=_ber_read(pdu,pos); pos=0; pairs=[]
        while pos<len(varbinds):
            _t,vb,pos=_ber_read(varbinds,pos); p2=0
            _t,oid_b,p2=_ber_read(vb,p2); oid=_oid_text(oid_b)
            vt,val_b,p2=_ber_read(vb,p2); val=_ber_value(vt,val_b)
            if oid=="1.3.6.1.6.3.1.1.4.1.0":
                trap_oid=val
                trap_name={"1.3.6.1.6.3.1.1.5.1":"coldStart","1.3.6.1.6.3.1.1.5.2":"warmStart",
                           "1.3.6.1.6.3.1.1.5.3":"linkDown","1.3.6.1.6.3.1.1.5.4":"linkUp",
                           "1.3.6.1.6.3.1.1.5.5":"authenticationFailure",
                           "1.3.6.1.6.3.1.1.5.6":"egpNeighborLoss"}.get(val,val)
            pairs.append(f"{oid}={val}")
        sev=6 if re.search(r"linkDown|authenticationFailure|coldStart",trap_name) else 3
        ev={"vendor":"snmp","source":"SNMP trap","format":f"SNMP v{version+1} trap",
          "device":"","user_name":"","action":"info","src_ip":agent or addr,"dst_ip":"",
          "src_port":None,"dst_port":None,"protocol":"UDP","country":"","threat":"",
          "category":"device","severity_hint":sev,
          "message":f"Device trap {trap_name} from {agent or addr} — hardware/link status signal, check the device if it repeats.",
          "raw":f"snmp trap v{version+1} from {agent or addr} oid={trap_oid} name={trap_name} "+" ".join(pairs[:12])}
        return enrich(ev)
    except Exception:
        return None
def snmp_trap_udp(store, port, cfg=None):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("0.0.0.0",port))
    while True:
        data,addr=s.recvfrom(65535)
        if not _ingest_allowed(cfg,addr[0],len(data)): continue
        ev=parse_snmp_trap(data,addr[0])
        if ev: store.add(ev)

# ---------------------------------------------------------------- report
REPORT_PALETTE=["#7b5cff","#f2c14e","#3ddc84","#e5484d","#38b6ff","#ff8ac2","#ffa94d","#9be15d"]
def _report_data(store,cfg=None):
    s=stats(store,cfg); sm=s["summary"]; now=datetime.now().astimezone()
    return {"stats":s,"summary":sm,"generated":now.strftime("%d %B %Y, %I:%M %p %Z"),
            "period":"Last 24 hours (summary) · Last 7 days (weekly totals)",
            "filename":"kirrawatch-weekly-report-"+now.strftime("%Y%m%d")+".pdf"}

def _donut_html(data,center):
    data=[r for r in data if r.get("c",0)>0]; tot=sum(r["c"] for r in data)
    if not tot: return "<p class=muted>No chart data yet.</p>"
    acc=0; seg=[]; legend=[]
    for i,r in enumerate(data):
        a=acc/tot*100; acc+=r["c"]; b=acc/tot*100; col=REPORT_PALETTE[i%len(REPORT_PALETTE)]
        seg.append(f"{col} {a:.1f}% {b:.1f}%")
        legend.append(f"<div><span class=sw style='background:{col}'></span><span class=lk>{html.escape(str(r['k']))}</span><b>{r['c']}</b><small>{round(r['c']/tot*100)}%</small></div>")
    return (f"<div class=chartrow><div class=donut style=\"background:conic-gradient({','.join(seg)})\"><span>{html.escape(str(center))}</span></div>"
            f"<div class=legend>{''.join(legend)}</div></div>")

def _bars_html(data):
    data=[r for r in data if r.get("c",0)>0]; m=max([r["c"] for r in data],default=1)
    if not data: return "<p class=muted>No chart data yet.</p>"
    return "".join(
      f"<div class=barrow><div class=barlab><span>{html.escape(str(r.get('label') if r.get('hostname') is not None and r.get('label') else r['k']))}</span><b>{html.escape(str(r.get('label',r['c'])))}</b></div>"
      f"<div class=hbar><i style='width:{r['c']/m*100:.1f}%;background:{REPORT_PALETTE[i%len(REPORT_PALETTE)]}'></i></div></div>"
      for i,r in enumerate(data))

def report_html(store,cfg=None):
    d=_report_data(store,cfg); s=d["stats"]; sm=d["summary"]; e8=sm["essential_eight"]; soc=sm["soc"]
    esc=lambda x: html.escape(str(x if x is not None else ""))
    kpis=[("Events (24h)",s["events_24h"]),("Blocked",s["blocked_24h"]),("Allowed",s["allowed_24h"]),
          ("Serious 8+",s["critical_24h"]),("Failed logins",s["auth_fail_24h"]),("Open cases",s["open_cases"])]
    warnings="".join(
      f"<div class='warn {esc(w['level'])}'><h3><span class='badge {esc(w['level'])}'>{esc(w['level'].upper())}</span> {esc(w['title'])} <span class=badge>{esc(w.get('source',''))}</span></h3>"
      f"<p>{esc(w['detail'])}</p><p><b>Suggested action:</b> {esc(w['action'])}</p></div>" for w in sm["warnings"]) or "<p>No warnings. Green means nothing needs your action.</p>"
    sources="".join(
      f"<tr><td><b>{esc(x['label'])}</b><br><small>{esc(x.get('data_type',''))}</small></td><td>{x['c']}</td><td>{x['blocked']}</td>"
      f"<td>{esc(x.get('last_received',''))}</td><td>{esc(x.get('meaning',''))}</td></tr>" for x in sm["sources"]) or "<tr><td colspan=5>No sources yet.</td></tr>"
    controls="".join(
      f"<tr><td><b>{c['n']}. {esc(c['name'])}</b><br><small>{esc(c['plain'])}</small></td>"
      f"<td><span class='badge {'amber' if c['status']=='partly' else ''}'>{'PARTLY SEEN' if c['status']=='partly' else 'NO EVIDENCE YET'}</span><br><small>{esc(c['source'])}</small></td>"
      f"<td>{esc(c['evidence'])}</td><td>{esc(c['gap'])}</td><td>{esc(c['action'])}</td></tr>" for c in e8["controls"])
    partly=sum(1 for c in e8["controls"] if c["status"]=="partly")
    aa=agent_actions_weekly(store)
    aa_rows="".join(f"<tr><td>{esc(r['ts'])}</td><td>{esc(r.get('hostname') or r['device'] or 'Unknown')}</td><td>{esc(r.get('ip_address') or r.get('device_ip') or '')}</td><td>{esc(r['action'])}</td><td>{esc(r['status'])}</td><td>{esc(r['headline'])}</td></tr>" for r in aa["recent"]) or "<tr><td colspan=6>No agent actions logged this week.</td></tr>"
    aa_patched=", ".join(f"{esc(k)}: {v}" for k,v in aa["patched_per_device_labelled"].items()) or "none"
    aa_pending="".join(f"<li>{esc(x['agent_label'])} — reboot waiting {esc(x['age_human'])}, Case #{esc(x.get('case_id') or '—')}{' (snoozed)' if x.get('snoozed') else ''}</li>" for x in aa["pending_actions"])
    assets=soc["assets"]["items"][:8]
    asset_rows="".join(
      f"<tr><td><b>{esc(a.get('hostname') or a['name'] or 'Unknown')}</b></td><td>{esc(a.get('ip_address') or a['ip'])}</td>"
      f"<td><span class=badge>{esc(a['source'])}</span></td><td>{a['c']}</td><td>{a['blocked'] or 0}</td><td>{esc(a['last_seen'])}</td></tr>"
      for a in assets) or "<tr><td colspan=6>No devices seen yet.</td></tr>"
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>KirraWatch Weekly Security Report — KirraSyncAU</title>
<link rel=icon href=/icon.webp><style>
*{{box-sizing:border-box}}body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#17102b;color:#f4f1ff;margin:0;line-height:1.5}}
header{{background:linear-gradient(90deg,#241a45,#3b2566);border-bottom:3px solid #f2c14e;padding:22px}}
.wrap{{max-width:1080px;margin:auto;padding:20px}}h1{{color:#f2c14e;margin:0;font-size:32px}}h2{{color:#f2c14e;margin-top:34px}}
.sub,.muted,small{{color:#b9aede}}.logo{{width:64px;height:64px;border-radius:14px;vertical-align:middle}}.logo.sm{{width:40px;height:40px;border-radius:9px}}.brandlock{{display:flex;gap:14px;align-items:center}}.brandlock.right{{text-align:right;flex-direction:row-reverse}}.brand{{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:center}}
.btn{{display:inline-block;background:#f2c14e;color:#241a45;font-weight:700;border-radius:10px;padding:10px 16px;text-decoration:none;margin:4px 6px 4px 0}}
.btn.ghost{{background:#2d1f57;color:#fff;border:1px solid #57439a}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr));gap:12px;margin:16px 0}}
.kpi,.card{{background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:16px;min-width:0;overflow-wrap:anywhere}}
.kpi b{{display:block;font-size:32px;color:#f2c14e}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:12px}}
.badge{{background:#57439a;border-radius:20px;padding:2px 10px;font-size:12px;display:inline-block;white-space:normal;overflow-wrap:anywhere;margin:2px 4px 2px 0}}
.badge.red{{background:#e5484d}}.badge.amber{{background:#b8860b}}.badge.green{{background:#1e7a46}}
.light{{display:inline-block;width:20px;height:20px;border-radius:50%;vertical-align:middle;margin-right:8px}}
.light.green{{background:#3ddc84}}.light.amber{{background:#f2c14e}}.light.red{{background:#e5484d}}
.warn{{background:#1d1438;border-left:6px solid #f2c14e;border-radius:10px;padding:14px;margin:10px 0}}.warn.red{{border-color:#e5484d}}
.chartrow{{display:flex;gap:clamp(12px,2vw,28px);align-items:center;flex-wrap:wrap;width:100%}}.donut{{width:clamp(120px,16vw,210px);height:clamp(120px,16vw,210px);border-radius:50%;display:grid;place-items:center;flex:0 0 auto}}
.donut span{{background:#241a45;width:62%;height:62%;border-radius:50%;display:grid;place-items:center;text-align:center;font-weight:700;padding:6px}}
.legend{{flex:1 1 200px;min-width:0}}.legend div{{display:flex;gap:8px;align-items:center;margin:7px 0}}.legend .lk{{flex:1;min-width:0;overflow-wrap:anywhere}}
.sw{{width:13px;height:13px;border-radius:3px;flex:0 0 auto}}.barrow{{margin:9px 0}}.barlab{{display:flex;justify-content:space-between;gap:12px}}
.barlab span{{min-width:0;overflow-wrap:anywhere}}.hbar{{height:11px;background:#17102b;border-radius:6px;overflow:hidden}}.hbar i{{display:block;height:100%}}
.tablewrap{{overflow-x:auto;max-width:100%}}table{{width:100%;border-collapse:collapse;font-size:14px}}td,th{{padding:9px;text-align:left;border-bottom:1px solid #3a2d66;vertical-align:top;overflow-wrap:anywhere}}
footer{{border-top:2px solid #f2c14e;margin-top:40px;padding:20px;color:#b9aede}}
@media print{{body{{background:#fff;color:#17102b}}header{{background:#241a45;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
.kpi,.card,.warn{{background:#f4f1ff;border-color:#cbbfff}}.muted,small,.sub{{color:#554a7a}}.btn{{display:none}}h2{{color:#3b2566}}}}
body[data-view=list] .grid{grid-template-columns:minmax(0,1fr)!important}.card{overflow-wrap:anywhere;word-break:break-word}</style></head><body><header><div class=wrap style="padding:0"><div class=brand>
<div class=brandlock><img class=logo src=/icon.webp alt="KirraWatch logo"><div><h1>KirraWatch</h1><div class=sub>Enterprise-grade SIEM / SOC, simplified</div></div></div>
<div class="brandlock right"><img class=logo src=/kirrasync-logo.png alt="KirraSync AU logo"><div><b style="color:#f2c14e;font-size:22px">KirraSyncAU</b><div class=sub>Syncing Technology for You · kirrasync.au</div></div></div></div>
<h2 style="color:#fff;margin-bottom:4px">Weekly Security Report</h2>
<div class=sub>Generated {esc(d['generated'])} · {esc(d['period'])}</div>
<p><a class=btn href="/api/report.pdf?view=1" target=_blank rel=noopener>Open PDF (new tab)</a><a class=btn href="/api/report.pdf">Download PDF</a><a class="btn ghost" href="#" onclick="window.print();return false">Print</a>
<a class="btn ghost" href="/">Back to portal</a></p></div></header>
<main class=wrap>
<section class=card><h2 style="margin-top:0"><span class="light {esc(sm['status'])}"></span>{esc(sm['headline'])}</h2>
<p><b>Action needed?</b> <span class="badge {esc(sm['status'])}">{'YES' if sm['action_needed'] else 'NO'}</span> {esc(sm['action_text'])}</p>
<h3>Executive summary — plain English</h3><ul>{''.join(f'<li>{esc(x)}</li>' for x in sm['what_happened'])}</ul>
<p>{esc(soc['weekly']['plain'])}</p></section>
<div class=kpis>{''.join(f"<div class=kpi>{esc(k)}<b>{v}</b></div>" for k,v in kpis)}</div>
<h2>At a glance — charts and numbers</h2><div class=grid>
<div class=card><h3>Action mix (24h)</h3>{_donut_html(s['actions'],str(round(s['blocked_24h']/max(1,s['events_24h'])*100))+'% blocked')}
<p class=muted>Blocked = stopped by firewall (good). Allowed = normal traffic let through.</p></div>
<div class=card><h3>Weekly totals (7 days)</h3>{_bars_html(soc['weekly']['chart'])}</div>
<div class=card><h3>Asset events by source</h3>{_donut_html(soc['assets']['chart'],str(len(soc['assets']['items']))+' devices')}</div>
<div class=card><h3>Top sources (hostname / IP)</h3>{_bars_html(s['top_src'][:6])}</div>
<div class=card><h3>Top destinations (hostname / IP)</h3>{_bars_html(s['top_dst'][:6])}</div>
<div class=card><h3>Top ports / services</h3>{_bars_html([{'k':str(r['k']),'c':r['c']} for r in s['top_dst_ports'][:6]])}</div>
<div class=card><h3>Top countries</h3>{_bars_html(s['top_countries'][:6])}</div>
<div class=card><h3>Categories</h3>{_bars_html(s['categories'][:6])}</div></div>
<h2>Warnings &amp; suggested actions</h2>{warnings}
<h2>Where the data came from</h2><div class=tablewrap><table><tr><th>Source</th><th>Events</th><th>Blocked</th><th>Last received</th><th>What it means</th></tr>{sources}</table></div>
<h2>Devices seen (asset inventory)</h2><div class=tablewrap><table><tr><th>Hostname</th><th>IP address</th><th>Source</th><th>Events</th><th>Blocked</th><th>Last seen</th></tr>{asset_rows}</table></div>
<p class=muted>Seen-assets only — full inventory joins with gateway inventory / endpoint agents. Unknown device = check it.</p>
<h2>Network health — did the network drop?</h2>
<section class=card><p><span class="light {esc(soc['network']['status'])}"></span><b>{esc(soc['network']['verdict'])}</b></p>
<p><b>Action:</b> {esc(soc['network']['action'])}</p><p>{esc(soc['network']['pattern'])}</p>
<h3>Evidence (timestamps)</h3><ul>{''.join(f'<li>{esc(x)}</li>' for x in soc['network']['evidence'])}</ul>
<h3>How KirraWatch found this</h3><ol>{''.join(f'<li>{esc(x)}</li>' for x in soc['network']['how_found'])}</ol>
<p class=muted>Check yourself in the portal: {esc(soc['network']['hunt'])}</p></section>
<h2>Agent actions — patches and actions done by agents (7 days)</h2>
<section class=card><p><b>Plain English:</b> {esc(aa['plain'])}</p>
<p>Patches applied per device: {aa_patched} · Patch cases auto-closed (verified): {aa['auto_closed_cases']} · Pending patch/vulnerability events: {aa['pending_patch_events']} · Failures/blocked: {aa['failures']} · Reboots waiting: {aa['reboots_waiting_count']} · Consent changes: {aa['consent_changes']} · Agent actions: {aa['total_actions']}</p>
{('<p><b>Action Needed — reboot confirmations waiting:</b></p><ul>'+aa_pending+'</ul>') if aa_pending else ''}
<div class=tablewrap><table><tr><th>When</th><th>Hostname</th><th>IP address</th><th>Action</th><th>Status</th><th>What happened</th></tr>{aa_rows}</table></div>
<p class=muted>Full detail per action: portal Cases tab &gt; Agent Actions log. Phase 1 sample actions are simulated and labelled sample.</p></section>
<h2>Essential Eight (ASD) — where you stand</h2><p>{esc(e8['overall'])}</p>
<div class=grid><div class=card>{_donut_html([{'k':'Partly seen','c':partly},{'k':'No evidence yet','c':8-partly}],str(partly)+'/8 partly seen')}</div>
<div class=card><h3>Next steps</h3><p>{esc(e8['next'])}</p><ul>{''.join(f'<li>{esc(x)}</li>' for x in sm['suggestions'])}</ul></div></div>
<div class=tablewrap><table><tr><th>Control</th><th>Status / source</th><th>Evidence</th><th>Gap</th><th>Action</th></tr>{controls}</table></div>
<p class=muted>Indicative guide from logs only — not a formal audit, not a maturity-level claim.</p>
<h2>Security operations</h2><div class=grid>
{''.join(f"<div class=card><h3>{esc(soc[k]['title'])}</h3><span class=badge>{esc(soc[k]['source'])}</span><p>{esc(soc[k]['plain'])}</p><p><b>Action:</b> {esc(soc[k].get('action',''))}</p></div>" for k in ('identity','patch','backup'))}
</div></main>
<footer><div class=wrap style="padding:0"><div class=brandlock><img class="logo sm" src=/icon.webp alt="KirraWatch logo"><img class="logo sm" src=/kirrasync-logo.png alt="KirraSync AU logo"><div><b style="color:#f2c14e">KirraWatch by KirraSyncAU</b> — Syncing Technology for You · kirrasync.au<br>
Concept, idea and project management — Rasel Mahmud · Open source: github.com/KirraSyncAU/KirraWatch<br>
<small>Generated locally by KirraWatch from your own logs. No log data leaves your network for this report.</small></div></div></div></footer>
</body></html>"""

def _pdf_text(x):
    x=str(x if x is not None else "")
    for a,b in [("—","-"),("–","-"),("·","-"),("≥",">="),("’","'"),("“",'"'),("”",'"'),("…","...")]:
        x=x.replace(a,b)
    return x.encode("latin-1","ignore").decode("latin-1")

class _PDF:
    W,H=595,842
    def __init__(self,generated):
        self.pages=[]; self.ops=[]; self.y=0; self.generated=generated; self.new_page()
    def _col(self,hexcol):
        h=hexcol.lstrip("#"); return tuple(int(h[i:i+2],16)/255 for i in (0,2,4))
    def rect(self,x,y,w,h,col):
        r,g,b=self._col(col); self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")
    def text(self,x,y,s,size=10,bold=False,col="#17102b"):
        r,g,b=self._col(col); s=_pdf_text(s).replace("\\","\\\\").replace("(","\\(").replace(")","\\)")
        self.ops.append(f"BT /{'F2' if bold else 'F1'} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} Td ({s}) Tj ET")
    def circle(self,cx,cy,rad,col):
        r,g,b=self._col(col); k=rad*0.5523
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg {cx-rad:.1f} {cy:.1f} m "
          f"{cx-rad:.1f} {cy+k:.1f} {cx-k:.1f} {cy+rad:.1f} {cx:.1f} {cy+rad:.1f} c "
          f"{cx+k:.1f} {cy+rad:.1f} {cx+rad:.1f} {cy+k:.1f} {cx+rad:.1f} {cy:.1f} c "
          f"{cx+rad:.1f} {cy-k:.1f} {cx+k:.1f} {cy-rad:.1f} {cx:.1f} {cy-rad:.1f} c "
          f"{cx-k:.1f} {cy-rad:.1f} {cx-rad:.1f} {cy-k:.1f} {cx-rad:.1f} {cy:.1f} c f")
    def image(self,name,x,y,w,h):
        self.ops.append(f"q {w:.1f} 0 0 {h:.1f} {x:.1f} {y:.1f} cm /{name} Do Q")
    def header_footer(self):
        self.rect(0,self.H-64,self.W,64,"#241a45"); self.rect(0,self.H-67,self.W,3,"#f2c14e")
        self.image("ImWatch",42,self.H-58,48,48)
        self.text(100,self.H-38,"KirraWatch",20,True,"#f2c14e")
        self.text(100,self.H-54,"Enterprise-grade SIEM / SOC, simplified",9,False,"#cbbfff")
        self.image("ImSync",398,self.H-58,48,48)
        self.text(454,self.H-38,"KirraSyncAU",15,True,"#f2c14e")
        self.text(454,self.H-54,"kirrasync.au",9,False,"#cbbfff")
        self.rect(0,0,self.W,30,"#241a45"); self.rect(0,30,self.W,2,"#f2c14e")
        self.image("ImWatch",42,4,22,22); self.image("ImSync",68,4,22,22)
        self.text(98,12,"KirraWatch by KirraSyncAU - Syncing Technology for You",8,False,"#cbbfff")
        self.text(500,12,f"Page {len(self.pages)+1}",8,False,"#cbbfff")
    def new_page(self):
        if self.ops: self.pages.append(self.ops)
        self.ops=[]; self.header_footer(); self.y=self.H-100
    def ensure(self,h):
        if self.y-h<52: self.new_page()
    def wrap(self,s,x=42,width=511,size=10,leading=14,bold=False,col="#17102b",bullet=False):
        import textwrap
        chars=max(20,int(width/(size*0.52)))
        lines=textwrap.wrap(_pdf_text(s),chars) or [""]
        for i,line in enumerate(lines):
            self.ensure(leading)
            self.text(x+(12 if bullet else 0),self.y,("- " if bullet and i==0 else "")+line,size,bold,col)
            self.y-=leading
        return self.y
    def heading(self,s):
        self.ensure(34); self.y-=8; self.rect(42,self.y-4,4,20,"#f2c14e")
        self.text(54,self.y,s,15,True,"#3b2566"); self.y-=26
    def bars(self,data,x=42,width=511):
        data=[r for r in data if r.get("c",0)>0][:6]; m=max([r["c"] for r in data],default=1)
        if not data: self.wrap("No chart data yet.",x,width); return
        for i,r in enumerate(data):
            self.ensure(30)
            self.text(x,self.y,str(r["k"])[:52],9); self.text(x+width-50,self.y,str(r.get("label",r["c"])),9,True)
            self.y-=16; self.rect(x,self.y,width,8,"#e7e1ff")
            self.rect(x,self.y,max(3,width*r["c"]/m),8,REPORT_PALETTE[i%len(REPORT_PALETTE)]); self.y-=16
    def donut(self,data,center,x=42):
        import math
        data=[r for r in data if r.get("c",0)>0]; tot=sum(r["c"] for r in data)
        if not tot: self.wrap("No chart data yet.",x); return
        self.ensure(150); cy=self.y-62; cx=x+66; rad=58; start=90
        for i,r in enumerate(data):
            sweep=360*r["c"]/tot; steps=max(2,int(sweep/6)); pts=[f"{cx:.1f} {cy:.1f} m"]
            for j in range(steps+1):
                a=math.radians(start-sweep*j/steps)
                pts.append(f"{cx+rad*math.cos(a):.1f} {cy+rad*math.sin(a):.1f} l")
            col=self._col(REPORT_PALETTE[i%len(REPORT_PALETTE)])
            self.ops.append(f"{col[0]:.3f} {col[1]:.3f} {col[2]:.3f} rg "+" ".join(pts)+" h f")
            ly=cy+44-i*20; self.rect(x+145,ly-2,11,11,REPORT_PALETTE[i%len(REPORT_PALETTE)])
            self.text(x+162,ly,f"{r['k']}  {r['c']} ({round(r['c']/tot*100)}%)",9)
            start-=sweep
        self.circle(cx,cy,34,"#ffffff")
        for j,line in enumerate(str(center).split("\n")):
            self.text(cx-30,cy+4-j*11,line[:14],9,True,"#3b2566")
        self.y-=138
    def build(self):
        if self.ops: self.pages.append(self.ops); self.ops=[]
        objs=[]
        def obj(body):
            if isinstance(body,str): body=body.encode("latin-1","ignore")
            objs.append(body); return len(objs)
        img_ids={}
        for name,fn,iw,ih in (("ImWatch","kirrawatch-logo.jpg",320,320),("ImSync","kirrasync-logo.jpg",320,320),
                              ("ImAgentToken","help-agent-token.jpg",1600,1000),("ImWindowsAgent","help-windows-agent.jpg",1600,1000)):
            try:
                with open(os.path.join(BASE,"assets",fn),"rb") as fh: data=fh.read()
            except OSError: data=b""
            if data:
                img_ids[name]=obj(f"<< /Type /XObject /Subtype /Image /Width {iw} /Height {ih} ".encode()+
                  b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length "
                  +str(len(data)).encode()+b" >>\nstream\n"+data+b"\nendstream")
        xobj=" ".join(f"/{k} {v} 0 R" for k,v in img_ids.items())
        font1=obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        font2=obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        page_ids=[]
        for ops in self.pages:
            stream=("\n".join(ops)).encode("latin-1","ignore")
            cid=obj(b"<< /Length "+str(len(stream)).encode()+b" >>\nstream\n"+stream+b"\nendstream")
            page_ids.append(obj(f"<< /Type /Page /Parent PAGES /MediaBox [0 0 {self.W} {self.H}] "
              f"/Resources << /Font << /F1 {font1} 0 R /F2 {font2} 0 R >> /XObject << {xobj} >> >> /Contents {cid} 0 R >>"))
        pages_id=obj("<< /Type /Pages /Kids ["+" ".join(f"{i} 0 R" for i in page_ids)+f"] /Count {len(page_ids)} >>")
        # fix parent refs now pages object number is known
        for pid in page_ids:
            objs[pid-1]=objs[pid-1].replace(b"/Parent PAGES",f"/Parent {pages_id} 0 R".encode())
        info=obj(f"<< /Title (KirraWatch Weekly Security Report - KirraSyncAU) /Author (KirraSyncAU) "
                 f"/Subject (Enterprise-grade SIEM / SOC, simplified) /Creator (KirraWatch) >>")
        catalog=obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")
        out=bytearray(b"%PDF-1.4\n"); offsets=[]
        for i,body in enumerate(objs,1):
            offsets.append(len(out)); out+=f"{i} 0 obj\n".encode()+body+b"\nendobj\n"
        xref=len(out)
        out+=f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
        for o in offsets: out+=f"{o:010d} 00000 n \n".encode()
        out+=f"trailer\n<< /Size {len(objs)+1} /Root {catalog} 0 R /Info {info} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)

def report_pdf(store,cfg=None):
    d=_report_data(store,cfg); s=d["stats"]; sm=d["summary"]; e8=sm["essential_eight"]; soc=sm["soc"]
    p=_PDF(d["generated"])
    p.text(42,p.y,"Weekly Security Report",24,True,"#241a45"); p.y-=24
    p.wrap(f"Generated {d['generated']} - {d['period']}",size=10,col="#554a7a"); p.y-=6
    col={"green":"#1e7a46","amber":"#b8860b","red":"#e5484d"}.get(sm["status"],"#57439a")
    p.ensure(52); p.rect(42,p.y-34,511,46,"#f4f1ff"); p.circle(66,p.y-11,11,col)
    p.text(86,p.y-6,sm["headline"],15,True,"#241a45")
    p.text(86,p.y-24,f"Action needed? {'YES' if sm['action_needed'] else 'NO'} - {sm['action_text']}",9)
    p.y-=58
    kpis=[("Events 24h",s["events_24h"]),("Blocked",s["blocked_24h"]),("Allowed",s["allowed_24h"]),
          ("Serious 8+",s["critical_24h"]),("Failed logins",s["auth_fail_24h"]),("Open cases",s["open_cases"])]
    p.ensure(72)
    for i,(k,v) in enumerate(kpis):
        x=42+(i%3)*174; yy=p.y-(i//3)*62
        p.rect(x,yy-46,162,54,"#241a45"); p.text(x+12,yy-16,k,9,False,"#cbbfff"); p.text(x+12,yy-40,str(v),22,True,"#f2c14e")
    p.y-=132
    p.heading("Executive summary - plain English")
    for x in sm["what_happened"]: p.wrap(x,bullet=True)
    p.wrap(soc["weekly"]["plain"])
    p.heading("At a glance - charts and numbers")
    p.wrap("Action mix (24h) - blocked = stopped by firewall (good)",bold=True)
    p.donut(s["actions"],f"{round(s['blocked_24h']/max(1,s['events_24h'])*100)}%\nblocked")
    p.wrap("Weekly totals (7 days)",bold=True); p.bars(soc["weekly"]["chart"])
    p.wrap("Asset events by source",bold=True)
    p.donut(soc["assets"]["chart"],f"{len(soc['assets']['items'])}\ndevices")
    p.wrap("Top sources (hostname / IP)",bold=True); p.bars([{"k":r.get("label") or r["k"],"c":r["c"]} for r in s["top_src"][:6]])
    p.wrap("Top destinations (hostname / IP)",bold=True); p.bars([{"k":r.get("label") or r["k"],"c":r["c"]} for r in s["top_dst"][:6]])
    p.wrap("Top ports / services",bold=True)
    p.bars([{"k":str(r["k"]),"c":r["c"]} for r in s["top_dst_ports"]])
    p.wrap("Top countries",bold=True); p.bars(s["top_countries"])
    p.wrap("Top categories (24h)",bold=True); p.bars(s["categories"])
    p.wrap("Severity mix (24h, 8+ = serious)",bold=True)
    p.bars([{"k":f"Severity {r['k']}","c":r["c"]} for r in s["severity"]])
    p.heading("Warnings and suggested actions")
    if sm["warnings"]:
        for w in sm["warnings"]:
            p.wrap(f"{w['level'].upper()} - {w['title']} [{w.get('source','')}]",bold=True,
                   col="#e5484d" if w["level"]=="red" else "#8a6100")
            p.wrap(w["detail"]); p.wrap("Suggested action: "+w["action"],bullet=True); p.y-=6
    else: p.wrap("No warnings. Green means nothing needs your action.")
    p.heading("Where the data came from")
    for x in sm["sources"]:
        p.wrap(f"{x['label']} - {x.get('data_type','')}: {x['c']} events, {x['blocked']} blocked, last received {x.get('last_received','')}",bold=True)
        p.wrap(x.get("meaning",""),bullet=True)
    if not sm["sources"]: p.wrap("No sources yet - point any firewall/router/server syslog 5514 / flow records 2055 here.")
    p.heading("Devices seen (asset inventory)")
    for a in soc["assets"]["items"][:10]:
        p.wrap(f"Hostname: {a.get('hostname') or a['name'] or 'Unknown'}  IP address: {a.get('ip_address') or a['ip']} - {a['source']}: {a['c']} events, {a['blocked'] or 0} blocked, last seen {a['last_seen']}",bullet=True)
    p.wrap("Seen-assets only - full inventory joins with gateway inventory / endpoint agents. Unknown device = check it.",col="#554a7a")
    p.heading("Network health - did the network drop?")
    nh=soc["network"]; p.wrap(nh["verdict"],bold=True); p.wrap("Action: "+nh["action"],bullet=True); p.wrap(nh["pattern"])
    p.wrap("Evidence (timestamps)",bold=True)
    for x in nh["evidence"]: p.wrap(x,bullet=True)
    p.wrap("How KirraWatch found this",bold=True)
    for x in nh["how_found"]: p.wrap(x,bullet=True)
    p.wrap("Check yourself: "+nh["hunt"],col="#554a7a")
    aa=agent_actions_weekly(store)
    p.heading("Agent actions - patches and actions done by agents (7 days)")
    p.wrap(aa["plain"],bold=True)
    p.wrap("Patches applied per device: "+(", ".join(f"{k}: {v}" for k,v in aa["patched_per_device_labelled"].items()) or "none"),bullet=True)
    p.wrap(f"Patch cases auto-closed (verified): {aa['auto_closed_cases']} - Pending patch/vulnerability events: {aa['pending_patch_events']} - Failures/blocked: {aa['failures']} - Reboots waiting: {aa['reboots_waiting_count']} - Consent changes: {aa['consent_changes']} - Agent actions: {aa['total_actions']}",bullet=True)
    for x in aa["pending_actions"]:
        p.wrap(f"Action Needed: {x['agent_label']} reboot waiting {x['age_human']}, Case #{x.get('case_id') or '-'}"+(" (snoozed)" if x.get("snoozed") else ""),bullet=True)
    for r in aa["recent"]: p.wrap(f"{r['ts']} Hostname: {r.get('hostname') or r['device'] or 'Unknown'}  IP address: {r.get('ip_address') or r.get('device_ip') or '-'} {r['action']}/{r['status']}: {r['headline']}",bullet=True)
    p.heading("Essential Eight (ASD) - where you stand")
    p.wrap(e8["overall"])
    partly=sum(1 for c in e8["controls"] if c["status"]=="partly")
    p.donut([{"k":"Partly seen","c":partly},{"k":"No evidence yet","c":8-partly}],f"{partly}/8\npartly seen")
    for c in e8["controls"]:
        p.wrap(f"{c['n']}. {c['name']} [{'PARTLY SEEN' if c['status']=='partly' else 'NO EVIDENCE YET'}] source: {c['source']}",bold=True)
        p.wrap(c["plain"])
        p.ensure(24); p.rect(42,p.y-4,511,10,"#e7e1ff")
        p.rect(42,p.y-4,511*(0.5 if c["status"]=="partly" else 0.03),10,
               "#f2c14e" if c["status"]=="partly" else "#e5484d")
        p.y-=20; p.wrap("Evidence bar = evidence KirraWatch can see (partly = half), not an ASD maturity score.",col="#554a7a")
        p.wrap("Evidence: "+c["evidence"],bullet=True)
        p.wrap("Gap: "+c["gap"],bullet=True); p.wrap("Action: "+c["action"],bullet=True); p.y-=6
    p.wrap("Next: "+e8["next"],bold=True)
    p.wrap("Indicative guide from logs only - not a formal audit, not a maturity-level claim.",col="#554a7a")
    p.heading("Security operations and next steps")
    for k in ("identity","patch","backup"):
        p.wrap(f"{soc[k]['title']} [{soc[k]['source']}]",bold=True); p.wrap(soc[k]["plain"])
        p.wrap("Action: "+soc[k].get("action",""),bullet=True); p.y-=6
    for x in sm["suggestions"]: p.wrap(x,bullet=True)
    p.y-=10; p.ensure(76); p.rect(42,p.y-58,511,68,"#241a45")
    p.image("ImWatch",58,p.y-52,44,44); p.image("ImSync",108,p.y-52,44,44)
    p.text(164,p.y-16,"KirraWatch by KirraSyncAU",14,True,"#f2c14e")
    p.text(164,p.y-34,"Syncing Technology for You - kirrasync.au",9,False,"#ffffff")
    p.text(164,p.y-50,"Concept, idea and project management - Rasel Mahmud",8,False,"#cbbfff")
    return p.build()



# ---------------------------------------------------------------- help centre
HELP_TOPICS=[
 {"id":"overview","title":"Overview — overall status","plain":"Start here. Traffic light, action needed, warnings, sources and charts in plain English.",
  "steps":["Open Overview.","Read traffic light: green = no action, amber = review, red = act now.","Click arrow on a warning to expand explanation and suggested action.","Check Where data came from — source, data type, last received.","If action needed, open a Case so work is tracked.","Resolved/closed/false-alarm/ignored cases leave Action Needed and the warnings list immediately; Reopen brings them back, and new matching events after a resolution also bring the warning back. Click the KirraWatch logo/title at the top from anywhere to return to Overview at the top of the page.",
   "Floating dock (bottom-right, always visible): Menu opens every section from anywhere — Action Needed with its waiting count is first, greyed as Action Needed (0) when nothing waits; the Action button jumps to the pending list; Top arrow appears after scrolling and returns to the top. Close menu with x, tapping outside, or Esc."]},
 {"id":"cases","title":"Cases — track an incident to closure","plain":"A case is a work ticket for one security issue: who owns it, evidence, investigation notes, resolution and closure. Use it when a warning needs follow-up, not for every blocked log.",
  "steps":["Fastest: Events / Hunt (or Investigate evidence) > Create Case on the event row — case is created automatically with evidence, mitigation suggestions and a tickable checklist; if an open case already covers that device/category it opens that instead of duplicating.","Or Cases tab > Create case manually: clear title, severity, assignee, device/source, evidence (event time, IPs, screenshot/report link).","Assign an owner and due date; tick checklist items as you do them.","Investigate: add timeline notes — what you checked, what you found.","Contain/fix: block, scan, patch, change password/MFA, isolate device if unsure.","Record resolution: what was done and how you verified it.","Close only when verified. Reopen if it returns."]},
 {"id":"auto-patch","title":"Auto-patch (Phase 1 sample) — Patch now with consent","plain":"SAMPLE: consent + signed-job flow with a mock executor; nothing is patched on any real device yet. Real patching starts only on a named test device Rasel picks. Essential Eight patching (operating systems/applications), with consent and audit.",
  "steps":["Patch warning (agent named by device: KirraWatch Agent — hostname (IP)) > Investigate > Patch now (sample), or Cases tab > Auto-patch card.","Check packages (dry-run): exact package list is shown before you confirm.","Choose consent per device: patch this once / always security updates / always all updates; ask before reboot stays separate; optional maintenance window.","Confirm it is you — fallback ladder, never a separate master password: 1) passkey if enrolled (Confirm with passkey button); 2) password + authenticator code if TOTP is on; 3) if neither TOTP nor passkey is set up, re-enter your full login credentials (username not case-sensitive, password case-sensitive) — a warning asks you to set up TOTP/passkey (Settings > Security). Failed confirmations lock out like login (5 in 15 minutes); elevation lasts 5 minutes; audit records the method used. Never approve a prompt you did not start.","Save consent & Patch now: a signed, allowlisted job only (apt security/all) — the agent never runs arbitrary commands from the portal.","Patch case auto-creates/links (one open case per device, normalised checklist) and auto-closes ONLY when verified: patch success + re-scan 0 security pending + no reboot waiting + device healthy/reporting. Closed-by records the device agent (verified).","Reboot required? NOT automatic — popup + Action Needed list (badge on Cases tab): Reboot now (Confirm it's you) / Snooze 1h / Tonight / Later / Open Case. Snoozed stays listed, age keeps counting.","Revoke consent anytime in the Auto-patch card; always-consent must be re-confirmed every 90 days.","Every patch/action is logged: Cases tab > Agent Actions log (filter device/action/status/date, plain-English headline, expand for job/consent/packages/result/reboot/case; failed/blocked too) and summarised in the weekly report + PDF with pending reboot age.","Failure/rollback: case stays open assigned with mitigation. Sample needs no rollback. Real runs use apt history + your snapshot/backup; KirraWatch does not promise automatic rollback.","Full guides with screenshots: Help topics End-user guide + Tech SOP below; docs/END-USER-GUIDE.md and docs/TECH-SOP.md in GitHub."]},
 {"id":"end-user-guide","title":"End-user guide — warnings, Patch now, reboot choices","plain":"Plain-English guide with sample screenshots: what warnings mean, consent once vs always, Confirm it's you, dry-run, Cases, Agent Actions log, reboot popup, Action Needed, weekly report, FAQ and what never to approve. SAMPLE: auto-patch patches/reboots nothing real yet.",
  "steps":["Getting around: floating dock bottom-right — Menu (Action Needed count first, greyed at 0), Action button to the pending list, Top arrow after scrolling; close with x/outside/Esc.","Warning: green = no action, amber = review, red = act now. Blocked = stopped (good); serious + allowed = check first. Agent is always named by device.","Investigate first: devices, IPs, timeline, evidence — no manual hunting.","Patch now: choose once (first test/shared) or always security (normal default) or always all (backups only), per device.","Confirm it is you — fallback ladder, never a separate master password: 1) passkey if enrolled (Confirm with passkey button); 2) password + authenticator code if TOTP is on; 3) if neither TOTP nor passkey is set up, re-enter your full login credentials (username not case-sensitive, password case-sensitive) — a warning asks you to set up TOTP/passkey (Settings > Security). Failed confirmations lock out like login (5 in 15 minutes); elevation lasts 5 minutes; audit records the method used. Never approve a prompt you did not start, an unknown device, or share codes/tokens.","Admin policy Require MFA for privileged actions (Settings > Security, recommended ON, sample default OFF): when on and no TOTP/passkey enrolled, always-consent and Reboot now are blocked until MFA is set up; a one-time patch still confirms by re-entering login credentials.","Dry-run: read the exact package list before confirming.","Case checklist ticks as agent works; auto-close only when verified. Still open = a guard (reboot/re-scan/health/failure) needs you.","Reboot popup: Reboot now / Snooze 1h / Tonight / Later / Open Case. Action Needed list + badge keeps waiting items visible with age.","Agent Actions log + weekly report show what agents did, per device, plain English first."]},
 {"id":"tech-sop","title":"Tech SOP — normalised patching process","plain":"Standard process for tech users: warning > Investigate > Case > consent > step-up > dry-run > signed job > verify > auto-close/reboot pending. RACI, consent policy, reboot escalation by age, failure/rollback, weekly audit review, Essential Eight evidence, onboarding/de-enrol, troubleshooting. SAMPLE executor: no real patch/reboot.",
  "steps":["Navigation standard: floating dock Menu/Action/Top on every portal page; Action Needed count badge in dock and first in menu (greyed at 0), both jump to pending list; current section highlighted; hidden in print/PDF.","Flow: triage named device agent, Investigate evidence, one open patch case, smallest consent scope, step-up, dry-run review, signed allowlisted job only (no shell), verify re-scan 0 + healthy, auto-close or reboot pending.","Confirm-it's-you ladder: passkey if enrolled > password+TOTP if TOTP on > full login credential re-entry with no-MFA warning/setup kirraPrompt(username case-insensitive, password case-sensitive); lockout 5 failures/15 min like login; 5-minute elevation; audit records method. Admin policy Require MFA for privileged actions (Settings > Security; default OFF sample, ON recommended): blocks always-consent enable/change + Reboot now until TOTP/passkey enrolled; one-time patch still credential re-entry. Never a separate master password.","RACI: tech/admin responsible+accountable for consent/step-up/failure review; device owner accountable for shared-device consent + reboot timing; agent executes/logs.","Consent: per-device, 90-day re-confirm, revoke anytime, once consumed, window recorded. Key revoke/rotate on compromise or staff change.","Reboot escalation: <4h normal, 4-24h owner window same day, 1-3d escalate + due date, >3d patching exception in weekly report.","Failure: case stays open assigned; check online/disk/locks/apt history; rollback = pre-patch snapshot/backup, no automatic rollback promise.","Weekly: Agent Actions failures, Action Needed age, auto-closed spot-check, consent changes, report filed as Essential Eight patching evidence.","Onboard: friendly hostname first, existing token, verify KirraWatch Agent — hostname (IP), consent + window, dry-run/once first. De-enrol: revoke consent + key, remove agent/config, confirm reporting stops, annotate cases.","Troubleshooting table and normalised checklists: docs/TECH-SOP.md in GitHub."]},
 {"id":"events","title":"Events / Hunt — search the logs","plain":"Search raw security diary messages. Blocked = stopped (good). Allowed + serious = check first.",
  "steps":["Events / Hunt tab.","Search device name, IP, disconnected, dhcp, wan, or threat name.","Filter action/vendor/severity/country/port.","Create Case button on any event row: auto-creates a case with evidence + mitigation checklist (duplicate open case is opened instead).","Export CSV/JSON as evidence if needed."]},
 {"id":"report","title":"Report — visual summary, detailed report and PDF","plain":"Report tab is at a glance: status, big numbers, donut/bar charts (action mix, weekly totals, categories, Essential Eight), Network Health chart and all 8 Essential Eight controls expanded with evidence bars. Detailed formatted version opens in a new tab or as PDF.",
  "steps":["Every window adapts to your screen size: wide screens stretch charts/tables with no dead gaps, narrow screens stack panels, submenus scroll sideways and tables scroll instead of compressing.","Report tab > Report: read status + KPI numbers first, then donut/bar charts.","Essential Eight panel: donut + bars, every control expanded (evidence, gap, action, source). Evidence bar is not a maturity score.","Open detailed report (new tab) for the full formatted report, or Open PDF (new tab) to view the PDF in the browser.","Download PDF for board/management filing.","Review action list weekly; create Cases for open actions."]},
 {"id":"network","title":"Network Health — did the network drop?","plain":"Checks silent gaps (possible WAN/ISP/gateway), client disconnect clusters and DHCP/session patterns.",
  "steps":["Report tab > Network health, or Overview SOC panel.","Read verdict and evidence timestamps.","Click Show disconnect logs to verify in Events/Hunt.","Follow action: check gateway WAN, AP roaming, DHCP lease, ISP."]},
 {"id":"essential-eight","title":"Essential Eight — where you stand","plain":"ASD Essential Eight indicative guide from logs. Not a formal audit or maturity claim.",
  "steps":["Overview or Report > Essential Eight: donut/bar at a glance, all 8 controls expanded in Report.","Read each control: evidence bar, evidence, gap, action, source.","Create Cases for gaps with owners/dates.","Re-check after agents/Wazuh/backup evidence joins."]},
 {"id":"universal-logs","title":"Universal logs — any firewall, router or server","plain":"KirraWatch monitors any firewall, router, switch, server, NAS or application log in plain English — Investigate, Cases, Agent Actions, auto-patch and weekly report work the same for every source. Formats auto-detect; unknown messages are stored raw and searchable, never dropped.",
  "steps":["Syslog (most devices): point the sender at KirraWatch IP, UDP or TCP port 5514. RFC3164 and RFC5424 both work; CEF, LEEF, key=value, JSON, XML and CSV inside syslog auto-detect.","Traffic flow: NetFlow/IPFIX to UDP 2055, sFlow to UDP 6343 (sampled = estimate). Device status: SNMP traps to UDP 1162 (community string never stored).","Categories recognised automatically: firewall, DNS, DHCP, VPN, RADIUS/login, web/proxy/WAF, email gateway, antivirus/EDR, intrusion detection, Windows/Linux device logs.","API/webhook/file import: POST JSON, NDJSON, CSV (with or without header), XML or plain log lines to /api/ingest or /api/ingest/file with header X-KirraWatch-Token (ingestion.api_token, or the agent token). Response counts received events by format and category.","Every event is normalised to one schema: device, user, source/destination IP and port, action, category, severity, format and a plain-English explanation — plus the original raw message for evidence.","Safety: LAN only, never port-forward receiver ports. Optional ingestion.allowed_sources (IPs/CIDRs) restricts senders; per-sender rate limit stops one noisy device flooding the database.","Check it worked: Overview > Where data came from shows the new source with recent last-received; Events/Hunt search finds device, user, category, format or raw text."]},
 {"id":"sources","title":"Data sources — where data came from","plain":"Syslog = security diary. Flow records = traffic summary like a phone bill. Endpoint alerts = computer evidence. KirraWatch Agent = device health direct. Unknown format = stored raw, still searchable.",
  "steps":["Overview > Where data came from.","Check last received is recent for each source.","Click What is this? for plain meaning.","No data: check sender IP/port/firewall and test event."]},
 {"id":"integrations","title":"Integrations — universal receiver, endpoint manager, Agent","plain":"Connect sources once; KirraWatch explains findings centrally. Headline function first: any firewall/router/server log, plain English.",
  "steps":["Any firewall/router/server: syslog to KirraWatch IP port 5514 (UDP/TCP); flow collector port 2055; sFlow 6343; SNMP traps 1162.","Endpoint security manager: manager forwards alerts to webhook/syslog — see Integrations guide.","KirraWatch Agent: install on Windows/Linux/macOS, server URL + token.","Send test, confirm source card updates."]},
 {"id":"agent-install","title":"KirraWatch Agent — Windows EXE/MSI install + token","plain":"Install the Windows agent with the existing token. Server for this deployment: http://192.168.11.29:8767. Do not generate a new token for a normal install, or installed agents stop reporting until updated.",
  "steps":["Find token: sign in as KirraWatch admin > Integrations tab > KirraWatch — main settings (first panel) > KirraWatch Agent — direct data.","Type the admin password > Show existing agent token > Copy token. It auto-hides after 60 seconds; click Hide after pasting. Never share it in chat, email or screenshots.","Run KirraWatchAgent-Setup-0.2.0.exe OR KirraWatchAgent-0.2.0.msi. If SmartScreen warns because the build is unsigned, use More info > Run anyway only for your trusted KirraWatch build.","Installer server address: http://192.168.11.29:8767 (not the old VM .9 address).","Paste the existing token into Agent token > Next > Install > Finish. Leave blank only if configuring later.","Verify: portal Overview > Where data came from shows KirraWatch Agent with recent last received; Asset inventory shows the Windows hostname. If missing, check server/token, Windows scheduled task KirraWatch Agent, and that the PC can reach 192.168.11.29:8767.","Moving server later: no reinstall needed — update server/token in agent setup/config and restart the agent/task."]},
 {"id":"intel","title":"Threat Intel & Rules","plain":"Known-bad IPs/CIDRs and alert rules (scan, brute force, beaconing, block spike).",
  "steps":["Add trusted intel IPs/CIDRs only.","Tune thresholds to reduce noise.","Review alerts; open Case for real hits."]},
 {"id":"security","title":"Security — HTTPS, 2FA, passkey, KirraNAS SSO","plain":"KirraWatch has its own CA for HTTPS. Trust it once, use hostname (passkeys do not work on IP), enable authenticator 2FA and/or passkey. In KirraNAS, landing-page login + signed SSO headers sign you in; local login remains fallback.",
  "steps":["Settings > Security > Download KirraWatch CA certificate; trust it on device.","Add KirraWatch hostname in your router/DNS/hosts pointing to KirraWatch IP.","Open https://hostname:9443/ - no warning after CA trust.","Settings > Security: admin password > Set up 2FA > add secret to authenticator > enter code > Enable 2FA > save recovery codes offline.","Register passkey on HTTPS hostname; login page > Login with passkey.","Confirm-it's-you ladder for privileged actions (patch/always-consent/reboot): passkey if enrolled, else password + TOTP if TOTP on, else re-enter full login credentials with a warning to set up MFA. No separate master password. Lockout like login, 5-minute elevation, audit method.","Admin policy Require MFA for privileged actions (this Security card; recommended ON, sample default OFF): when on and no TOTP/passkey enrolled, always-consent and Reboot now stay blocked until MFA is set up; one-time patch still works with credential re-entry.","KirraNAS: landing page login first, KirraWatch opens by SSO; direct local login still works if KirraNAS down."]},
 {"id":"notifications","title":"Notifications — email, Telegram, webhook, weekly report","plain":"Get alerts and the weekly report where you already are: email (SMTP), Telegram bot, or generic webhook for Discord/Slack/Teams/n8n. WhatsApp planned via official Business API only.",
  "steps":["Settings > Notifications. Email: pick Gmail/Microsoft/custom preset, enter username + App Password (Gmail: Google Account > Security > App passwords, 2-Step Verification on — never your normal password), recipients, Send test email.","Telegram: message @BotFather > /newbot > copy bot token; message your bot once; chat ID from @userinfobot; paste both, Send test. Weekly report arrives as a PDF document.","Webhook: paste Discord/Slack/Teams/n8n incoming-webhook URL; optional secret signs messages (X-KirraWatch-Signature). Send test.","Tick events: critical alert, Action Needed, case created/closed, patch done/failed, weekly report. Set weekly day/time + channels; weekly PDF attaches to email/Telegram, webhook gets summary + link.","Secrets are encrypted, never shown again, never logged; changing a secret asks Confirm it's you. Queue retries with backoff, dedupe + rate-limit stop spam; every send/failure is in Agent Actions (plain + tech detail)."]},
 {"id":"os-logs","title":"OS Logs — Windows/Linux/macOS live, mobile import","plain":"One OS Logs menu for every device timeline in plain English: Event ID/subsystem explained, search user/device/category, Investigate and Create Case from any row, weekly OS summary.",
  "steps":["OS Logs tab (or floating dock Menu > OS Logs). Filter OS/device/category, search user, hostname or Event ID (for example 4625 failed logon).","Windows: agent captures Security/System/Application/Setup/PowerShell/Defender/Firewall/RDP/Task Scheduler/Windows Update channels with RecordId bookmark — no duplicates.","Linux: agent captures journald/auth/sudo/SSH/kernel/systemd/package/cron/firewall with cursor bookmark.","macOS: agent captures Unified Log auth/install/crash/network; Apple may redact private values as <private> — that is macOS hiding it.","Android/iOS honest limit: import bugreport/logcat or sysdiagnose/logarchive text/ndjson + device health. Mobile sandboxes do not stream full system logs live.","Serious row: Investigate first, then Create Case — evidence, mitigation and checklist are filled for you."]},
 {"id":"ticketing","title":"Ticketing — send to your own ticketing system","plain":"Job complete, case created/closed, critical and weekly OS logs can email/webhook your own ticketing system with your subject/body template and PDF/CSV attachment. Reuses Notifications SMTP; queue, retry and Agent Actions logging included.",
  "steps":["Settings > Notifications: set up SMTP first (App Password), then Settings > Ticketing: turn on, ticketing recipients and/or webhook URL.","Tick events: job complete, case created, case closed, critical, weekly OS logs. Edit subject/body templates — variables {event} {case} {device} {plain} {tech} {portal} {severity}.","Choose attachment none/PDF report/CSV OS logs, set weekly day/time, Save, Send ticketing test, confirm your ticketing system received it.","Check Agent Actions for plain-English send/failure detail; failures retry with backoff, dedupe stops spam."]},
 {"id":"iso","title":"ISO install + shell banner (sample scaffold)","plain":"KirraWatch ISO on the same Debian base as KirraNAS: KirraWatch default main app, optional Wazuh/KirraNAS/Backup/Gate/NVR user choice, first-boot shell banner with logo, version, hostname and portal IP. No ISO published yet — use the one-command installer until SHA256 + VM test pass.",
  "steps":["Boot ISO (when released), read the shell banner portal IP.","Open portal, setup wizard creates your admin — no default password.","Settings > Security: enable TOTP 2FA and/or passkey.","Point syslog 5514 / flow 2055 senders at the banner IP; enrol agents from Integrations.","Optional apps stay off unless you select them in iso/apps.conf."]},
 {"id":"windows-installer","title":"Windows GUI installer — native service, no Docker/WSL (sample)","plain":"KirraWatch on Windows with no Docker and no Linux experience: GUI wizard checks the PC, folders, admin, firewall LAN tickboxes, installs the KirraWatchServer service, health-checks and opens the portal. Tray app for Open/Status/Restart/Logs/Update/Backup.",
  "steps":["Run KirraWatchServer-Setup as admin. Unsigned sample: SmartScreen More info > Run anyway, only for a trusted build.","Wizard: 1 Checking this PC (Windows/RAM/disk/ports) 2 Folders (Program Files + ProgramData, data kept on upgrade) 3 Admin login (hashed) 4 Firewall LAN-only tickboxes portal 8767/HTTPS 9443/syslog 5514/flow 2055/sFlow 6343/SNMP 1162, optional enrol this PC as agent 5 Install service + health + open portal.","Finish: Settings > Security trust CA, enable TOTP/passkey. Point firewall syslog at this PC:5514. Never port-forward.","Tray icon: Open KirraWatch, Status, Restart service, Logs, Update, Backup. Upgrade keeps data; uninstall asks delete-data (silent keeps unless KIRRA_DELETE_DATA=1).","WSL is optional advanced only, not default — native service is the smooth route."]},
 {"id":"apps","title":"Installed Apps — unused/rubbish suggestions, you confirm","plain":"Agent lists installed apps with size, publisher, version, install/last-used, start-up and install location; KirraWatch scores likely unused/rubbish with reasons and reclaimable MB. It never auto-uninstalls. Each row Action menu: Investigate app, Create Case, Search Events/OS Logs, Copy details, Keep/Ignore/Review later, Check update, and Update/Uninstall/startup-toggle/open-location only with consent + Confirm-it's-you as signed allowlisted sample jobs (nothing really changes until the real executor is enabled on a named test device).",
  "steps":["Apps tab (or floating dock Menu > Apps). Filter device/status/min score, search app/publisher.","Read score + reasons: not used 180+ days, large, starts at logon, duplicate version, bundled toolbar/trial/cleaner name, unknown publisher.","Decide each app: Keep dismisses suggestion, Ignore hides it for that device, Review later parks it, Remove confirmed records your decision (uninstall in Windows/Linux/macOS yourself; KirraWatch does not remove software).","Before taking a disk image: work the list top-down, check reclaimable MB, uninstall confirmed apps, restart, re-run agent inventory and confirm the list shrank.","Every decision is audited and logged in Agent Actions; agent re-reports preserve your decision."]},
 {"id":"alert-decisions","title":"Alert decisions — Confirm, False alarm, Ignore/suppress","plain":"Expected red kirraAlert(for example an endpoint-manager/Wazuh login you recognise)? Confirm it is real, mark False alarm, or Ignore/suppress matching alerts by rule, device, category or device+category for an expiry. Events stay stored/searchable; Resolve/Reopen manage the case.",
  "steps":["Cases tab > Alert decision card. Enter Case # if you have one, or Rule/Device/Category from the alert.","Confirm = real, case stays open for fix/verification. False alarm = not real, suppress matching alerts. Ignore/suppress = expected noise, hide matching alerts until expiry.","Choose the narrowest scope that fits (device+category beats category alone) and a short expiry (default 30 days) so real problems resurface.","Reason in plain English, for example Expected admin login from office PC. Decision + reason go to case timeline, audit and Agent Actions.","Remove a suppression in the active rules list to see matching alerts again immediately. Suppression never deletes events."]},
 {"id":"log-forwarder","title":"Log Forwarder — receive once, fan-out to many SIEM/SOC","plain":"Many gateways/firewalls allow only one SIEM/syslog destination. Point that one destination at KirraWatch; KirraWatch stores/analyses and forwards a filtered copy to many SIEM/SOC destinations as syslog, CEF, JSON or signed webhook, with queue, retry and rate limits.",
  "steps":["Gateway/firewall: set its single SIEM/syslog destination to KirraWatch IP port 5514 (UDP/TCP), NetFlow/IPFIX to 2055. Confirm events arrive in Overview/Events first.","Settings > Log Forwarder: turn on, Add destination per SIEM/SOC (name, format syslog/CEF/JSON/webhook, protocol UDP/TCP/TLS/HTTPS, host/port or webhook URL).","Filter each destination: min severity, categories, vendors, actions (blank = all), rate per minute. Save, then Send test and confirm arrival in that SIEM.","Queue + retry: failed sends retry 1/2/4/8 minutes, max 5, deferred (not dropped) at rate limit; every test/failure and queue status shows in Agent Actions/settings.","API note: gateway APIs usually provide device/client inventory, names and health — not the full event log. Events are push syslog/flow, so receive-once relay is the reliable way to feed a second SIEM; API polling can enrich names only.","Keep destinations LAN/VPN or TLS/webhook HTTPS; webhook secret encrypted, changing it needs Confirm it's you. Never port-forward KirraWatch itself."]},
 {"id":"comparison-trial","title":"Comparison / trial mode — beside your existing provider","plain":"Keep your existing SIEM/SOC in production and run KirraWatch in parallel on the same events: relay in the middle, provider collector tee, SPAN/flow duplicate, or API poll (inventory/health only). Compare side by side — coverage, plain English, time to investigate, Cases, false alarms, weekly report — with no production disruption and a one-setting rollback.",
  "steps":["Pick a feed: A relay in the middle (gateway one destination to KirraWatch, Log Forwarder copy to your provider — test provider parsing first, rollback is pointing the gateway back), B provider collector tee (production untouched), C SPAN/flow duplicate (passive metadata, sFlow sampled), D API poll (device/client names and health enrichment only, not the full event log).","Trial read-only for 2-4 weeks: no firewall/blocking/auto-patch changes from KirraWatch, LAN-only receivers, allowlist senders, retention agreed.","Compare the same events and window: counts by category/device/severity, ingestion lag, duplicates/gaps explained.","Stopwatch the same alert both sides: which device/user, blocked or allowed why, evidence, Create Case with checklist, mark expected login False alarm with scope/expiry.","Weekly: manager reads both weekly reports; record false-alarm count, Agent Actions, Essential Eight standing, admin effort and cost.","Decide with the scorecard in docs/COMPARISON-TRIAL.md: provider only, both together, or migrate later — exit removes the tee/relay and trial data."]},
 {"id":"dropdowns","title":"Grouped searchable dropdowns — type or pick","plain":"Device, category, user/Event ID, Apps status/score, Agent Actions and Patching fields are searchable dropdowns grouped to stay short (devices by OS + reporting/recent/stale), with live counts, an All option, recent/favourite in this browser, and free text if a value is not listed yet. Options build automatically from live data — no list to maintain.",
  "steps":["Click a Device/Category field and type part of the name — matching grouped suggestions with counts appear.","Pick a suggestion, or choose All devices/All categories to clear the filter.","Star (☆) a value you use often to favourite it; recent picks show first next time (saved in this browser only).","Not listed yet? Type it anyway — free text still searches. New devices/categories appear automatically once KirraWatch sees them.","Patching: picking a device also sets its platform (Windows/Linux) and IP for the dry-run."]},
 {"id":"action-window","title":"Floating action window — progress, result, next steps","plain":"Any Apps or Patch command that makes you wait opens a floating window in the portal with a progress bar, current step, plain log, the result, and next-step options. Minimise keeps a small header to reopen and check status; Close dismisses it and the result stays in Agent Actions.","steps":["Apps > Action > Check update (or Update/Uninstall/Investigate/Create Case): the floating window opens immediately — watch progress %, step and log.","When done, read the result in the window and pick a next step, for example Update... if an update is available, or Agent Actions / Cases.","Minimise (-) to keep working elsewhere; click the minimised header to reopen and check status. Close (x) when finished.","Patching dry-run, Patch now and Revoke consent report in the same window. Sample actions are labelled sample and change nothing real."]},
 {"id":"submenus","title":"Submenus — one panel at a time, every tab","plain":"Every menu tab uses the same neat left submenu (Settings style): Overview Summary/Warnings/Activity/Network, Events Search/Export, OS Logs Timeline/Weekly/Import, Apps List/Action/Investigate, Cases, Agent Actions Log/Weekly, Patching Dry-run/Consent, Report, Threat Intel, Integrations, Help topics and Settings. One panel at a time; last choice remembered; mobile scrolls sideways.",
  "steps":["Open any tab, pick a section in the left submenu.","Only that panel shows — nothing everywhere.","Help search filters the Help submenu and opens the first match; ? buttons jump straight to the topic.","On mobile the submenu scrolls sideways at the top."]},
 {"id":"dashboard","title":"Dashboard — your widgets, your layout","plain":"Dashboard tab (next to Overview) is your own page: pick widgets (status, Action Needed, events, blocked, warnings, timeline, categories, devices, countries, Essential Eight, weekly summary), drag them into your order, resize wider/taller, remove or add widgets, and save the layout. Full-width portal: panels use the whole screen, no black space.",
  "steps":["Open 📊 Dashboard.","Click ✏ Edit layout.","Drag a widget to move it; −/+ makes it narrower/wider; ↕ taller/shorter; × removes it.","Add widget from the dropdown, then 💾 Save layout (saved in this browser).","↺ Reset returns to the default layout."]},
 {"id":"themes","title":"Themes — Purple, White, Kirra, Midnight, Ocean",
  "plain":"Theme picker in the top header: Purple (default), White, Kirra (clean light with purple accent), Midnight and Ocean. Your choice is saved in this browser and applied automatically next visit. Same theme standard across all Kirra apps.",
  "steps":["Pick a theme from the Theme dropdown in the top header.","It applies immediately and is saved in this browser.","Pick Purple (default) to return to the original KirraWatch look."]},
 {"id":"settings","title":"Settings — submenu","plain":"Left submenu: General, Notifications, Ticketing, Log Forwarder, Security, Log Receiver — one panel at a time. Change one thing, test, record in a Case/change note.",
  "steps":["Settings tab, pick a section in the left submenu.","Change, save, send test event.","Confirm Overview still receiving."]},
]
def help_html():
    esc=lambda x: html.escape(str(x))
    HELP_SHOTS={
      "overview":[("help-12-floating-menu.png","Sample screenshot: floating dock Menu/Action/Top with menu open, Action Needed (1) first with badge, Overview highlighted")],
      "auto-patch":[("help-03-patch-consent.png","Sample screenshot: Patch now consent choices once/always for KirraWatch Agent — ashi-VM-mint (192.168.11.9)"),
                    ("help-05-dry-run.png","Sample screenshot: dry-run exact package list before confirm"),
                    ("help-06-case-checklist.png","Sample screenshot: patch case normalised checklist, waiting reboot"),
                    ("help-04-confirm-its-you.png","Sample screenshot: Confirm it's you — passkey or password + authenticator code"),
                    ("help-11-no-mfa-fallback.png","Sample screenshot: no TOTP/passkey fallback — re-enter full login credentials, setup warning, Require MFA policy note"),
                    ("help-08-reboot-popup.png","Sample screenshot: reboot confirmation popup with Reboot now, Snooze 1h, Tonight, Later, Open Case"),
                    ("help-13-windows-patch.png","Sample screenshot: Windows KB dry-run for HomeHUB with disk precheck low-space warning and restore point note")],
      "end-user-guide":[("help-01-warning.png","Sample screenshot: amber patch warning naming the device agent, Investigate callout"),
                    ("help-02-investigate.png","Sample screenshot: investigation evidence with device agent label and Patch now"),
                    ("help-03-patch-consent.png","Sample screenshot: consent once vs always per device"),
                    ("help-04-confirm-its-you.png","Sample screenshot: Confirm it's you step-up, masked password and authenticator fields"),
                    ("help-11-no-mfa-fallback.png","Sample screenshot: no TOTP/passkey fallback — re-enter full login credentials with setup warning"),
                    ("help-05-dry-run.png","Sample screenshot: dry-run exact packages openssl, linux-image-generic, curl"),
                    ("help-06-case-checklist.png","Sample screenshot: patch case checklist ticked and waiting reboot"),
                    ("help-07-agent-actions.png","Sample screenshot: Agent Actions log plain-English headlines per device agent"),
                    ("help-08-reboot-popup.png","Sample screenshot: reboot popup choices"),
                    ("help-09-action-needed.png","Sample screenshot: Action Needed list with waiting age and badge"),
                    ("help-10-weekly-report.png","Sample screenshot: weekly report Agent actions section"),
                    ("help-12-floating-menu.png","Sample screenshot: floating menu dock, Action Needed (1) first, Top arrow, current section highlighted"),
                    ("help-13-windows-patch.png","Sample screenshot: Windows Update KB list, disk precheck, winget separate consent")],
      "tech-sop":[("help-01-warning.png","Sample screenshot: warning triage naming device agent"),
                    ("help-02-investigate.png","Sample screenshot: investigation evidence before patching"),
                    ("help-06-case-checklist.png","Sample screenshot: normalised patch checklist and auto-close guards"),
                    ("help-07-agent-actions.png","Sample screenshot: Agent Actions audit log"),
                    ("help-09-action-needed.png","Sample screenshot: Action Needed queue age escalation"),
                    ("help-11-no-mfa-fallback.png","Sample screenshot: no-MFA credential re-entry fallback and Require MFA policy"),
                    ("help-10-weekly-report.png","Sample screenshot: weekly Essential Eight patching evidence"),
                    ("help-12-floating-menu.png","Sample screenshot: floating dock navigation standard, Action Needed badge first in menu"),
                    ("help-13-windows-patch.png","Sample screenshot: Windows patch SOP dry-run KB/size/reboot, disk block, restore point"),
                    ("help-14-build-windows.png","Sample screenshot: one-command desktop build EXE+MSI with SHA256 verification")],
      "agent-install":[("help-14-build-windows.png","Sample screenshot: Build-KirraWatchAgent.cmd one-command desktop build, outputs verified SHA256"),
                    ("help-13-windows-patch.png","Sample screenshot: Windows patch dry-run after install, disk precheck warning")],
      "cases":[("help-06-case-checklist.png","Sample screenshot: patch case checklist, auto-close only when verified")],
      "report":[("help-10-weekly-report.png","Sample screenshot: weekly report Agent actions section")],
      "universal-logs":[("help-16-universal-logs.png","Sample screenshot: universal log receiver — any firewall/router/server log, auto-detect formats, normalised plain-English events, unknown raw kept searchable")],
      "sources":[("help-16-universal-logs.png","Sample screenshot: universal log sources and receiver ports, sample data")],
      "notifications":[("help-15-notifications.png","Sample screenshot: Settings Notifications email Telegram webhook weekly report, secrets masked")],
      "os-logs":[("help-17-os-logs.png","Sample screenshot: OS Logs timeline Windows Linux macOS Android plain English with Investigate and Create Case")],
      "ticketing":[("help-17-os-logs.png","Sample screenshot: OS Logs weekly summary and ticketing email/webhook settings summary")],
      "windows-installer":[("help-19-windows-server-installer.png","Sample screenshot: Windows GUI installer wizard checks folders admin firewall LAN service health tray")],
      "apps":[("help-20-apps-alerts-forwarder.png","Sample screenshot: Installed Apps suggestions with scores/reasons/decisions, alert Confirm/False alarm/Ignore, Log Forwarder destinations")],
      "alert-decisions":[("help-20-apps-alerts-forwarder.png","Sample screenshot: alert decision Confirm False alarm Ignore suppress scope expiry")],
      "log-forwarder":[("help-20-apps-alerts-forwarder.png","Sample screenshot: Log Forwarder receive once fan-out syslog CEF JSON webhook destinations queue test")],
      "comparison-trial":[("help-20-apps-alerts-forwarder.png","Sample screenshot: Log Forwarder relay and alert decisions used in parallel comparison trial")],
      "dropdowns":[("help-24-dropdowns.png","Sample screenshot: grouped searchable device dropdown by OS and reporting status, counts, All devices, favourites, free-text fallback")],
      "submenus":[("help-27-submenus.png","Sample screenshot: Help left submenu with Submenus topic selected, one panel at a time, every tab same structure")],
      "iso":[("help-18-iso-first-boot.png","Sample screenshot: ISO first-boot shell banner logo version hostname portal IP")],
    }
    def shots(t):
        out=""
        for fn,alt in HELP_SHOTS.get(t["id"],[]):
            out+=(f"<figure><img src=/{fn} alt='{esc(alt)}' loading=lazy "
                  f"style='width:100%;border-radius:12px;border:1px solid #57439a'>"
                  f"<figcaption><small>{esc(alt)}. Mock data only.</small></figcaption></figure>")
        if t["id"]!="agent-install": return out
        return out+("<figure><img src=/help-agent-token.jpg alt='Show existing agent token in KirraWatch Integrations, token masked' style='width:100%;border-radius:12px;border:1px solid #57439a'>"
                "<figcaption><small>Sample screenshot: Integrations &gt; KirraWatch Agent &gt; admin password &gt; Show existing agent token &gt; Copy token &gt; Hide. Token masked.</small></figcaption></figure>"
                "<figure><img src=/help-windows-agent.jpg alt='Windows KirraWatch Agent installer server and token steps, token masked' style='width:100%;border-radius:12px;border:1px solid #57439a'>"
                "<figcaption><small>Sample screenshot: Windows EXE/MSI installer. Server http://192.168.11.29:8767, paste existing token, Next, Install, Finish, verify hostname in portal. Token masked.</small></figcaption></figure>")
    cards="".join(f"<div class=card id=help-{t['id']}><h3>{esc(t['title'])}</h3><p>{esc(t['plain'])}</p><ol>"
      +"".join(f"<li>{esc(x)}</li>" for x in t["steps"])+"</ol>"+shots(t)+"</div>" for t in HELP_TOPICS)
    about=("<div class=card id=help-about><h3>About KirraWatch</h3><p>Version <b>__APP_VERSION__</b> · Build __APP_VERSION__</p><p>Concept, idea and project management — <b>Rasel Mahmud</b> (founder). Developers: Ashi and Arizrah. MIT © Rasel Mahmud. Copyright contact: <a href=\"mailto:KirraSyncAU@gmail.com\">KirraSyncAU@gmail.com</a>.</p><p>🌐 GitHub: <a href=\"https://github.com/KirraSyncAU/KirraWatch\" target=_blank rel=noopener>github.com/KirraSyncAU/KirraWatch</a><br>🏢 KirraSyncAU: <a href=\"https://github.com/KirraSyncAU\" target=_blank rel=noopener>github.com/KirraSyncAU</a><br>📦 Releases / updates: <a href=\"https://github.com/KirraSyncAU/KirraWatch/releases\" target=_blank rel=noopener>github.com/KirraSyncAU/KirraWatch/releases</a><br>📜 Changelog: <a href=\"https://github.com/KirraSyncAU/KirraWatch/blob/main/CHANGELOG.md\" target=_blank rel=noopener>CHANGELOG.md</a><br>🐛 Report an issue: <a href=\"https://github.com/KirraSyncAU/KirraWatch/issues\" target=_blank rel=noopener>github.com/KirraSyncAU/KirraWatch/issues</a></p><p><button type=button onclick=\"kirraCopySysInfo('KirraWatch','__APP_VERSION__',this)\">Copy system info</button> <span class=muted>Version, host, browser and timezone only — no passwords, tokens or secrets.</span></p><script>function kirraCopySysInfo(app,ver,btn){const info=[app+' '+ver,'Build: '+ver,'Host: '+location.host,'Browser: '+navigator.userAgent,'Platform: '+(navigator.platform||''),'Language: '+navigator.language,'Screen: '+screen.width+'x'+screen.height,'Timezone: '+(Intl.DateTimeFormat().resolvedOptions().timeZone||''),'Copied: '+new Date().toISOString(),'(no passwords, tokens or secrets included)'].join('\n');const done=()=>{if(btn){btn.textContent='Copied system info';setTimeout(()=>btn.textContent='Copy system info',2000)}};const showBox=()=>{let ta=document.getElementById('kirraSysInfoBox');if(!ta){ta=document.createElement('textarea');ta.id='kirraSysInfoBox';ta.readOnly=true;ta.rows=8;ta.style.width='100%';btn.parentNode.appendChild(ta)}ta.value=info;ta.select();try{document.execCommand('copy');done()}catch(e){}};if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(info).then(done).catch(()=>showBox())}else{showBox()}}</script></div>")
    return cards+about
def help_pdf():
    p=_PDF(datetime.now().astimezone().strftime("%d %B %Y"))
    p.text(42,p.y,"How-to Guide and SOP",24,True,"#241a45"); p.y-=26
    p.wrap("KirraWatch Help Centre - step-by-step instructions and standard operating procedures. Plain English for users, managers and board members.",col="#554a7a")
    for t in HELP_TOPICS:
        p.heading(t["title"]); p.wrap(t["plain"])
        for i,x in enumerate(t["steps"],1): p.wrap(f"Step {i}: {x}",bullet=True)
        if t["id"]=="agent-install":
            for img,cap in (("ImAgentToken","Screenshot: Show existing agent token (admin password, Copy, Hide). Token masked."),
                            ("ImWindowsAgent","Screenshot: Windows EXE/MSI installer - server http://192.168.11.29:8767, paste existing token. Token masked.")):
                p.ensure(352); p.wrap(cap,size=9,bold=True,col="#554a7a")
                p.image(img,42,p.y-319,511,319); p.y-=333
    p.heading("Standard Operating Procedure - daily / weekly")
    for x in ["Daily: check Overview traffic light; red/amber warnings get a Case owner same day.",
              "Investigate with Events/Hunt evidence; record timeline notes in the Case.",
              "Contain first if unsure: isolate device, block destination, reset credentials/MFA.",
              "Close only after verification; record resolution and evidence.",
              "Weekly: Report PDF to management; review open Cases, Network Health, Essential Eight gaps.",
              "Monthly: test backup restore, review assets/unknown devices, patch agents, rotate tokens if staff change."]:
        p.wrap(x,bullet=True)
    p.y-=10; p.ensure(76); p.rect(42,p.y-58,511,68,"#241a45")
    p.image("ImWatch",58,p.y-52,44,44); p.image("ImSync",108,p.y-52,44,44)
    p.text(164,p.y-16,"KirraWatch by KirraSyncAU",14,True,"#f2c14e")
    p.text(164,p.y-34,"Syncing Technology for You - kirrasync.au",9,False,"#ffffff")
    p.text(164,p.y-50,"Concept, idea and project management - Rasel Mahmud",8,False,"#cbbfff")
    return p.build()

# ---------------------------------------------------------------- web UI
PAGE = '<!doctype html><html><head><meta charset=utf-8><title>KirraWatch — SIEM</title>\n<link rel=icon href=/icon.webp><meta name=viewport content="width=device-width,initial-scale=1">\n<style>\n*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#17102b;color:#f4f1ff;margin:0}\nheader{display:flex;gap:14px;align-items:center;padding:14px 20px;background:linear-gradient(90deg,#241a45,#3b2566);border-bottom:2px solid #f2c14e;position:sticky;top:0;z-index:5}\nheader img{width:46px;height:46px;border-radius:11px}h1{margin:0;color:#f2c14e;font-size:26px}.sub{color:#cbbfff;font-size:13px}\nnav{display:flex;gap:8px;flex-wrap:wrap;padding:12px 20px 0;max-width:100vw}nav button{white-space:nowrap}@media(max-width:900px){nav{flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;padding-bottom:8px;scrollbar-width:thin}nav button{flex:0 0 auto}}nav button,.btn{background:#2d1f57;color:#fff;border:1px solid #57439a;border-radius:10px;padding:9px 14px;cursor:pointer}\nnav button.on{background:#f2c14e;color:#241a45;font-weight:700}main{padding:16px clamp(14px,1.6vw,34px) 40px;width:min(2560px,100%);margin:auto}\n.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,155px),1fr));gap:12px}.card{background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:15px;min-width:0;overflow:hidden;overflow-wrap:anywhere}\n.card b{font-size:30px;color:#f2c14e}.card.red b{color:#ff8a8e}.card.green b{color:#8ee6a8}\n.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:12px;margin-top:12px;align-items:start}.grid>*{min-width:0}.wide{grid-column:span 2}@media(max-width:900px){.wide{grid-column:auto}}\ntable{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:6px;text-align:left;border-bottom:1px solid #3a2d66;vertical-align:top;overflow-wrap:anywhere}.tablewrap{overflow-x:auto;max-width:100%;-webkit-overflow-scrolling:touch}\n.bar{display:flex;align-items:flex-end;gap:2px;height:95px}.bar div{background:#7b5cff;flex:1;min-height:3px;border-radius:3px 3px 0 0}\n.hbar{height:10px;background:#17102b;border-radius:6px;overflow:hidden}.hbar i{display:block;height:100%;background:linear-gradient(90deg,#7b5cff,#f2c14e)}.repkpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,140px),1fr));gap:10px;margin:12px 0}.repkpi{background:#1d1438;border:1px solid #3a2d66;border-radius:12px;padding:12px;min-width:0;overflow-wrap:anywhere}.repkpi b{display:block;font-size:30px;color:#f2c14e}.repgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:12px;margin-top:12px}.e8bar{height:12px;background:#17102b;border-radius:6px;overflow:hidden;margin:8px 0}.e8bar i{display:block;height:100%}.tablewrap{overflow-x:auto;max-width:100%;-webkit-overflow-scrolling:touch;padding-bottom:6px}#events,.evtable{min-width:1420px;width:100%;max-width:none}#events td,#events th,.evtable td,.evtable th{overflow-wrap:normal;word-break:normal;vertical-align:top}#events th:nth-child(1),#events td:nth-child(1){min-width:158px;white-space:nowrap}#events th:nth-child(2),#events td:nth-child(2){min-width:52px;text-align:center}#events th:nth-child(3),#events td:nth-child(3){min-width:176px}#events th:nth-child(4),#events td:nth-child(4){min-width:88px;white-space:nowrap}#events th:nth-child(5),#events td:nth-child(5),#events th:nth-child(6),#events td:nth-child(6){min-width:148px;white-space:nowrap;font-family:ui-monospace,monospace}#events th:nth-child(7),#events td:nth-child(7){min-width:112px;white-space:nowrap}#events th:nth-child(8),#events td:nth-child(8){min-width:210px;overflow-wrap:break-word}#events th:nth-child(9),#events td:nth-child(9){min-width:340px;overflow-wrap:break-word}#events th:nth-child(10),#events td:nth-child(10){min-width:132px;white-space:nowrap}#events .casebtn,.evtable .casebtn{white-space:nowrap}.evtable{min-width:1520px}.evtable th:nth-child(1),.evtable td:nth-child(1){min-width:158px;white-space:nowrap}.evtable th:nth-child(3),.evtable td:nth-child(3),.evtable th:nth-child(4),.evtable td:nth-child(4){min-width:148px;white-space:nowrap;font-family:ui-monospace,monospace}.evtable th:nth-child(11),.evtable td:nth-child(11){min-width:320px;overflow-wrap:break-word}.evtable th:nth-child(12),.evtable td:nth-child(12){min-width:132px;white-space:nowrap}\ninput,select,textarea{background:#17102b;color:#fff;border:1px solid #57439a;border-radius:8px;padding:8px;margin:3px}\n.alert{background:#4a1f2b;border-left:5px solid #e5484d;padding:11px;border-radius:9px;margin:7px 0}.alert.high{border-color:#f2c14e;background:#45351c}\nsmall,.muted{color:#b9aede}.blocked{color:#ff8a8e}.allowed{color:#8ee6a8}.pill{background:#3b2566;border-radius:20px;padding:2px 9px;font-size:12px;display:inline-block;white-space:normal;overflow-wrap:anywhere;line-height:1.35}\n.tab{display:none}.helpbtn{border-radius:50%;width:26px;height:26px;padding:0;font-weight:700}.casebtn{margin:2px}.tab.on{display:block}code{word-break:break-all;color:#ffe9a8}.summary{border:2px solid #57439a;border-radius:16px;padding:16px;margin-bottom:12px;background:linear-gradient(135deg,#241a45,#2d1f57)}\n.light{display:inline-block;width:22px;height:22px;border-radius:50%;vertical-align:middle;margin-right:8px}\n.light.green{background:#3ddc84}.light.amber{background:#f2c14e}.light.red{background:#e5484d}\ndetails.finding{background:#1d1438;border:1px solid #3a2d66;border-radius:10px;padding:10px 12px;margin:7px 0}\ndetails.finding summary{cursor:pointer;font-weight:600}details.finding summary::marker{color:#f2c14e}\n.badge{background:#57439a;border-radius:20px;padding:2px 10px;font-size:12px;margin:2px 4px 2px 0;display:inline-block;white-space:normal;overflow-wrap:anywhere;line-height:1.35;vertical-align:middle}\n.badge.red{background:#e5484d}.badge.amber{background:#b8860b}.badge.green{background:#1e7a46}\n.srcgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,230px),1fr));gap:10px;margin:10px 0}\n.srccard{background:#1d1438;border:1px solid #3a2d66;border-radius:12px;padding:12px;min-width:0;overflow:hidden;overflow-wrap:anywhere}\n.donut{width:150px;height:150px;border-radius:50%;margin:auto;display:grid;place-items:center}\n.donut span{background:#241a45;width:92px;height:92px;border-radius:50%;display:grid;place-items:center;text-align:center;font-weight:700}\n.chartrow{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin:10px 0}\n.donut.sm{width:116px;height:116px;flex:0 0 auto}.donut.sm span{width:70px;height:70px;font-size:13px;padding:5px;box-sizing:border-box}\n.legend{flex:1 1 160px;min-width:0}.legend div{display:flex;gap:7px;align-items:center;margin:6px 0;min-width:0}\n.legend .lk{flex:1;min-width:0;overflow-wrap:anywhere}.sw{width:12px;height:12px;border-radius:3px;flex:0 0 auto}\n.asset{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:3px 10px;padding:9px 0;border-bottom:1px solid #3a2d66}\n.asset .nm{font-weight:700;overflow-wrap:anywhere}.asset .cnt{text-align:right;white-space:nowrap}\n.asset .meta{grid-column:1/-1;min-width:0}.minibar{height:7px;background:#17102b;border-radius:5px;overflow:hidden;margin-top:5px}\n.minibar i{display:block;height:100%;background:linear-gradient(90deg,#e5484d,#f2c14e)}\ninput,select,textarea{max-width:100%}details.finding summary{overflow-wrap:anywhere}\n.dashgrid{display:grid;gap:12px;align-items:start}.dashgrid>*{min-width:0}.dashgrid .summary{margin-bottom:0}.sources-panel h3{margin:2px 0 8px}.chartgrid{grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr))}@media(min-width:1100px){.dashgrid{grid-template-columns:repeat(12,minmax(0,1fr))}.d-summary{grid-column:span 7}.d-sources{grid-column:span 5}.d-e8{grid-column:span 5}.d-soc{grid-column:span 7}.d-soc .grid{grid-template-columns:repeat(2,minmax(0,1fr))}.srcgrid{grid-template-columns:1fr}.chartgrid{grid-template-columns:repeat(3,minmax(0,1fr))}.cards{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}}@media(min-width:1600px){.d-summary{grid-column:span 5}.d-sources{grid-column:span 3}.d-e8{grid-column:span 4}.d-soc{grid-column:span 12}.d-soc .grid{grid-template-columns:repeat(3,minmax(0,1fr))}.chartgrid{grid-template-columns:repeat(4,minmax(0,1fr))}}@media(min-width:2200px){.d-soc .grid{grid-template-columns:repeat(4,minmax(0,1fr))}.chartgrid{grid-template-columns:repeat(5,minmax(0,1fr))}.cards{grid-template-columns:repeat(9,minmax(0,1fr))}}\n.winbar{float:right;display:flex;gap:4px;margin:-4px -4px 6px 8px}.winbar button{background:#3b2566;color:#f2c14e;border:1px solid #57439a;border-radius:7px;width:28px;height:24px;cursor:pointer;line-height:1}\n.winbar button:hover{background:#57439a}.collapsed>*:not(.winbar):not(h2):not(h3){display:none!important}\n.maximized{grid-column:1/-1!important;order:-1}.card:fullscreen,.summary:fullscreen,.srccard:fullscreen{overflow:auto;padding:24px;background:#241a45}\n@media(max-width:700px){main{padding:12px}h1{font-size:21px}header{flex-wrap:wrap}.donut.sm{width:96px;height:96px}.donut.sm span{width:58px;height:58px}}\n.actionbadge{background:#e5484d;color:#fff;border-radius:20px;padding:1px 8px;font-weight:700;margin-left:6px}\n.modalback{display:none;position:fixed;inset:0;background:rgba(10,5,25,.78);z-index:50;align-items:center;justify-content:center;padding:16px}\n.modalback.on{display:flex}.modal{background:#241a45;border:2px solid #f2c14e;border-radius:16px;max-width:640px;width:100%;padding:20px;box-shadow:0 18px 60px rgba(0,0,0,.5)}\n.modal h3{color:#f2c14e;margin-top:0}.modal .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}\n.pendingitem{border-left:5px solid #e5484d;background:#1d1438;border-radius:10px;padding:11px;margin:8px 0}\n.dock{position:fixed;right:calc(14px + env(safe-area-inset-right));bottom:calc(14px + env(safe-area-inset-bottom));z-index:40;display:flex;flex-direction:column;gap:8px;align-items:flex-end;opacity:.82;transition:opacity .18s}.dock:hover,.dock:focus-within{opacity:1}.dockbtn{position:relative;min-width:52px;height:52px;padding:0 14px;border-radius:26px;border:1px solid #57439a;background:rgba(45,31,87,.92);color:#fff;font-size:15px;font-weight:700;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.45);display:flex;align-items:center;gap:7px;justify-content:center}.dockbtn:hover,.dockbtn:focus-visible{background:#f2c14e;color:#241a45;outline:3px solid #fff;outline-offset:2px}.dockbtn .dockbadge{position:absolute;top:-6px;right:-4px;min-width:22px;height:22px;border-radius:11px;background:#e5484d;color:#fff;font-size:12px;font-weight:800;display:flex;align-items:center;justify-content:center;padding:0 5px;border:2px solid #17102b}.dockbtn.zero{opacity:.55}.dockbtn.zero .dockbadge{background:#57439a}#dockTop{display:none}#dockTop.show{display:flex}.dockmenu{max-height:82vh;overflow-y:auto;position:fixed;right:calc(14px + env(safe-area-inset-right));bottom:calc(196px + env(safe-area-inset-bottom));z-index:41;width:min(300px,calc(100vw - 28px));max-height:min(70vh,560px);overflow:auto;background:rgba(36,26,69,.97);border:1px solid #57439a;border-radius:16px;padding:10px;box-shadow:0 18px 50px rgba(0,0,0,.55)}.dockmenu[hidden]{display:none}.dockmenu h3{margin:4px 8px 8px;color:#f2c14e;font-size:16px;display:flex;justify-content:space-between;align-items:center}.dockmenu button{display:flex;width:100%;text-align:left;align-items:center;gap:8px;background:transparent;color:#f4f1ff;border:0;border-radius:10px;padding:11px 10px;font-size:15px;cursor:pointer}.dockmenu button:hover,.dockmenu button:focus-visible{background:#3b2566;outline:2px solid #f2c14e;outline-offset:-2px}.dockmenu button.on{background:#f2c14e;color:#241a45;font-weight:800}.dockmenu button.zero{opacity:.55}.dockmenu .dockbadge{margin-left:auto;min-width:22px;height:22px;border-radius:11px;background:#e5484d;color:#fff;font-size:12px;font-weight:800;display:flex;align-items:center;justify-content:center;padding:0 5px}.dockmenu button.zero .dockbadge{background:#57439a}.dockclose{width:auto!important;padding:4px 10px!important;font-size:18px!important}@media(max-width:640px){.dockbtn{min-width:48px;height:48px;padding:0 11px;font-size:14px}.dockmenu{max-height:82vh;overflow-y:auto;bottom:calc(178px + env(safe-area-inset-bottom))}}@media(prefers-reduced-motion:reduce){.dock{transition:none}html{scroll-behavior:auto}}@media print{.dock,.dockmenu{display:none!important}}</style></head><body>\n<header><button type=button id=brandHome onclick="goHome()" aria-label="KirraWatch home — Overview, back to top" title="Overview — back to top" style="display:flex;gap:14px;align-items:center;background:none;border:0;cursor:pointer;padding:0;text-align:left;color:inherit;font:inherit"><img src=/icon.webp alt="KirraWatch logo"><div><h1>KirraWatch</h1><div class=sub>Monitor any firewall, router or server log in plain English · Investigate · Cases · Agent Actions · <span id=mode>LAN only</span></div></div></button>\n<div style="margin-left:auto"><img src=/kirrasync-logo.png alt="KirraSync AU logo" title="KirraSyncAU" style="width:38px;height:38px;border-radius:9px;vertical-align:middle"> <button type=button class=pill id=kirraVersion onclick="openAbout()" title="About KirraWatch — Help" aria-label="About KirraWatch" style="font-size:12px;cursor:pointer">v__APP_VERSION__</button> <span class=pill id=clock></span> <a href=/logout style="color:#f2c14e">Logout</a></div></header>\n<nav id=nav></nav><div class=dock id=dock role=navigation aria-label="Quick navigation"><button type=button class="dockbtn zero" id=dockActionBtn onclick="dockGoAction()" aria-label="Action Needed, 0 waiting"><span aria-hidden=true>⚠</span><span>Action</span><span class=dockbadge id=dockActionBadge>0</span></button><button type=button class=dockbtn id=dockTop onclick="dockToTop()" aria-label="Back to top"><span aria-hidden=true>↑</span><span>Top</span></button><button type=button class=dockbtn id=dockMenuBtn onclick="dockToggleMenu()" aria-label="Open menu" aria-haspopup=true aria-expanded=false aria-controls=dockMenu><span aria-hidden=true>☰</span><span>Menu</span></button></div><div class=dockmenu id=dockMenu role=menu aria-label="KirraWatch menu" hidden><h3>Menu <button type=button class=dockclose onclick="dockCloseMenu(true)" aria-label="Close menu">×</button></h3><button type=button role=menuitem class="zero" id=dockMenuAction data-dock="action" onclick="dockGoAction()"><span aria-hidden=true>⚠</span> Action Needed (0)<span class=dockbadge id=dockMenuActionBadge>0</span></button><button type=button role=menuitem data-dock=overview onclick="dockGo(\'overview\')">Overview</button><button type=button role=menuitem data-dock=events onclick="dockGo(\'events\')">Events / Hunt</button><button type=button role=menuitem data-dock=oslogs onclick="dockGo(\'oslogs\')">OS Logs</button><button type=button role=menuitem data-dock=apps onclick="dockGo(\'apps\')">Apps</button><button type=button role=menuitem data-dock=cases onclick="dockGo(\'cases\')">Cases</button><button type=button role=menuitem data-dock=agent-actions onclick="dockGo(\'agent-actions\')">Agent Actions</button><button type=button role=menuitem data-dock=patching onclick="dockGo(\'patching\')">Patching</button><button type=button role=menuitem data-dock=postinstall onclick="dockGo(\'postinstall\')">⭐ Post-Install</button><button type=button role=menuitem data-dock=report onclick="dockGo(\'report\')">Report</button><button type=button role=menuitem data-dock=intel onclick="dockGo(\'intel\')">Threat Intel &amp; Rules</button><button type=button role=menuitem data-dock=integrations onclick="dockGo(\'integrations\')">Integrations</button><button type=button role=menuitem data-dock=settings onclick="dockGo(\'settings\')">Settings</button><button type=button role=menuitem data-dock=help onclick="dockGo(\'help\')">Help ?</button></div>\n<div class=modalback id=rebootModal role=dialog aria-modal=true aria-labelledby=rebootTitle><div class=modal>\n<h3 id=rebootTitle>Reboot confirmation needed</h3><div id=rebootBody></div>\n<div id=rebootStepupWarn class="alert high" style=display:none></div>\n<p><input id=rebootUser placeholder="Confirm: username (not case-sensitive)" autocomplete=username> <input id=rebootPw type=password placeholder="Confirm it\'s you: KirraWatch password" autocomplete=current-password size=34>\n<input id=rebootTotp inputmode=numeric placeholder="Authenticator code (if 2FA on)" size=24></p>\n<p><button class=btn id=rebootPkBtn onclick="stepupPasskey(\'reboot\')" style=display:none>Confirm with passkey</button></p>\n<div class=row><button class=btn id=rebootNowBtn>Reboot now (sample)</button>\n<button class=btn onclick="rebootSnooze(\'1h\')">Snooze 1h</button>\n<button class=btn onclick="rebootSnooze(\'tonight\')">Tonight</button>\n<button class=btn onclick="rebootSnooze(\'later\')">Later</button>\n<button class=btn id=rebootCaseBtn>Open Case</button></div>\n<p id=rebootMsg class=muted></p><p><small>Sample: confirming does not reboot a real device. Real reboot only on your named test device, after Confirm it\'s you.</small></p>\n</div></div><main>\n<section class="tab on" id=t-overview><div class=card id=actionNeededCard style="border:2px solid #e5484d;margin-bottom:12px"><h3>Action Needed — confirmations waiting <span class=actionbadge id=actionBadge>0</span></h3><div id=actionNeededList><p class=muted>Checking…</p></div></div><div class=dashgrid><div class="summary d-summary" id=summary>Loading plain-English summary…</div><div class="sources-panel d-sources"><h3>Where data came from (sources, last 24h)</h3><div class=srcgrid id=sources></div></div><div class="summary d-e8" id=e8></div><div class=d-soc id=soc></div></div><div id=alerts></div><div id=investigation></div><div class=cards id=cards></div>\n<div class="grid chartgrid">\n<div class=card><h3>Events per hour (24h)</h3><details class=finding><summary>What is this?</summary><p>Log messages received each hour. Spikes can mean an attack, a retrying app, or a device coming online.</p></details><div class=bar id=timeline></div><small>Hover a bar for count</small></div>\n<div class=card><h3>Action mix</h3><details class=finding><summary>What is this?</summary><p>Blocked = stopped by firewall (good). Allowed = let through (normal). Info = diary notes/test events.</p></details><div class=donut id=donut><span id=donutTxt></span></div><div id=actions></div></div>\n<div class=card><h3>MITRE ATT&amp;CK</h3><details class=finding><summary>What is this?</summary><p>Catalogue of attacker tricks your events resemble — e.g. scanning, brute-force logins.</p></details><div id=mitre></div></div>\n<div class=card><h3>Categories</h3><details class=finding><summary>What is this?</summary><p>Type of event: intrusion, authentication (logins), p2p (torrent-type), flow (NetFlow traffic summary).</p></details><div id=categories></div></div>\n<div class=card><h3>Top sources (hostname / IP)</h3><details class=finding><summary>What is this?</summary><p>Addresses causing most events. Private 192.168.x = your devices; public = outside internet.</p></details><div id=top_src></div></div>\n<div class=card><h3>Top destinations (hostname / IP)</h3><details class=finding><summary>What is this?</summary><p>Outside addresses contacted most. Unknown + frequent can mean beaconing — check the device.</p></details><div id=top_dst></div></div>\n<div class=card><h3>Top ports / services</h3><details class=finding><summary>What is this?</summary><p>Door numbers used most. 443 secure web, 6881 commonly torrent/P2P, 3389 Remote Desktop (risky from internet).</p></details><div id=top_ports></div></div>\n<div class=card><h3>Top countries</h3><details class=finding><summary>What is this?</summary><p>Country of outside addresses. Unexpected countries + blocked = firewall working; allowed = check.</p></details><div id=top_countries></div></div>\n<div class=card><h3>Protocols &amp; vendors</h3><details class=finding><summary>What is this?</summary><p>Protocol = language of traffic (TCP/UDP). Vendor/source = which device sent the diary message.</p></details><div id=proto></div></div>\n<div class=card><h3>Severity (1–10)</h3><details class=finding><summary>What is this?</summary><p>1 harmless info, 10 most serious. Serious + blocked = handled; serious + allowed = act now.</p></details><div id=severity></div><small>1 = harmless info, 10 = most serious. Serious + blocked = handled.</small></div><div class=card><h3>Top talkers by data (NetFlow)</h3><details class=finding><summary>What is this?</summary><p>Devices moving most data from NetFlow/IPFIX traffic summaries (phone-bill style, sampled estimate).</p></details><div id=talkers></div><small>Sampled estimate from NetFlow/IPFIX port 2055.</small></div>\n</div></section>\n\n<section class=tab id=t-events><div class=card><h3>Event search / threat hunting</h3>\n<input id=q placeholder="text / IP / threat" size=28>\n<select id=action><option value="">all actions</option><option>blocked</option><option>allowed</option><option>info</option></select>\n<select id=vendor><option value="">all sources</option><option value=unifi>Firewall / gateway</option><option>udm</option><option value=netflow>NetFlow</option><option value=ipfix>IPFIX</option><option value=wazuh>Wazuh</option><option value=kirrawatch-agent>KirraWatch Agent</option><option>sophos</option><option>pfsense/opnsense</option><option>suricata</option><option>zeek</option><option>generic</option></select>\n<select id=minsev><option value=0>any severity</option><option value=5>severity ≥5</option><option value=8>severity ≥8 critical</option></select>\n<input id=country placeholder="country" size=9><input id=port placeholder="port" size=7>\n<button class=btn onclick=loadEvents()>Search</button>\n<a class=btn href="/api/export.csv">Export CSV</a> <a class=btn href="/api/events?limit=1000">Export JSON</a>\n<p class=muted>Table scrolls sideways on narrow screens — time and IP addresses stay on one line, Message column stays readable.</p><div class=tablewrap><table id=events></table></div></div></section>\n\n<section class=tab id=t-cases><div class=grid>\n<div class="card wide"><h3>Cases — track an incident to closure <button class="btn helpbtn" onclick="openHelp(\'cases\')" title="Help: Cases">?</button></h3>\n<p><b>What is a case?</b> A work ticket for one security issue — owner, evidence, investigation timeline, resolution and closure. Open a case when a warning needs follow-up; not for every blocked log (blocked = stopped, good).</p>\n<p><b>Workflow:</b> 1 Create &rarr; 2 Assign owner + due date &rarr; 3 Investigate (add timeline notes) &rarr; 4 Contain/fix &rarr; 5 Record resolution + verification &rarr; 6 Close. Reopen if it returns.</p>\n<details class=finding><summary>How to use Cases — step by step</summary><ol><li>Clear title: device + issue, e.g. KIRRA-HPTV torrent/P2P blocked.</li><li>Severity: critical = serious allowed/active; high = repeated; medium = review; low = tidy-up.</li><li>Evidence: event time, source, device/IP, port, screenshot or report link.</li><li>Assign a person and due date.</li><li>Add notes as you investigate — timeline is your audit trail.</li><li>Close only after fix is verified; write resolution.</li></ol></details>\n<h4>Create case</h4>\n<input id=caseTitle placeholder="Case title — device + issue" size=42>\n<select id=caseSev><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select>\n<input id=caseAssignee placeholder="assignee / owner">\n<input id=caseDue type=date title="Due date">\n<input id=caseDevice placeholder="device / hostname">\n<input id=caseSource placeholder="source e.g. Firewall / gateway"><br>\n<textarea id=caseEvidence placeholder="Evidence — event time, IPs, port, screenshot/report reference" rows=2 cols=70></textarea><br>\n<textarea id=caseNotes placeholder="First note — what happened / first check" rows=2 cols=70></textarea><br>\n<button class=btn onclick=addCase()>Create case</button>\n<span id=caseMsg class=muted></span>\n<div class=tablewrap><table id=cases></table></div></div>\n<div class=card id=casesActionNeeded><h3>Action Needed — pending confirmations</h3><div id=casesActionList><p class=muted>Checking…</p></div></div>\n<div class=card id=patchCard><h3>Auto-patch (Phase 1 SAMPLE) — Patch now with consent</h3>\n<p><span class="badge amber">SAMPLE — patches nothing on any real device yet</span></p>\n<p class=muted>Warning &rarr; Investigate/Case &rarr; <b>Patch now</b>: see exact packages first (dry-run), choose consent per device, confirm it\'s you (password + authenticator code if 2FA is on — no separate master password), signed allowlisted job only. The patch case is auto-created/linked and auto-closes only after verified re-scan, reboot (if needed) and healthy reporting. Reboot is always separate confirmation and waits in Action Needed. Essential Eight: patching operating systems/applications.</p>\n<input id=patchDevice placeholder="device / hostname e.g. ashi-VM-mint" size=30 oninput="patchAgentLabel()"> <span id=patchAgent class=badge>KirraWatch Agent — choose a device</span>\n<input id=patchCaseId placeholder="case # (optional)" size=12>\n<select id=patchPlatform aria-label="Device platform"><option value=linux>Linux (apt)</option><option value=windows>Windows (Update + winget)</option></select><select id=patchScope><option value=security>Security updates</option><option value=all>All updates</option><option value=apps>App updates (winget, Windows)</option></select>\n<button class=btn onclick=patchDryRun()>Check packages (dry-run)</button>\n<div id=patchPkgs></div>\n<p><label><input type=radio name=patchConsent value=once checked> Patch this once</label>\n<label><input type=radio name=patchConsent value=always_security> Always security updates</label>\n<label><input type=radio name=patchConsent value=always_all> Always all updates</label><label><input type=radio name=patchConsent value=always_apps> Always app updates (winget)</label></p><p class=muted>Windows: security/all = Windows Update (KB list, restore point first, disk-space precheck — low C: space blocks/warns). Apps = winget, separate consent. No arbitrary PowerShell from the portal: signed allowlisted jobs only, SYSTEM executor split from reporter.</p>\n<p><label><input type=checkbox id=patchAskReboot checked> Ask before reboot (always separate)</label>\n<input id=patchWindow placeholder="maintenance window e.g. Sun 2-4am (optional)" size=34></p>\n<div id=patchStepupWarn class="alert high" style=display:none></div>\n<input id=patchUser placeholder="Confirm: username (not case-sensitive)" autocomplete=username>\n<input id=patchPw type=password placeholder="Confirm: your KirraWatch password" autocomplete=current-password>\n<input id=patchTotp inputmode=numeric placeholder="Authenticator code (if 2FA on)" size=22>\n<button class=btn id=patchPkBtn onclick="stepupPasskey(\'patch\')" style=display:none>Confirm with passkey</button>\n<button class=btn onclick=patchNow()>Save consent &amp; Patch now (sample)</button>\n<button class=btn onclick=patchRevoke()>Revoke consent</button>\n<span id=patchMsg class=muted></span><div id=patchJobs></div></div>\n<div class=card id=agentActionsCard><h3>Agent Actions log — every patch/action by agents</h3>\n<p class=muted>Plain-English headline first, expand for full detail (job, consent, who confirmed, packages, result, reboot, case). Failed/blocked actions are logged too. Included in the weekly report + PDF.</p>\n<input id=aaDevice placeholder="filter device" size=20>\n<select id=aaAction><option value="">All actions</option><option>patch</option><option>consent_granted</option><option>consent_revoked</option><option>reboot</option><option>reboot_snoozed</option><option>case_closed</option><option>key_revoked</option></select>\n<select id=aaStatus><option value="">All status</option><option>completed</option><option>completed_reboot_pending</option><option>completed_unverified</option><option>pending</option><option>blocked</option><option>failed</option></select>\n<select id=aaDays><option value=7>7 days</option><option value=30 selected>30 days</option><option value=90>90 days</option></select>\n<button class=btn onclick=loadAgentActions()>Filter</button>\n<div id=aaWeekly></div><div id=aaList></div></div>\n<div class=card><h3>Case SOP — standard procedure</h3><ol><li><b>Triage:</b> serious + allowed first; blocked-only usually monitor.</li><li><b>Contain:</b> isolate device / block destination / reset password+MFA if unsure.</li><li><b>Investigate:</b> Events/Hunt evidence, device owner, timeline notes.</li><li><b>Fix:</b> scan, patch, remove app, change rule.</li><li><b>Verify:</b> no repeat events; test clean.</li><li><b>Close:</b> resolution + evidence; weekly report review.</li></ol>\n<p><a class=btn href="/api/help.pdf">Download How-to + SOP PDF</a> <button class=btn onclick="openHelp(\'cases\')">Open Help Centre</button></p></div>\n</div></section>\n\n<section class=tab id=t-report><div class=grid>\n<div class=card id=report-summary><h3>Report — at a glance (visual summary)</h3><p class=muted>Plain-English report for users, managers and board members. Generated locally from your own logs — no log data leaves your network.</p><div id=report-visual><p class=muted>Loading visual summary…</p></div><p id=report-weekly-plain>Loading weekly summary…</p><p><a class=btn href="/report" target=_blank rel=noopener>Open detailed report (new tab)</a> <a class=btn href="/api/report.pdf?view=1" target=_blank rel=noopener>Open PDF (new tab)</a> <a class=btn href="/api/report.pdf">Download PDF</a> <a class=btn href="/api/report.txt" target=_blank rel=noopener>Text report</a></p><details class=finding><summary>What is in the report?</summary><p>Overall status and action needed, what happened, warnings with suggested actions, where data came from, devices seen, Network Health, Essential Eight standing, and next steps. KirraWatch and KirraSync AU logos are on the HTML and PDF report.</p></details></div>\n<div class=card id=report-network><h3>Network health — did the network drop?</h3><p class=muted>Loading network health…</p></div>\n<div class=card id=report-e8><h3>Essential Eight (ASD) — where you stand</h3><p class=muted>Loading Essential Eight…</p></div>\n</div></section>\n\n<section class=tab id=t-intel><div class=grid>\n<div class=card><h3>Threat intelligence</h3><p class=muted>Manual / MISP-style indicator list. Matching source or destination raises critical alert + MITRE C2.</p>\n<textarea id=intelIps rows=8 style="width:96%" placeholder="One IP or CIDR per line"></textarea><br>\n<button class=btn onclick=saveIntel()>Save indicators</button> <span id=intelMsg></span></div>\n<div class=card><h3>Detection rules</h3><div id=rules></div><small>Thresholds in Settings. Rules: block spike, port scan, auth brute force, threat-intel hit, possible beaconing, high-risk ports.</small></div>\n</div></section>\n\n<section class=tab id=t-integrations><div class=card id=kwMainCard><h3>⭐ KirraWatch — main settings</h3>\n<p><small>Start here: this KirraWatch server, its agent token, receiver ports and live status. Other integrations (Wazuh, Graylog, and more) are optional add-ons in the submenu.</small></p>\n<p>Status: <b id=kw_main_state>loading…</b> · <span id=kw_main_health></span></p>\n<div class=tablewrap><table><tr><th>Receiver / service</th><th>Port</th><th>What to point here</th><th>Status</th></tr>\n<tr><td>Portal (HTTP to HTTPS)</td><td id=kw_port_web>8767</td><td>Browser + KirraWatch Agent server address</td><td id=kw_st_web>—</td></tr>\n<tr><td>Portal HTTPS</td><td id=kw_port_https>9443</td><td>Secure portal (CA in Settings, Security)</td><td id=kw_st_https>—</td></tr>\n<tr><td>Syslog receiver</td><td id=kw_port_syslog>5514 UDP+TCP</td><td>Any firewall/router/server log (CEF/LEEF/JSON/XML/CSV auto-detect)</td><td id=kw_st_syslog>—</td></tr>\n<tr><td>NetFlow / IPFIX</td><td id=kw_port_netflow>2055 UDP</td><td>Traffic flow from gateway/router</td><td id=kw_st_netflow>—</td></tr>\n<tr><td>sFlow</td><td id=kw_port_sflow>6343 UDP</td><td>Sampled flow (estimate)</td><td id=kw_st_sflow>—</td></tr>\n<tr><td>SNMP traps</td><td id=kw_port_snmp>1162 UDP</td><td>Device traps/informs (community never stored)</td><td id=kw_st_snmp>—</td></tr>\n<tr><td>API / webhook / file import</td><td>portal port</td><td>POST /api/ingest and /api/ingest/file (token)</td><td id=kw_st_api>—</td></tr>\n<tr><td>KirraWatch Agent</td><td>portal port</td><td>Heartbeat, OS Logs, Apps, patch evidence — token below</td><td id=kw_st_agent>—</td></tr>\n</table></div>\n<p><small id=kw_main_note>LAN-only — never port-forward KirraWatch. Receiver guardrails (allowed sources, rate limit) in Settings, Log Receiver.</small></p>\n<details class=finding open><summary>KirraWatch Agent — direct data (no Wazuh manager)</summary>\n<p>Lightweight agent for Windows/Linux/macOS sends heartbeat, inventory, patch, antivirus, firewall, login and file-change (FIM) evidence directly to KirraWatch.</p>\n<p>Agent URL: <code id=w_agent_url></code></p>\n<p><b>Installing another agent?</b> Use the <b>existing</b> token below. Do <b>not</b> generate a new one, or agents already installed will stop reporting until you update every one.</p>\n<p><input id=agent_token_password type=password autocomplete=current-password placeholder="Admin password to reveal token" size=34> <button class=btn onclick="showExistingAgentToken()">Show existing agent token</button> <button class=btn id=agent_token_copy onclick="copyAgentToken()" disabled>Copy token</button> <button class=btn onclick="hideAgentToken()">Hide</button></p>\n<p><input id=agent_token_value type=password readonly autocomplete=off placeholder="Existing token stays hidden until an admin reveals it" size=52></p>\n<p id=agent_token_msg><small>Admin only: you must be signed in as the KirraWatch admin and re-enter the admin password. The token auto-hides after 60 seconds. Never share it in chat, email or screenshots.</small></p>\n<p><button class=btn onclick="wazuhGen(\'agent\')">Generate NEW agent token (replaces existing)</button></p>\n<p><small>Install: see agent/README.md in the GitHub repo (sample installers for Windows/Linux/macOS, tray/status GUI, TLS + token).</small></p></details>\n</div>\n<div class=card><h3>Wazuh SIEM/XDR (optional advanced)</h3>\n<p><small id=wazuh_warn></small></p><p>Status: <b id=wazuh_state>loading…</b> · <span id=wazuh_health></span></p>\n<label>Manager address <input id=w_manager placeholder="192.0.2.50"></label>\n<label><input type=checkbox id=w_forward> Forward events (syslog/CEF)</label>\n<label>Forward to <input id=w_fhost size=14> : <input id=w_fport size=5></label>\n<p><button class=btn onclick=wazuhInstall()>Install Wazuh one-click</button>\n<button class=btn onclick=wazuhSave()>Save</button><button class=btn onclick=wazuhTest()>Test send</button>\n<a id=wazuh_link href=# target=_blank rel=noopener><button class=btn type=button>Open Wazuh dashboard</button></a></p>\n<p><small id=wazuh_msg></small></p>\n<details class=finding><summary>Receive Wazuh client data in KirraWatch (setup guide)</summary>\n<p><b>Plain English:</b> Yes — Wazuh agents report to the Wazuh <b>manager</b> (ports 1514/1515, encrypted). KirraWatch does not speak that agent protocol, so the manager forwards alerts here: FIM file changes, vulnerability/CVE, logins, malware/rootcheck, policy. They appear as a <b>Wazuh source card</b> with the agent/device name.</p>\n<p>Webhook URL: <code id=w_hook></code><br>Syslog/CEF/JSON also accepted on syslog port 5514.</p>\n<label><input type=checkbox id=w_receive checked> Receiving on</label>\n<button class=btn onclick="wazuhGen(\'webhook\')">Generate webhook token</button>\n<button class=btn onclick="wazuhReceiverTest()">Send test alert</button>\n<a class=btn href="/api/wazuh/integrator.py">Download manager integrator script</a>\n<p><small id=w_token_msg>Token is shown once when generated — paste it into the manager integration api_key. Never share it.</small></p>\n<p>Manager ossec.conf integration:</p><pre id=w_integration style="white-space:pre-wrap"></pre>\n<p>Or manager syslog_output (JSON):</p><pre id=w_syslogout style="white-space:pre-wrap"></pre>\n<ol id=w_steps></ol></details>\n<details><summary>Wazuh agent install commands (agents point to manager)</summary><p>Debian:<br><code id=w_agent_deb></code></p><p>Windows:<br><code id=w_agent_win></code></p></details></div>\n<div class=grid id=integrations></div></section>\n\n<section class=tab id=t-help><div class=card><h3>Help Centre — how-to + SOP</h3>\n<p>Plain-English step-by-step help for every topic. Click <b>?</b> next to any heading in KirraWatch to jump straight here.</p>\n<p><a class=btn href="/api/help.pdf">Download How-to + SOP PDF</a> <a class=btn href="/report" target=_blank rel=noopener>Weekly report</a></p>\n<input id=helpSearch placeholder="Search help — cases, netflow, essential eight..." size=44 oninput="filterHelp(this.value)"></div>\n<div class=grid id=helpGrid>__HELP_CARDS__</div></section>\n<section class=tab id=t-settings><div class=grid>\n<div class=card><h3>Configuration GUI</h3>\n<label>Retention days <input id=cfgRetention type=number></label><br>\n<label>Webhook URL <input id=cfgWebhook size=38 placeholder="https://…"></label><br>\n<label>Block spike /min <input id=cfgBlock type=number></label><br>\n<label>Scan distinct ports/hr <input id=cfgScan type=number></label><br>\n<label>Auth failures/hr <input id=cfgAuth type=number></label><br>\n<label>Beacon repeats/hr <input id=cfgBeacon type=number></label><br>\n<button class=btn onclick=saveCfg()>Save settings</button> <span id=cfgMsg></span>\n<p class=muted>Syslog UDP/TCP 5514 · NetFlow/IPFIX UDP 2055 · Web 8767 · Native systemd or Docker · KirraNAS app-store ready. Login: set auth password hash in config.json (see README); empty = LAN no-login demo/dev only, never port-forward.</p></div>\n<div class=card id=deviceNamesCard><h3>Device names — hostname for every IP</h3>\n<p class=muted>KirraWatch shows <b>hostname first, IP underneath</b> in Events/Hunt, Investigate, Cases, Dashboard, Report, OS Logs and Apps. Name order: your manual alias, then agent/gateway-reported hostname, then cached reverse DNS/mDNS. Reverse lookups are <b>LAN/private addresses only</b> (never public IPs), run in the background with a short timeout and cache, so pages stay fast. No name found = plain <b>Unknown device (IP)</b>.</p>\n<label>IP address <input id=aliasIp size=18 placeholder="192.168.10.61"></label>\n<label>Friendly name <input id=aliasName size=24 placeholder="Eti-Laptop"></label>\n<button class=btn onclick=saveAlias()>Save alias</button> <span id=aliasMsg></span>\n<div id=aliasList><p class=muted>Loading aliases…</p></div></div>\n<div class=card><h3>Security — HTTPS, 2FA, passkey, KirraNAS SSO</h3>\n<p id=secStatus class=muted>loading security status...</p>\n<p><a class=btn href=/kirrawatch-ca.crt>Download KirraWatch CA certificate</a></p>\n<p class=muted>Trust CA once, add hostname in your router/DNS/hosts, open HTTPS hostname. Passkeys need hostname + HTTPS, not IP.</p>\n<p><label><input type=checkbox id=requireMfa> <b>Require MFA for privileged actions</b> (recommended ON; sample default OFF) — when on, always-consent and reboot-now need TOTP/passkey enrolled; a one-time patch still confirms by re-entering login credentials.</label> <button class=btn onclick=savePolicy()>Save policy</button></p>\n<label>Username (if no MFA) <input id=secUser autocomplete=username></label> <label>Admin password <input id=secPw type=password autocomplete=current-password></label><br>\n<button class=btn onclick=totpSetup()>Set up 2FA (authenticator)</button> <span id=totpSecret></span><br>\n<label>2FA code <input id=secCode inputmode=numeric autocomplete=one-time-code></label> <button class=btn onclick=totpEnable()>Enable 2FA</button> <button class=btn onclick=totpDisable()>Disable 2FA</button><br>\n<label>Passkey name <input id=pkName value="This device"></label> <button class=btn onclick=pkRegister()>Register passkey</button>\n<div id=pkList></div><p id=secMsg></p>\n<p class=muted>KirraNAS landing-page login handles user + its 2FA/passkey; gatekeeper sends signed SSO headers. Local login remains app-login fallback. Docs: docs/SECURITY-SSO.md</p></div>\n<div class=card><h3>Point any device here — universal log receiver</h3><p><b>Any firewall, router, switch, server, NAS or application:</b> syslog UDP/TCP to this host port <b>5514</b> (RFC3164/RFC5424; CEF, LEEF, key=value, JSON, XML, CSV auto-detect).</p><p><b>Traffic flow:</b> NetFlow/IPFIX UDP <b>2055</b> · sFlow UDP <b>6343</b> (sampled = estimate). <b>Device status:</b> SNMP traps UDP <b>1162</b>.</p><p><b>API / webhook / file import:</b> POST JSON, NDJSON, CSV, XML or plain lines to <code>/api/ingest</code> or <code>/api/ingest/file</code> with <code>X-KirraWatch-Token</code>.</p><p>Categories auto-recognised: firewall, DNS, DHCP, VPN, RADIUS/login, web/proxy/WAF, email, antivirus/EDR, intrusion detection, Windows/Linux logs. Unknown formats are stored raw and searchable — never dropped.</p><p class=muted>LAN only — never port-forward receiver ports. Optional source allowlist + per-sender rate limit in config <code>ingestion</code>. Compatibility detail: common vendor formats are auto-detected internally; you do not need to pick a brand.</p></div>\n</div></section>\n</main><script id=initial-data type="application/json">__INITIAL_STATS__</script><div class=card><h3>Download KirraWatch for Windows</h3><p>Server &amp; Agent EXE / MSI only (v0.6.2)</p><div id=agent_downloads><p><small>Checking this server for the EXE/MSI files…</small></p></div></div><script>\nconst esc=s=>String(s??\'\').replace(/[&<>"]/g,c=>({\'&\':\'&amp;\',\'<\':\'&lt;\',\'>\':\'&gt;\',\'"\':\'&quot;\'}[c]));\n\n\nfunction hostCell(ip,host,label){if(!ip&&!host)return \'<span class=muted>—</span>\';const name=host||\'\';if(name)return \'<b>\'+esc(name)+\'</b>\'+(ip?\'<br><small>\'+esc(ip)+\'</small>\':\'\');if(label&&label!==ip)return \'<b>\'+esc(label.replace(\' (\'+ip+\')\',\'\'))+\'</b><br><small>\'+esc(ip)+\'</small>\';return esc(ip||\'\')}\nfunction hostText(ip,host,label){return label||(host?(ip?host+\' (\'+ip+\')\':host):(ip||\'\'))}\nfunction aliasFor(ip){show(\'settings\');setTimeout(()=>{const e=document.getElementById(\'aliasIp\');if(e){e.value=ip;document.getElementById(\'aliasName\').focus();e.scrollIntoView({behavior:\'smooth\',block:\'center\'})}},80)}\nasync function loadAliases(){try{const d=await(await fetch(\'/api/device-aliases\')).json();const el=document.getElementById(\'aliasList\');if(!el)return;el.innerHTML=(d.aliases||[]).length?(d.aliases.map(a=>\'<p style=margin:4px><b>\'+esc(a.alias)+\'</b> <small>\'+esc(a.ip)+\'</small> <button class=btn data-ip=\'+esc(a.ip)+\' onclick="removeAlias(this.dataset.ip)">Remove</button></p>\').join(\'\')):\'<p class=muted>No manual aliases yet.</p>\'}catch(e){}}\nasync function saveAlias(){const ip=document.getElementById(\'aliasIp\').value.trim(),al=document.getElementById(\'aliasName\').value.trim();const d=await post(\'/api/device-aliases\',{ip:ip,alias:al});document.getElementById(\'aliasMsg\').textContent=d.plain||d.error||\'\';if(d.ok){loadAliases();load()}}\nasync function removeAlias(ip){const d=await post(\'/api/device-aliases\',{ip:ip,alias:\'\'});document.getElementById(\'aliasMsg\').textContent=d.plain||d.error||\'\';loadAliases();load()}\nlet dockCurrent=\'overview\',dockActionCount=0;\nfunction dockSync(id){if(id)dockCurrent=id;document.querySelectorAll(\'#dockMenu [data-dock]\').forEach(b=>{const on=b.dataset.dock==dockCurrent;b.classList.toggle(\'on\',on);if(on)b.setAttribute(\'aria-current\',\'page\');else b.removeAttribute(\'aria-current\')})}\nfunction dockSetActionCount(n){dockActionCount=n||0;const b=document.getElementById(\'dockActionBadge\'),m=document.getElementById(\'dockMenuActionBadge\'),btn=document.getElementById(\'dockActionBtn\'),item=document.getElementById(\'dockMenuAction\');if(b)b.textContent=dockActionCount;if(m)m.textContent=dockActionCount;if(btn){btn.classList.toggle(\'zero\',!dockActionCount);btn.setAttribute(\'aria-label\',\'Action Needed, \'+dockActionCount+\' waiting\')}if(item){item.classList.toggle(\'zero\',!dockActionCount);item.childNodes[1].textContent=\' Action Needed (\'+dockActionCount+\')\'}}\nfunction dockToggleMenu(force){const m=document.getElementById(\'dockMenu\'),btn=document.getElementById(\'dockMenuBtn\');const open=force!==undefined?force:m.hidden;m.hidden=!open;btn.setAttribute(\'aria-expanded\',open?\'true\':\'false\');btn.setAttribute(\'aria-label\',open?\'Close menu\':\'Open menu\');if(open){dockSync();const cur=m.querySelector(\'[aria-current=page]\')||m.querySelector(\'[data-dock]\');if(cur)cur.focus()}return open}\nfunction dockCloseMenu(refocus){const m=document.getElementById(\'dockMenu\');if(m.hidden)return;dockToggleMenu(false);if(refocus)document.getElementById(\'dockMenuBtn\').focus()}\nfunction dockScrollTo(el){const rm=window.matchMedia(\'(prefers-reduced-motion: reduce)\').matches;if(el)el.scrollIntoView({behavior:rm?\'auto\':\'smooth\',block:\'start\'});else window.scrollTo({top:0,behavior:rm?\'auto\':\'smooth\'})}\nfunction goHome(){show(\'overview\');if(typeof dockSync==\'function\')dockSync(\'overview\');const rm=window.matchMedia(\'(prefers-reduced-motion: reduce)\').matches;window.scrollTo({top:0,behavior:rm?\'auto\':\'smooth\'})} function dockToTop(){dockCloseMenu(false);dockScrollTo(null)}\nfunction dockGo(id){dockCloseMenu(false);show(id);dockSync(id);dockScrollTo(null)}\nfunction dockGoAction(){dockCloseMenu(false);window._dockKeep=\'action\';show(\'overview\');dockSync(\'action\');loadActionNeeded();dockScrollTo(document.getElementById(\'actionNeededCard\'))}\nfunction dockGoAgentActions(){dockCloseMenu(false);window._dockKeep=\'agent-actions\';show(\'cases\');dockSync(\'agent-actions\');dockScrollTo(document.getElementById(\'agentActionsCard\'))}\ndocument.addEventListener(\'click\',e=>{const m=document.getElementById(\'dockMenu\');if(m&&!m.hidden&&!m.contains(e.target)&&!document.getElementById(\'dock\').contains(e.target))dockCloseMenu(false)});\ndocument.addEventListener(\'keydown\',e=>{if(e.key==\'Escape\')dockCloseMenu(true)});\nwindow.addEventListener(\'scroll\',()=>{const t=document.getElementById(\'dockTop\');if(t)t.classList.toggle(\'show\',window.scrollY>400)},{passive:true});\nconst tabs=[[\'overview\',\'Overview\'],[\'events\',\'Events / Hunt\'],[\'oslogs\',\'OS Logs\'],[\'apps\',\'Apps\'],[\'cases\',\'Cases\'],[\'agent-actions\',\'Agent Actions\'],[\'patching\',\'Patching\'],[\'postinstall\',\'⭐ Post-Install\'],[\'report\',\'Report\'],[\'intel\',\'Threat Intel & Rules\'],[\'integrations\',\'Integrations\'],[\'help\',\'Help ?\'],[\'settings\',\'Settings\']];\nnav.innerHTML=tabs.map(t=>`<button data-t=${t[0]} onclick="show(\'${t[0]}\')">${t[1]}${t[0]==\'cases\'?\' <span class=actionbadge id=navActionBadge style="display:none">0</span>\':\'\'}</button>`).join(\'\')+\'<span style="margin-left:auto"></span><button onclick="allCards(false)" title="Expand all sections">Expand all</button><button onclick="allCards(true)" title="Collapse/minimize all sections">Collapse all</button>\';\nfunction openAbout(){show(\'help\');setTimeout(()=>{const el=document.getElementById(\'help-about\');if(el)el.scrollIntoView({behavior:\'smooth\',block:\'start\'});},120);}\nfunction show(id){if(typeof dockSync==\'function\'){if(window._dockKeep){dockSync(window._dockKeep);window._dockKeep=null}else dockSync(id)}document.querySelectorAll(\'.tab\').forEach(x=>x.classList.toggle(\'on\',x.id==\'t-\'+id));\n document.querySelectorAll(\'#nav button\').forEach(b=>b.classList.toggle(\'on\',b.dataset.t==id));\n if(id==\'cases\'){loadCases();loadActionNeeded()} if(id==\'agent-actions\'&&typeof loadAgentActions==\'function\')loadAgentActions(); if(id==\'oslogs\'&&typeof loadOsLogs==\'function\')loadOsLogs(); if(id==\'apps\'&&typeof loadApps==\'function\')loadApps(); if(id==\'postinstall\'&&typeof loadPostInstall==\'function\')loadPostInstall();  if(id==\'integrations\'){wazuhLoad();loadIntegrations()} if(id==\'settings\'||id==\'intel\')loadCfg();}\n(function(){var main=document.querySelector(\'main\');function mkTab(id,cardId){var t=document.createElement(\'section\');t.className=\'tab\';t.id=\'t-\'+id;main.appendChild(t);var c=document.getElementById(cardId);if(c)t.appendChild(c);}mkTab(\'patching\',\'patchCard\');mkTab(\'agent-actions\',\'agentActionsCard\');})();\n(function(){var main=document.querySelector(\'main\');var sec=document.createElement(\'section\');sec.className=\'tab\';sec.id=\'t-postinstall\';\nsec.innerHTML=\'<div class=card><h3>⭐ Post-Install — Install / Patch / Remove via agent</h3>\'\n+\'<p class=muted>Pick a segment in the left submenu — Install, Patch or Remove. Each segment applies only itself: install allowed apps, patch applications, or remove detected apps (protected refused). Restore point first. Preview, then Push — agent runs it on next check-in, shows a popup on that PC, and reports progress/log to Agent Actions.</p>\'\n+\'<div id=piGuide class=muted>Loading…</div>\'\n+\'<p><label>Machine <select id=piDevice></select></label> <label><input type=checkbox id=piRestore checked> Restore point first</label> \'\n+\'\'\n+\'<label id=piE8Wrap>Essential Eight <select id=piE8><option value=0>Off</option><option value=1>ML1</option><option value=2 selected>ML2 suggested</option><option value=3>ML3</option></select></label> \'\n+\'<label id=piIntuneWrap>Intune <select id=piIntune><option value=skip>Skip</option><option value=hash>Capture hash CSV</option><option value=enrol>Enrol guide</option></select></label></p>\'\n+\'<div style="display:flex;gap:14px;align-items:flex-start;flex-wrap:wrap"><nav aria-label="Post-Install segments" style="display:flex;flex-direction:column;gap:8px;min-width:190px;position:sticky;top:90px"><button class=btn id=piSegInstall onclick="piScope(\\\'install\\\')">⬇ Install</button><button class=btn id=piSegPatch onclick="piScope(\\\'patch\\\')">🩹 Patch</button><button class=btn id=piSegRemove onclick="piScope(\\\'remove\\\')">🗑 Remove</button><span id=piScopeMsg class=muted></span><label>▦ View <select onchange="setKirraView(this.value)"><option value=cards>▦ Cards</option><option value=list>☰ List</option></select></label></nav><div style="flex:1;min-width:min(100%,320px)"><div class=grid><div class=card id=piInstallCard><h4>Install allowed apps</h4><div id=piInstall></div></div>\'\n+\'<div class=card id=piUninstallCard><h4>🗑 Remove detected apps (this machine)</h4><input id=piSearch placeholder="Search apps…" size=28><div id=piUninstall></div></div></div></div></div>\'\n+\'<div id=piShared><p><button class=btn onclick="piPreview()">Preview plan</button> <span id=piMsg class=muted></span></p><div id=piPlan></div>\'\n+\'<p><label><input type=checkbox id=piConfirm> I previewed this exact plan — push to agent</label></p>\'\n+\'<p><input id=piUser placeholder="Confirm: username" autocomplete=username> <input id=piPw type=password placeholder="Confirm: KirraWatch password" autocomplete=current-password> <input id=piTotp inputmode=numeric placeholder="Authenticator code (if 2FA on)" size=22> \'\n+\'<button class=btn id=piPushBtn onclick="piPush()">Push Install to agent</button></p></div>\'\n+\'<div class=card id=pmCard style="display:none"><h4>🩹 Patch machine — send command to agent</h4>\'\n+\'<p class=muted>Pick a reporting machine, patch selected apps or ALL apps, optionally schedule it. Preview, tick confirm, Confirm-it\\\'s-you, Send patch command. Progress and result below + Agent Actions audit.</p>\'\n+\'<p><label>Machine <select id=pmDevice></select></label> <label><input type=checkbox id=pmRestore checked> Restore point first</label></p>\'\n+\'<p><label><input type=radio name=pmMode value=selected checked onchange="pmRender()"> Patch selected apps</label> <label><input type=radio name=pmMode value=all onchange="pmRender()"> Patch ALL apps</label> <label>View <select onchange="setKirraView(this.value)"><option value=cards>Cards</option><option value=list>List</option></select></label></p>\'\n+\'<p><input id=pmSearch placeholder="Search installed apps" size=30> <button class=btn onclick="pmSelect(true)">Select all shown</button> <button class=btn onclick="pmSelect(false)">Select none</button> <span id=pmCount class=muted></span></p>\'\n+\'<div id=pmApps></div>\'\n+\'<p><label><input type=checkbox id=pmSched> Schedule automatic patching</label> <select id=pmFreq><option value=weekly>Weekly</option><option value=daily>Daily</option></select> <select id=pmDay><option>Monday</option><option>Tuesday</option><option>Wednesday</option><option>Thursday</option><option>Friday</option><option>Saturday</option><option selected>Sunday</option></select> <input id=pmTime type=time value=03:00></p>\'\n+\'<p><button class=btn onclick="pmPreview()">Preview patch plan</button> <span id=pmMsg class=muted></span></p><div id=pmPlan></div>\'\n+\'<p><label><input type=checkbox id=pmConfirm> I previewed this exact patch plan — send to agent</label></p>\'\n+\'<p><input id=pmUser placeholder="Confirm: username" autocomplete=username> <input id=pmPw type=password placeholder="Confirm: KirraWatch password" autocomplete=current-password> <input id=pmTotp inputmode=numeric placeholder="Authenticator code (if 2FA on)" size=22> <button class=btn onclick="pmPush()">Send patch command to agent</button></p>\'\n+\'<div class=hbar><i id=pmBar style="width:0%"></i></div><p id=pmStatus class=muted>No patch command sent in this view yet.</p>\'\n+\'<h4>Recent patch commands</h4><div id=pmRecent class=muted>—</div></div>\'\n+\'<h4>Recent Post-Install jobs</h4><div id=piRecent class=muted>—</div></div>\';\nmain.appendChild(sec);})();\nwindow._piCat=null;\nfunction setKirraView(v){v=(v==\'list\')?\'list\':\'cards\';document.body.dataset.view=v;try{localStorage.setItem(\'kirra-view\',v)}catch(e){}}\ntry{setKirraView(localStorage.getItem(\'kirra-view\')||\'cards\')}catch(e){}\nfunction piScope(sc){window._piScope=(sc==\'patch\'||sc==\'remove\')?sc:\'install\';sc=window._piScope;\n var ic=document.getElementById(\'piInstallCard\'),uc=document.getElementById(\'piUninstallCard\'),pm=document.getElementById(\'pmCard\');\n if(ic)ic.style.display=sc==\'install\'?\'\':\'none\';\n if(uc)uc.style.display=sc==\'remove\'?\'\':\'none\';\n if(pm)pm.style.display=sc==\'patch\'?\'\':\'none\';\n [\'Install\',\'Patch\',\'Remove\'].forEach(function(n){var b=document.getElementById(\'piSeg\'+n);if(b){b.style.outline=(n.toLowerCase()==sc)?\'2px solid #f2c14e\':\'\';b.style.fontWeight=(n.toLowerCase()==sc)?\'700\':\'\';}});\n var m=document.getElementById(\'piScopeMsg\');if(m)m.textContent=sc==\'install\'?\'Install only — Patch/Remove will not apply.\':sc==\'patch\'?\'Patch only — Install/Remove will not apply. Use Patch machine below.\':\'Remove only — Install/Patch will not apply.\';\n var pb=document.getElementById(\'piPushBtn\');if(pb)pb.textContent=sc==\'remove\'?\'Push Remove to agent\':\'Push Install to agent\';\n var shared=document.getElementById(\'piShared\');if(shared)shared.style.display=sc==\'patch\'?\'none\':\'\'; var ew=document.getElementById(\'piE8Wrap\'),iw=document.getElementById(\'piIntuneWrap\');if(ew)ew.style.display=sc==\'install\'?\'\':\'none\';if(iw)iw.style.display=sc==\'install\'?\'\':\'none\';}\nfunction piForm(){var inst=[],un=[];\n document.querySelectorAll(\'.pi-inst:checked\').forEach(function(c){inst.push({id:c.value,name:c.dataset.name})});\n document.querySelectorAll(\'.pi-un:checked\').forEach(function(c){un.push({id:c.value,name:c.dataset.name,protected:false})});\n return {restore_point:piRestore.checked,essential8:{level:parseInt(piE8.value)},intune:piIntune.value,install:inst,uninstall:un,\n  scope:window._piScope||\'install\',source:\'kirrawatch-policy\'};}\nfunction piRenderUninstall(){var dev=piDevice.value,q=(piSearch.value||\'\').toLowerCase();\n var apps=((window._piCat||{}).installed_apps||[]).filter(function(a){return a.device===dev&&(!q||a.name.toLowerCase().indexOf(q)>=0)});\n piUninstall.innerHTML=apps.length?apps.slice(0,200).map(function(a){\n  return \'<label style="display:block"><input type=checkbox class=pi-un value="\'+esc(a.id)+\'" data-name="\'+esc(a.name)+\'" \'+(a.protected?\'disabled\':\'\')+\'> \'+esc(a.name)+\' <small class=muted>\'+esc(a.category)+(a.protected?\' · protected — refused\':\'\')+\'</small></label>\'}).join(\'\')\n  :\'<p class=muted>No detected apps for this machine yet — agent inventory (Apps tab / Rescan) first.</p>\';}\nwindow.loadPostInstall=async function(){try{var d=await (await fetch(\'/api/postinstall\')).json();window._piCat=d;\n piGuide.innerHTML=\'<ol>\'+(d.guide||[]).map(function(g){return \'<li>\'+esc(g)+\'</li>\'}).join(\'\')+\'</ol>\';\n piDevice.innerHTML=(d.devices||[]).map(function(a){return \'<option value="\'+esc(a.device)+\'">\'+esc(a.agent_label||a.device)+\'</option>\'}).join(\'\')||\'<option value="">No agent reporting yet</option>\';\n piInstall.innerHTML=(d.allowed_apps||[]).map(function(a){return \'<label style="display:block"><input type=checkbox class=pi-inst value="\'+esc(a.id)+\'" data-name="\'+esc(a.name)+\'" \'+(a.default?\'checked\':\'\')+\'> \'+esc(a.name)+\' <small class=muted>\'+esc(a.category)+\'</small></label>\'}).join(\'\');\n piDevice.onchange=function(){piRenderUninstall();if(document.getElementById(\'pmDevice\')){pmDevice.value=piDevice.value;pmRender();}};piSearch.oninput=piRenderUninstall;piRenderUninstall();piScope(window._piScope||\'install\');\n if(document.getElementById(\'pmDevice\')){pmDevice.innerHTML=piDevice.innerHTML;pmDevice.value=piDevice.value;pmDevice.onchange=pmRender;pmSearch.oninput=pmRender;pmRender();pmRecent.innerHTML=(d.recent_patch||[]).length?(d.recent_patch||[]).map(function(r){return \'<p><span class=pill>\'+esc(r.status)+\'</span> \'+esc(r.headline)+\'</p>\'}).join(\'\'):\'No patch commands yet.\';}\n piRecent.innerHTML=(d.recent||[]).length?(d.recent||[]).map(function(r){return \'<p><span class=pill>\'+esc(r.status)+\'</span> \'+esc(r.headline)+\'</p>\'}).join(\'\'):\'No Post-Install jobs yet.\';\n if(typeof pwEyes===\'function\')pwEyes(document.getElementById(\'t-postinstall\'));\n }catch(e){piGuide.textContent=\'Could not load Post-Install catalogue — Retry by reopening this tab.\'}};\nwindow.piPreview=async function(){var d=await post(\'/api/postinstall/preview\',{form:piForm()});\n piPlan.innerHTML=\'<div class=card><h4>Preview — nothing pushed yet</h4><ol>\'+(d.steps||[]).map(function(x){return \'<li>\'+esc(x)+\'</li>\'}).join(\'\')+\'</ol>\'\n +((d.refused_protected||[]).length?\'<p>Protected refused: \'+esc(d.refused_protected.join(\', \'))+\'</p>\':\'\')\n +\'<p class=muted>Agent script: \'+esc(d.script_lines)+\' lines, restore point first, progress/log reported back.</p></div>\';\n piMsg.textContent=\'Preview ready — tick confirm, enter password, Push.\';};\nwindow.piPush=async function(){if(!piConfirm.checked){piMsg.textContent=\'Preview first, then tick confirm.\';return}\n var d=await post(\'/api/postinstall/push\',{device:piDevice.value,form:piForm(),confirm:true,\n  username:piUser.value,password:piPw.value,totp:piTotp.value});\n piMsg.textContent=d.plain||d.message||d.error||\'\';if(d.ok)loadPostInstall();};\nwindow.pmRender=function(){var dev=pmDevice.value,q=(pmSearch.value||\'\').toLowerCase(),all=document.querySelector(\'input[name=pmMode]:checked\').value==\'all\';var apps=((window._piCat||{}).installed_apps||[]).filter(function(a){return a.device===dev&&(!q||a.name.toLowerCase().indexOf(q)>=0)});pmApps.innerHTML=all?\'<p class=muted>Patch ALL apps on this machine (winget upgrade --all).</p>\':(apps.length?apps.slice(0,300).map(function(a){return \'<label style="display:block;overflow-wrap:anywhere"><input type=checkbox class=pm-app value="\'+esc(a.id)+\'" data-name="\'+esc(a.name)+\'" onchange="pmCountFn()"> \'+esc(a.name)+\' <small class=muted>\'+esc(a.id)+\' · \'+esc(a.category)+(a.version?\' · \'+esc(a.version):\'\')+\'</small></label>\'}).join(\'\'):\'<p class=muted>No detected apps for this machine yet — Rescan machine (Apps tab) first, or choose Patch ALL.</p>\');pmCountFn();};\nwindow.pmCountFn=function(){var n=document.querySelectorAll(\'.pm-app:checked\').length;pmCount.textContent=n+\' selected\';};\nwindow.pmSelect=function(v){document.querySelectorAll(\'.pm-app\').forEach(function(c){c.checked=v});pmCountFn();};\nfunction pmForm(){var sel=[];document.querySelectorAll(\'.pm-app:checked\').forEach(function(c){sel.push({id:c.value,name:c.dataset.name})});return {mode:document.querySelector(\'input[name=pmMode]:checked\').value,patch_pick:sel,restore_point:pmRestore.checked,patch_schedule:{enabled:pmSched.checked,frequency:pmFreq.value,day:pmDay.value,time:pmTime.value}};}\nwindow.pmPreview=async function(){var d=await post(\'/api/patch-machine/preview\',{form:pmForm()});if(!d.ok){pmMsg.textContent=d.error||\'Preview failed\';return}pmPlan.innerHTML=\'<div class=card><h4>Preview — nothing sent yet</h4><ol>\'+(d.steps||[]).map(function(x){return \'<li>\'+esc(x)+\'</li>\'}).join(\'\')+\'</ol><p class=muted>Agent script: \'+esc(d.script_lines)+\' lines. Restore point first, progress/result reported to Agent Actions.</p></div>\';pmMsg.textContent=\'Preview ready — tick confirm, Confirm-it\\\'s-you, Send patch command.\';};\nwindow.pmPoll=function(id){var tick=async function(){try{var d=await (await fetch(\'/api/patch-machine/status?command_id=\'+id)).json();if(d.ok){pmBar.style.width=(d.progress||0)+\'%\';pmStatus.textContent=\'Command #\'+d.command_id+\' · \'+d.status+\' · \'+(d.progress||0)+\'% — \'+d.plain;if(d.status==\'done\'){loadPostInstall();return}}}catch(e){}setTimeout(tick,5000)};tick();};\nwindow.pmPush=async function(){if(!pmConfirm.checked){pmMsg.textContent=\'Preview first, then tick confirm.\';return}var d=await post(\'/api/patch-machine/push\',{device:pmDevice.value,form:pmForm(),confirm:true,username:pmUser.value,password:pmPw.value,totp:pmTotp.value});pmMsg.textContent=d.plain||d.message||d.error||\'\';if(d.ok){pmBar.style.width=(d.progress||10)+\'%\';pmStatus.textContent=\'Command #\'+d.command_id+\' · pending · \'+(d.progress||10)+\'% — \'+d.plain;pmPoll(d.command_id);}};\n\nshow(\'overview\');setInterval(()=>clock.textContent=new Date().toLocaleTimeString(),1000);\nconst PALETTE=[\'#7b5cff\',\'#f2c14e\',\'#3ddc84\',\'#e5484d\',\'#38b6ff\',\'#ff8ac2\',\'#ffa94d\',\'#9be15d\'];\nfunction hbarChart(data){data=(data||[]).filter(r=>r&&(r.c>0||r.label));const m=Math.max(1,...data.map(r=>r.c||0));\n return data.map((r,i)=>`<div style="margin:7px 0"><div style="display:flex;justify-content:space-between;gap:10px"><span style="min-width:0;overflow-wrap:anywhere">${esc(r.label&&r.hostname!==undefined?r.label:r.k)}</span><b style="white-space:nowrap">${esc(r.value_label??r.c)}</b></div><div class=hbar><i style="width:${(r.c||0)/m*100}%;background:${PALETTE[i%PALETTE.length]}"></i></div></div>`).join(\'\')||\'<span class=muted>no data yet</span>\'}\nfunction donutChart(data,center){data=(data||[]).filter(r=>r&&r.c>0);const tot=data.reduce((a,r)=>a+r.c,0);\n if(!tot)return \'<p class=muted>No chart data yet.</p>\';let acc=0;const seg=data.map((r,i)=>{const a=acc/tot*100;acc+=r.c;return `${PALETTE[i%PALETTE.length]} ${a}% ${acc/tot*100}%`}).join(\',\');\n return `<div class=chartrow><div class="donut sm" style="background:conic-gradient(${seg})"><span>${esc(center||tot)}</span></div><div class=legend>${data.map((r,i)=>`<div><span class=sw style="background:${PALETTE[i%PALETTE.length]}"></span><span class=lk>${esc(r.k)}</span><b>${r.c}</b><small>${Math.round(r.c/tot*100)}%</small></div>`).join(\'\')}</div></div>`}\nfunction gauge(label,val,max,note){const pct=max?Math.min(100,Math.round(val/max*100)):0;\n return `<div style="margin:9px 0"><div style="display:flex;justify-content:space-between;gap:10px"><span>${esc(label)}</span><b>${pct}%</b></div><div class=hbar><i style="width:${pct}%"></i></div>${note?`<small>${esc(note)}</small>`:\'\'}</div>`}\nfunction bars(id,data){document.getElementById(id).innerHTML=hbarChart(data)}\n// Window controls on every section/card: minimize/collapse, maximize, fullscreen. State remembered.\nconst WINKEY=\'kirrawatch-card-state\';\nfunction winState(){try{return JSON.parse(localStorage.getItem(WINKEY)||\'{}\')}catch(e){return{}}}\nfunction saveWin(k,v){const s=winState();s[k]={...(s[k]||{}),...v};try{localStorage.setItem(WINKEY,JSON.stringify(s))}catch(e){}}\nfunction cardKey(el,i){const h=el.querySelector(\'h2,h3\');const t=(h?h.textContent:\'card\').trim().toLowerCase().replace(/[^a-z0-9]+/g,\'-\').slice(0,60);return t+\'#\'+i}\nfunction decorateCards(){\n document.querySelectorAll(\'.card,.summary,.srccard\').forEach((el,i)=>{\n  if(el.closest(\'#cards\'))return;\n  if(el.querySelector(\':scope > .winbar\'))return;\n  const key=cardKey(el,i);el.dataset.winkey=key;\n  const bar=document.createElement(\'div\');bar.className=\'winbar\';\n  bar.innerHTML=\'<button title="Minimize / collapse" aria-label="Minimize">\\u2212</button><button title="Maximize / restore" aria-label="Maximize">\\u25a1</button><button title="Fullscreen" aria-label="Fullscreen">\\u26f6</button>\';\n  const btns=bar.querySelectorAll(\'button\'),bMin=btns[0],bMax=btns[1],bFull=btns[2];\n  bMin.onclick=()=>{el.classList.toggle(\'collapsed\');saveWin(key,{collapsed:el.classList.contains(\'collapsed\')});bMin.textContent=el.classList.contains(\'collapsed\')?\'+\':\'\\u2212\'};\n  bMax.onclick=()=>{el.classList.toggle(\'maximized\');saveWin(key,{maximized:el.classList.contains(\'maximized\')});el.scrollIntoView({behavior:\'smooth\',block:\'start\'})};\n  bFull.onclick=()=>{if(document.fullscreenElement)document.exitFullscreen();else if(el.requestFullscreen)el.requestFullscreen()};\n  el.prepend(bar);\n  const st=winState()[key]||{};\n  if(st.collapsed){el.classList.add(\'collapsed\');bMin.textContent=\'+\'}\n  if(st.maximized)el.classList.add(\'maximized\');\n });}\nfunction allCards(collapse){document.querySelectorAll(\'.card,.summary,.srccard\').forEach(el=>{if(el.closest(\'#cards\'))return;el.classList.toggle(\'collapsed\',collapse);if(el.dataset.winkey)saveWin(el.dataset.winkey,{collapsed:collapse})})}\n\nlet lastInv=null;\nasync function investigateWarning(btn){const kind=btn.dataset.kind||\'all\';let params={};try{params=JSON.parse(decodeURIComponent(btn.dataset.params||\'%7B%7D\'))}catch(e){}\n investigation.innerHTML=\'<div class=card><h3>🔎 Investigating…</h3><p class=muted>Collecting devices, IPs, timeline and evidence.</p></div>\';\n investigation.scrollIntoView({behavior:\'smooth\',block:\'start\'});\n try{const r=await fetch(\'/api/investigate?kind=\'+encodeURIComponent(kind)+\'&params=\'+encodeURIComponent(JSON.stringify(params)));\n  const d=await r.json();lastInv=d;renderInvestigation(d);}catch(e){investigation.innerHTML=\'<div class=card><h3>Investigation failed</h3><p>\'+esc(e.message||e)+\'</p></div>\'}}\nfunction invTable(title,rows,cols){if(!rows||!rows.length)return \'\';return `<h4>${esc(title)}</h4><div class=tablewrap><table><tr>${cols.map(c=>`<th>${esc(c[0])}</th>`).join(\'\')}</tr>${rows.map(r=>`<tr>${cols.map(c=>`<td>${esc(r[c[1]]??\'\')}</td>`).join(\'\')}</tr>`).join(\'\')}</table></div>`}\nfunction renderInvestigation(d){const mx=Math.max(1,...(d.timeline||[]).map(x=>x.c));\n investigation.innerHTML=`<div class=card style="border:2px solid #f2c14e"><h3>🔎 Investigation — ${esc(d.title)}</h3>\n <p>${esc(d.plain)}</p><p><b>Verdict:</b> ${esc(d.verdict)}</p>\n <p><span class=pill>${d.count} events / ${d.hours}h</span> <span class=pill>${d.blocked} blocked</span> <span class=pill>${d.allowed} allowed</span> <span class=pill>max severity ${d.max_severity}</span> <span class=pill>${esc(d.bytes_human)} data</span></p>\n <p class=muted>First seen: ${esc(d.first_seen||\'—\')} · Last seen: ${esc(d.last_seen||\'—\')}</p>\n ${invTable(\'Devices involved (hostname first, IP underneath)\',d.devices,[[\'Agent\',\'agent_label\'],[\'Hostname\',\'hostname\'],[\'IP address\',\'ip_address\'],[\'Events\',\'c\'],[\'Blocked\',\'blocked\'],[\'Max sev\',\'max_sev\'],[\'First seen\',\'first_seen\'],[\'Last seen\',\'last_seen\']])}\n ${invTable(\'Destinations contacted (hostname first where known)\',d.destinations,[[\'Hostname\',\'hostname\'],[\'IP address\',\'ip_address\'],[\'Events\',\'c\']])}\n ${invTable(\'Ports (door numbers)\',d.ports,[[\'Port\',\'k\'],[\'Events\',\'c\'],[\'Plain meaning\',\'meaning\']])}\n ${invTable(\'Countries / sources / categories\',[...(d.countries||[]).map(x=>({k:\'Country: \'+x.k,c:x.c})),...(d.sources||[]).map(x=>({k:\'Source: \'+x.k,c:x.c})),...(d.categories||[]).map(x=>({k:\'Category: \'+x.k,c:x.c})),...(d.mitre||[]).map(x=>({k:\'MITRE: \'+x.k,c:x.c}))],[[\'Item\',\'k\'],[\'Events\',\'c\']])}\n <h4>Timeline (events per hour)</h4><div class=bar>${(d.timeline||[]).map(x=>`<div title="${esc(x.hour)}: ${x.c} events, ${x.blocked||0} blocked" style="height:${Math.max(4,Math.round(x.c/mx*100))}%"></div>`).join(\'\')||\'<span class=muted>No timeline data</span>\'}</div>\n ${invTable(\'Related activity from same device(s) — other categories\',d.related,[[\'Hostname\',\'hostname\'],[\'IP address\',\'ip_address\'],[\'Category\',\'category\'],[\'Events\',\'c\'],[\'Max sev\',\'max_sev\']])}\n ${invEvidence(d.evidence)}\n <h4>What to do next</h4><ol>${(d.actions||[]).map(a=>`<li>${esc(a)}</li>`).join(\'\')}</ol>\n <p><button class=btn onclick="invHunt()">Open in Events / Hunt</button> <button class=btn onclick="invCase()">Create Case from this</button> <button class=btn onclick="invPatch()">Patch now (sample) — ${esc(((d.devices||[])[0]||{}).agent_label||\'device agent\')}</button> <button class=btn onclick="invCopy()">Copy investigation summary</button> <button class=btn onclick="investigation.innerHTML=\'\'">Close</button></p></div>`;\n async function loadAgentDownloads(){const el=document.getElementById(\'agent_downloads\');if(!el)return;try{const r=await fetch(\'/api/agent-downloads\');const d=await r.json();const fmt=n=>n==null?\'—\':(n>=1048576?(n/1048576).toFixed(1)+\' MB (\'+n+\' bytes)\':n+\' bytes\');let h=\'<div class=tablewrap><table><tr><th>File</th><th>Version</th><th>Size</th><th>SHA-256</th><th>Download</th></tr>\';for(const f of (d.files||[])){h+=\'<tr><td><b>\'+esc(f.name)+\'</b><br><small>\'+esc(f.label)+\' — \'+esc(f.note)+\'</small></td><td>\'+esc(f.version)+\'</td><td><small>\'+esc(fmt(f.size))+\'</small></td><td><small>\'+(f.sha256?esc(f.sha256):\'not hosted on this server yet\')+\'</small></td><td>\'+(f.available&&f.download_url?\'<a class=btn href="\'+esc(f.download_url)+\'">⬇ Download</a>\':\'<small>\'+esc(f.not_hosted_message||\'Not hosted on this server yet.\')+\'</small>\')+\'</td></tr>\'}h+=\'</table></div><p><small>\'+esc(d.note||\'\')+\'</small></p><p><small>\'+esc(d.admin_instructions||\'\')+\'</small></p>\';el.innerHTML=h}catch(e){el.innerHTML=\'<p><small>Could not check this server for the EXE/MSI files — reload the page, or ask an admin to place the EXE/MSI files in the agent-downloads folder on this server.</small></p>\'}}\ndecorateCards();loadAgentDownloads();}\nfunction invEvidence(rows){if(!rows||!rows.length)return "";return `<h4>Evidence — latest ${rows.length} matching events</h4><div class=tablewrap><table class=evtable><tr><th>Time</th><th>Hostname</th><th>IP address</th><th>Dest hostname</th><th>Dest IP address</th><th>Port</th><th>Service</th><th>Action</th><th>Sev</th><th>Category</th><th>Source</th><th>Message</th><th>Case</th></tr>${rows.map((e,i)=>`<tr><td>${esc(e.ts)}</td><td>${esc(e.hostname||e.src_host||e.device||\'Unknown\')}</td><td>${esc(e.ip_address||e.src_ip)}</td><td>${esc(e.dst_hostname||e.dst_host||\'Unknown\')}</td><td>${esc(e.dst_ip_address||e.dst_ip)}</td><td>${esc(e.dst_port??"")}</td><td>${esc(e.service)}</td><td>${esc(e.action)}</td><td>${esc(e.severity)}</td><td>${esc(e.category)}</td><td>${esc(e.vendor)}</td><td>${esc(e.message)}</td><td><button class="btn casebtn" onclick="invEvidenceCase(${i})">Create Case</button></td></tr>`).join("")}</table></div>`}\nasync function createCaseFromEventId(id){if(!id){kwAlert("This event has no id yet — refresh and try again.","Create Case");return}const d=await post("/api/cases/from-event",{event_id:id});if(!d.ok){kwAlert(d.error||"Could not create case","Create Case");return}window.openCaseId=d.id;show("cases");await loadCases();caseMsg.textContent=d.message||("Case #"+d.id+" created.");const row=document.getElementById("case-row-"+d.id);if(row){row.scrollIntoView({behavior:"smooth",block:"center"});row.style.outline="2px solid #f2c14e"}load()}\nfunction eventCase(i){const e=(window.lastEvents||[])[i];if(e)createCaseFromEventId(e.id)}\nfunction invEvidenceCase(i){const e=((lastInv||{}).evidence||[])[i];if(e)createCaseFromEventId(e.id)}\nasync function caseCheck(id,ix,done){await post("/api/cases/checklist",{id:id,index:ix,done:done});window.openCaseId=id;loadCases()}\n\nfunction patchAgentLabel(){const v=patchDevice.value.trim();patchAgent.textContent=v?(\'KirraWatch Agent — \'+v):\'KirraWatch Agent — choose a device\'}\nfunction patchOpen(device,caseId,ip){show(\'cases\');if(device)patchDevice.value=device;patchDevice.dataset.ip=ip||\'\';if(caseId)patchCaseId.value=caseId;patchAgentLabel();patchCard.scrollIntoView({behavior:\'smooth\'});patchDryRun();patchStatus()}\nasync function patchDryRun(){if(!patchDevice.value.trim()){patchMsg.textContent=\'Type the device name first.\';return}const d=await post(\'/api/patch/dry-run\',{device:patchDevice.value.trim(),device_ip:patchDevice.dataset.ip||\'\',scope:patchScope.value,platform:patchPlatform.value});if(d.agent_label)patchAgent.textContent=d.agent_label;patchPkgs.innerHTML=d.ok?`<p><b>${esc(d.agent_label||\'\')} — exact packages (dry-run, sample):</b> ${(d.updates&&d.updates.length?d.updates.map(u=>`<span class=pill>${esc(u.kb)} — ${esc(u.title)}${u.size_mb?\' · \'+u.size_mb+\' MB\':\'\'}${u.reboot?\' · reboot\':\'\'}</span>`).join(\' \'):(d.packages||[]).map(x=>`<span class=pill>${esc(x)}</span>`).join(\' \'))}</p><p class=muted>${esc(d.plain)}</p>`:\'<p>\'+esc(d.error||\'Dry-run failed\')+\'</p>\'}\n\nfunction applyStepup(st){if(!st)return;window.stepupState=st;\n const warn=st.warning||\'\';[\'patchStepupWarn\',\'rebootStepupWarn\'].forEach(id=>{const el=document.getElementById(id);if(el){el.style.display=warn?\'\':\'none\';el.textContent=warn}});\n [\'patchPkBtn\',\'rebootPkBtn\'].forEach(id=>{const el=document.getElementById(id);if(el)el.style.display=st.passkey_enrolled?\'\':\'none\'});\n [\'patchUser\',\'rebootUser\'].forEach(id=>{const el=document.getElementById(id);if(el)el.style.display=st.mfa_enrolled?\'none\':\'\'});\n const rm=document.getElementById(\'requireMfa\');if(rm)rm.checked=!!st.require_mfa_privileged;}\nasync function loadStepup(){const d=await(await fetch(\'/api/security/status\')).json();applyStepup(d.stepup);return d.stepup}\nasync function stepupPasskey(where){const msg=where===\'reboot\'?rebootMsg:patchMsg;try{\n const o=await post(\'/api/security/passkey/stepup/options\',{});if(o.error)throw new Error(o.error);\n const cred=await navigator.credentials.get({publicKey:{challenge:ub64B(o.challenge),rpId:o.rpId,timeout:120000,userVerification:\'preferred\',allowCredentials:o.allowCredentials.map(id=>({type:\'public-key\',id:ub64B(id)}))}});\n const d=await post(\'/api/security/passkey/stepup/verify\',{id:b64uB(cred.rawId),response:{clientDataJSON:b64uB(cred.response.clientDataJSON),authenticatorData:b64uB(cred.response.authenticatorData),signature:b64uB(cred.response.signature)}});\n if(!d.ok)throw new Error(d.error||\'passkey confirm failed\');\n window.stepupToken=d.elevation_token;msg.textContent=d.plain+\' Now press \'+(where===\'reboot\'?\'Reboot now\':\'Save consent & Patch now\')+\'.\';\n}catch(e){msg.textContent=e.message}}\nasync function savePolicy(){const d=await post(\'/api/security/policy\',{require_mfa_privileged:requireMfa.checked,username:secUser.value,password:secPw.value,totp:secCode.value,elevation_token:window.stepupToken||\'\'});\n secMsg.textContent=(d.message||d.error||\'\')+(d.warning?\' \'+d.warning:\'\');applyStepup(d.stepup);loadStepup().catch(()=>{})}\nasync function patchNow(){const dev=patchDevice.value.trim();if(!dev){patchMsg.textContent=\'Type the device name first.\';return}const consent=document.querySelector(\'input[name=patchConsent]:checked\').value;const cred={username:patchUser.value,password:patchPw.value,totp:patchTotp.value,elevation_token:window.stepupToken||\'\',device_ip:patchDevice.dataset.ip||\'\'};let d=await post(\'/api/patch/consent\',{device:dev,scope:consent,ask_reboot:patchAskReboot.checked,maintenance_window:patchWindow.value,...cred});if(!d.ok){patchMsg.textContent=d.error||\'Consent failed\';return}patchMsg.textContent=d.message;d=await post(\'/api/patch/run\',{device:dev,scope:patchScope.value,platform:patchPlatform.value,case_id:patchCaseId.value,...cred});patchPw.value=\'\';patchTotp.value=\'\';patchMsg.textContent=(d.warning?d.warning+\' \':\'\')+(d.agent_label?d.agent_label+\': \':\'\')+(d.message||d.error||\'Patch failed\')+\' \'+(d.plain||\'\')+(d.case_id?\' Case #\'+d.case_id+(d.auto_closed?\' auto-closed (verified).\':\' stays open.\'):\'\');patchStatus();loadCases();loadActionNeeded(true)}\nasync function patchRevoke(){const d=await post(\'/api/patch/consent/revoke\',{device:patchDevice.value.trim(),device_ip:patchDevice.dataset.ip||\'\'});patchMsg.textContent=d.message||d.error||\'\';patchStatus()}\nasync function patchStatus(){loadStepup().catch(()=>{});try{const d=await(await fetch(\'/api/patch/status?device=\'+encodeURIComponent(patchDevice.value.trim()))).json();if(d.agent_label)patchAgent.textContent=d.agent_label;patchJobs.innerHTML=\'<p class=muted>\'+esc(d.plain)+\'</p>\'+(d.consent?\'<p>Consent: <b>\'+esc(d.consent.scope)+\'</b> for \'+esc(d.consent.agent_label||d.consent.device)+(d.consent.revoked_at?\' (revoked)\':\'\')+\', re-confirm \'+esc((d.consent.reconfirm_at||\'\').slice(0,10))+\'</p>\':\'<p class=muted>No consent saved for this device yet.</p>\')+(d.jobs||[]).slice(0,5).map(j=>`<p><small>${esc(j.created)} · ${esc(j.agent_label||j.device)} · ${esc(j.scope)} · ${esc(j.status)}${j.case_id?\' · Case #\'+esc(j.case_id):\'\'} · ${(j.packages||[]).map(esc).join(\', \')}</small></p>`).join(\'\')}catch(e){}}\nfunction invPatch(){if(!lastInv)return;const dev=(lastInv.devices||[])[0]||{};patchOpen(dev.hostname||dev.device||dev.src_ip||\'\',\'\',dev.src_ip||\'\')}\nlet pendingActions=[],rebootCurrent=null,rebootPopupSeen=new Set();\nfunction pendingItemHtml(x){return `<div class=pendingitem><b>${esc(x.agent_label)}</b> <span class="badge amber">waiting ${esc(x.age_human)}</span>${x.snoozed?\'<span class=badge>snoozed</span>\':\'\'}<p>${esc(x.why)}</p><p><small>Case ${x.case_id?\'#\'+esc(x.case_id):\'—\'} · packages: ${esc((x.packages||[]).join(\', \'))} · sample</small></p><button class=btn onclick="openRebootPopup(${x.id})">Confirm reboot…</button> <button class=btn onclick="openPendingCase(${x.case_id||0})">Open Case</button></div>`}\nasync function loadActionNeeded(showPopup){try{const d=await(await fetch(\'/api/action-needed\')).json();pendingActions=d.pending||[];const n=d.count||0;actionBadge.textContent=n;if(typeof dockSetActionCount==\'function\')dockSetActionCount(n);const nb=document.getElementById(\'navActionBadge\');if(nb){nb.textContent=n;nb.style.display=n?\'\':\'none\'}const html=pendingActions.length?pendingActions.map(pendingItemHtml).join(\'\'):\'<p class=muted>Nothing waiting. Reboot confirmations will appear here and as a popup.</p>\';actionNeededList.innerHTML=html;const cl=document.getElementById(\'casesActionList\');if(cl)cl.innerHTML=html;const due=pendingActions.find(x=>x.popup_due&&!rebootPopupSeen.has(x.id));if(due&&(showPopup||!rebootCurrent))openRebootPopup(due.id)}catch(e){}}\nfunction openPendingCase(id){if(!id)return;window.openCaseId=id;show(\'cases\');loadCases().then(()=>{const r=document.getElementById(\'case-row-\'+id);if(r)r.scrollIntoView({behavior:\'smooth\',block:\'center\'})})}\nfunction openRebootPopup(id){const x=pendingActions.find(y=>y.id==id);if(!x)return;rebootCurrent=x;rebootPopupSeen.add(x.id);rebootTitle.textContent=\'Reboot confirmation — \'+x.agent_label;rebootBody.innerHTML=`<p>${esc(x.why)}</p><p><b>Waiting:</b> ${esc(x.age_human)} · <b>Case:</b> ${x.case_id?\'#\'+esc(x.case_id):\'—\'} · <b>Packages:</b> ${esc((x.packages||[]).join(\', \'))}</p><p class=muted>Reboot now needs Confirm it\'s you below. Snooze/Tonight/Later keeps it in Action Needed and the case open.</p>`;rebootMsg.textContent=\'\';rebootCaseBtn.onclick=()=>{rebootModal.classList.remove(\'on\');openPendingCase(x.case_id)};rebootNowBtn.onclick=rebootNow;rebootModal.classList.add(\'on\')}\nasync function rebootNow(){if(!rebootCurrent)return;const d=await post(\'/api/patch/reboot-consent\',{job_id:rebootCurrent.id,username:rebootUser.value,password:rebootPw.value,totp:rebootTotp.value,elevation_token:window.stepupToken||\'\'});rebootPw.value=\'\';rebootTotp.value=\'\';rebootMsg.textContent=(d.message||d.error||\'\')+(d.warning?\' \'+d.warning:\'\');if(d.ok){rebootModal.classList.remove(\'on\');rebootCurrent=null;loadActionNeeded();loadCases();loadAgentActions()}}\nasync function rebootSnooze(choice){if(!rebootCurrent)return;const d=await post(\'/api/patch/reboot-snooze\',{job_id:rebootCurrent.id,choice});rebootMsg.textContent=d.message||d.error||\'\';if(d.ok){rebootModal.classList.remove(\'on\');rebootCurrent=null;loadActionNeeded();loadCases();loadAgentActions()}}\nasync function loadAgentActions(){const q=new URLSearchParams({device:aaDevice.value.trim(),action:aaAction.value,status:aaStatus.value,days:aaDays.value});const d=await(await fetch(\'/api/agent-actions?\'+q)).json();aaWeekly.innerHTML=\'<p><b>This week:</b> \'+esc((d.weekly||{}).plain||\'\')+\'</p>\';aaList.innerHTML=\'<div class=tablewrap><table><tr><th>When</th><th>Hostname</th><th>IP address</th><th>Action</th><th>Status</th><th>What happened</th></tr>\'+(d.actions||[]).map(a=>`<tr><td>${esc(a.ts)}</td><td>${esc(a.hostname||a.device||\'Unknown\')}</td><td>${esc(a.ip_address||a.device_ip||\'\')}</td><td>${esc(a.action)}</td><td>${esc(a.status)}</td><td>${esc(a.headline)}</td></tr>`).join(\'\')+\'</table></div>\'+(d.actions||[]).map(a=>`<details class=finding><summary><span class=badge>${esc(a.status)}</span> ${esc(a.headline)} <small>${esc(a.ts)}${a.sample?\' · sample\':\'\'}</small></summary><p>Hostname: <b>${esc(a.hostname||a.device||\'Unknown\')}</b> · IP address: <b>${esc(a.ip_address||a.device_ip||\'\')}</b> · Agent: <b>${esc(a.agent_label||a.device)}</b> · Action: ${esc(a.action)} · By: ${esc(a.actor)} · Consent: ${esc(a.consent_scope||\'-\')} · Job: ${esc(a.job_uid||\'-\')}${a.case_id?\' · Case #\'+esc(a.case_id):\'\'} · Duration: ${esc(a.duration_s)}s</p><pre style="white-space:pre-wrap">${esc(JSON.stringify(a.detail||{},null,2))}</pre></details>`).join(\'\')||\'<p class=muted>No agent actions match.</p>\'}\nfunction invHunt(){if(!lastInv)return;show(\'events\');q.value=lastInv.hunt_query||\'\';vendor.value=\'\';action.value=\'\';loadEvents()}\nfunction invCase(){if(!lastInv)return;show(\'cases\');const dev=(lastInv.devices||[])[0]||{};\n caseTitle.value=lastInv.title+\' — \'+(dev.hostname||dev.src_ip||\'device\');caseDevice.value=dev.hostname||dev.src_ip||\'\';\n caseSource.value=((lastInv.sources||[])[0]||{}).k||\'\';caseSev.value=lastInv.max_severity>=8?\'high\':\'medium\';\n caseEvidence.value=lastInv.count+\' events, first \'+lastInv.first_seen+\', last \'+lastInv.last_seen+\', blocked \'+lastInv.blocked+\', allowed \'+lastInv.allowed+\'. Devices: \'+(lastInv.devices||[]).map(x=>(x.hostname||x.device)+\' \'+x.src_ip+\' (\'+x.c+\')\').join(\', \')+\'. Destinations: \'+(lastInv.destinations||[]).map(x=>x.k+\' (\'+x.c+\')\').join(\', \')+\'. Ports: \'+(lastInv.ports||[]).map(x=>x.k+\' (\'+x.c+\')\').join(\', \');\n caseNotes.value=lastInv.verdict+\' Next: \'+(lastInv.actions||[]).join(\' \');caseTitle.scrollIntoView({behavior:\'smooth\'})}\nasync function invCopy(){if(!lastInv)return;const t=\'KirraWatch investigation: \'+lastInv.title+\'\\n\'+lastInv.verdict+\'\\n\'+lastInv.count+\' events, first \'+lastInv.first_seen+\', last \'+lastInv.last_seen+\'\\nDevices: \'+(lastInv.devices||[]).map(x=>(x.hostname||x.device)+\' \'+x.src_ip+\' (\'+x.c+\' events)\').join(\', \')+\'\\nDestinations: \'+(lastInv.destinations||[]).map(x=>x.k).join(\', \')+\'\\nPorts: \'+(lastInv.ports||[]).map(x=>x.k).join(\', \');\n try{await navigator.clipboard.writeText(t);kwAlert(\'Investigation summary copied.\',\'Copy summary\')}catch(e){await kwPrompt(\'Copy investigation summary:\',t,\'Copy summary\')}}\nfunction render(s){\n const sm=s.summary||{};\n summary.dataset.done=1;summary.innerHTML=`<h2 style="margin:4px 0"><span class="light ${esc(sm.status)}"></span>${esc(sm.headline)}</h2><p><b>Action needed?</b> <span class="badge ${esc(sm.status)}">${sm.action_needed?"YES":"NO"}</span> ${esc(sm.action_text)}</p><h3>What happened (plain English)</h3><ul>${(sm.what_happened||[]).map(x=>`<li>${esc(x)}</li>`).join("")}</ul><h3>Warnings — click Investigate for devices, IPs, timeline &amp; evidence</h3>${(sm.warnings||[]).length?(sm.warnings||[]).map(w=>`<details class=finding><summary><span class="badge ${esc(w.level)}">${esc(w.level.toUpperCase())}</span> ${esc(w.title)} <span class=badge>${esc(w.source||"")}</span></summary><p>${esc(w.detail)}</p><p><b>Suggested action:</b> ${esc(w.action)}</p><p><button class=btn data-kind="${esc(w.kind||\'all\')}" data-params="${esc(encodeURIComponent(JSON.stringify(w.params||{})))}" onclick="investigateWarning(this)">🔎 Investigate — devices, IPs, timeline, evidence</button></p></details>`).join(""):"<p class=muted>No warnings. Green means nothing needs your action.</p>"}<details class=finding><summary>Suggested next steps</summary><ul>${(sm.suggestions||[]).map(x=>`<li>${esc(x)}</li>`).join("")}</ul></details><details class=finding><summary>What the numbers mean</summary><ul>${(sm.numbers_explained||[]).map(x=>`<li>${esc(x)}</li>`).join("")}</ul></details><details class=finding><summary>What is this? — plain-English glossary</summary>${(sm.glossary||[]).map(g=>`<details class=finding><summary>${esc(g.term)}</summary><p>${esc(g.meaning)}</p></details>`).join("")}</details>`;\n sources.innerHTML=(sm.sources||[]).map(x=>`<div class=srccard><span class=badge>${esc(x.label)}</span> <span class=badge>${esc(x.data_type||"Log messages")}</span><p><b>${x.c}</b> events · ${x.blocked} blocked${x.bytes?` · ${esc(x.bytes_human)} data`:""}</p>${gauge(\'Blocked share\',x.blocked||0,Math.max(1,x.c||0),\'Blocked = stopped by firewall (good).\')}<small>Last received: ${esc(x.last_received)}${x.devices&&x.devices.length?`<br>Devices: ${esc(x.devices.join(", "))}`:""}</small><details class=finding><summary>What is this?</summary><p><b>Data type received:</b> ${esc(x.data_type||"Log messages")}</p><p>${esc(x.meaning||"")}</p></details></div>`).join("")||"<div class=srccard>No sources yet — point any firewall/router/server syslog 5514 / flow records 2055 here.</div>";\n const e8d=sm.essential_eight||{};e8.innerHTML=`<h2 style="margin:4px 0">Essential Eight (ASD) — where you stand</h2><p>${esc(e8d.overall||"")}</p>${donutChart([{k:\'Partly seen\',c:(e8d.controls||[]).filter(c=>c.status==\'partly\').length},{k:\'No evidence yet\',c:(e8d.controls||[]).filter(c=>c.status!=\'partly\').length}],(e8d.controls||[]).filter(c=>c.status==\'partly\').length+\'/8 partly seen\')}${gauge(\'Controls with some evidence\',(e8d.controls||[]).filter(c=>c.status==\'partly\').length,8,\'Evidence seen is not the same as proven — see each control below.\')}${(e8d.controls||[]).map(c=>`<details class=finding><summary>${c.n}. ${esc(c.name)} <span class="badge ${c.status=="partly"?"amber":""}">${c.status=="partly"?"PARTLY SEEN":"NO EVIDENCE YET"}</span> <span class=badge>${esc(c.source)}</span></summary><p>${esc(c.plain)}</p><p><b>Evidence:</b> ${esc(c.evidence)}</p><p><b>Gap:</b> ${esc(c.gap)}</p><p><b>Action:</b> ${esc(c.action)}</p></details>`).join("")}<p><b>Next:</b> ${esc(e8d.next||"")}</p><p class=muted>Indicative guide from logs only — not a formal audit, not a maturity-level claim.</p>`;\n const socd=sm.soc||{};const panel=(p,extra,cls)=>p?`<div class="card ${cls||\'\'}"><h3>${esc(p.title)}</h3><span class=badge>${esc(p.source||"")}</span><p>${esc(p.plain||"")}</p>${extra||""}${p.action?`<details class=finding><summary>Action</summary><p>${esc(p.action)}</p></details>`:""}</div>`:"";\n const assetRow=a=>`<div class=asset><div class=nm>Hostname: ${a.known?\'\':\'\\u26a0 \'}${esc(a.hostname||a.name||\'Unknown\')}<br><small>IP address: ${esc(a.ip_address||a.ip)}${a.host_source?\' · \'+esc(a.host_source):\'\'}</small> <button class="btn casebtn" onclick="aliasFor(\'${esc(a.ip)}\')">✏ Name</button>${a.warning?`<br><small class=blocked>${esc(a.warning)}</small>`:\'\'}</div><div class=cnt><b>${a.c}</b> events<br><span class="badge ${a.blocked?\'red\':\'green\'}">${a.blocked||0} blocked</span></div><div class=meta><span class=badge>${esc(a.source)}</span><small>Last seen ${esc(a.last_seen)}</small><div class=minibar title="Blocked share"><i style="width:${a.c?Math.round((a.blocked||0)/a.c*100):0}%"></i></div></div></div>`;\n const aItems=(socd.assets||{}).items||[];\n const assetsExtra=`${donutChart((socd.assets||{}).chart,aItems.length+\' devices\')}<h4>Most active devices</h4>${hbarChart(aItems.slice(0,5).map(a=>({k:a.ip,hostname:a.hostname,label:a.label||a.name,c:a.c})))}${gauge(\'Events blocked\',(socd.assets||{}).blocked||0,Math.max(1,(socd.assets||{}).total||0),\'Red bar under each device = share of its events blocked.\')}<h4>Devices seen</h4>${aItems.slice(0,8).map(assetRow).join(\'\')||\'<p class=muted>No devices seen yet.</p>\'}${aItems.length>8?`<details class=finding><summary>Show ${aItems.length-8} more devices</summary>${aItems.slice(8).map(assetRow).join(\'\')}</details>`:\'\'}<p class=muted>${(socd.assets||{}).named||0} named · ${(socd.assets||{}).unnamed||0} unknown (no gateway/endpoint/agent/reverse-DNS name).</p>${[\'users\',\'managers\',\'board\'].map(k=>`<details class=finding><summary>For ${k}</summary><p>${esc(((socd.assets||{}).audiences||{})[k]||\'\')}</p></details>`).join(\'\')}`;\n const nh=socd.network||{};const nhExtra=`${donutChart(nh.chart,\'network\')}<p><b>Evidence (timestamps)</b></p><ul>${(nh.evidence||[]).map(x=>`<li>${esc(x)}</li>`).join(\'\')}</ul><p>${esc(nh.pattern||\'\')}</p><details class=finding><summary>How KirraWatch found this</summary><ol>${(nh.how_found||[]).map(x=>`<li>${esc(x)}</li>`).join(\'\')}</ol></details><p><button class=btn onclick="huntDisconnected()">Show disconnect logs in Events / Hunt</button></p><p class=muted>${esc(nh.hunt||\'\')}</p>`;const rw=document.getElementById("report-weekly-plain");if(rw)rw.textContent=(socd.weekly||{}).plain||"Weekly summary will appear once logs arrive.";\nconst rv=document.getElementById("report-visual");if(rv){const partly=(e8d.controls||[]).filter(c=>c.status==="partly").length;\nconst wl={red:0,amber:0,green:0};(sm.warnings||[]).forEach(w=>{if(wl[w.level]!==undefined)wl[w.level]++});\nconst kpi=(label,val,note)=>`<div class=repkpi>${esc(label)}<b>${esc(val)}</b><small>${esc(note||"")}</small></div>`;\nrv.innerHTML=`<p><span class="light ${esc(sm.status||"amber")}"></span><b>${esc(sm.headline||"")}</b> <span class="badge ${esc(sm.status||"")}">${sm.action_needed?"ACTION NEEDED":"NO ACTION NEEDED"}</span></p>`\n+`<div class=repkpis>${kpi("Events (24h)",s.events_24h||0,(s.unique_src||0)+" unique sources")}${kpi("Blocked",s.blocked_24h||0,"stopped — good")}${kpi("Allowed",s.allowed_24h||0,"let through")}${kpi("Serious 8+",s.critical_24h||0,"check allowed first")}${kpi("Failed logins",s.auth_fail_24h||0,"watch MFA")}${kpi("Open cases",s.open_cases||0,"being tracked")}${kpi("Essential Eight",partly+"/8","controls partly seen")}${kpi("Warnings",(sm.warnings||[]).length,wl.red+" red · "+wl.amber+" amber · "+wl.green+" handled")}</div>`\n+`<div class=repgrid><div><h4>Action mix (24h)</h4>${donutChart(s.actions,Math.round((s.blocked_24h||0)/Math.max(1,s.events_24h||0)*100)+"% blocked")}<p class=muted>Blocked = stopped by firewall (good).</p></div>`\n+`<div><h4>Weekly totals (7 days)</h4>${hbarChart((socd.weekly||{}).chart)}</div>`\n+`<div><h4>Top categories (24h)</h4>${hbarChart((s.categories||[]).slice(0,6))}</div>`\n+`<div><h4>Essential Eight at a glance</h4>${donutChart([{k:"Partly seen",c:partly},{k:"No evidence yet",c:8-partly}],partly+"/8 partly seen")}${gauge("Controls with some evidence",partly,8,"Evidence seen is not proven maturity — full detail below / in PDF.")}</div></div>`\n+`<p class=muted>At a glance above. Open the detailed report or PDF (new tab) for warnings, evidence, devices, Network Health, Agent Actions and every Essential Eight control formatted in full.</p>`;}\nconst rn=document.getElementById("report-network");if(rn)rn.innerHTML="<h3>Network health — did the network drop?</h3>"+donutChart(nh.chart,"network")+hbarChart(nh.chart)+"<p><span class=\\"light "+esc(nh.status||"amber")+"\\"></span><b>"+esc(nh.verdict||"")+"</b></p>"+"<p><b>Action:</b> "+esc(nh.action||"")+"</p><p>"+esc(nh.pattern||"")+"</p>"+"<details class=finding><summary>Evidence and how KirraWatch found this</summary><ul>"+(nh.evidence||[]).map(x=>"<li>"+esc(x)+"</li>").join("")+"</ul><ol>"+(nh.how_found||[]).map(x=>"<li>"+esc(x)+"</li>").join("")+"</ol>"+"<p class=muted>"+esc(nh.hunt||"")+"</p></details>"+"<p><button class=btn onclick=\\"huntDisconnected()\\">Show disconnect logs in Events / Hunt</button></p>";const re8=document.getElementById("report-e8");if(re8){const partly=(e8d.controls||[]).filter(c=>c.status==="partly").length;\nre8.innerHTML="<h3>Essential Eight (ASD) — where you stand</h3><p>"+esc(e8d.overall||"")+"</p>"\n+`<div class=repgrid><div>${donutChart([{k:"Partly seen",c:partly},{k:"No evidence yet",c:8-partly}],partly+"/8 partly seen")}</div><div>${gauge("Controls with some evidence",partly,8,"Bar = evidence KirraWatch can see, not an ASD maturity score.")}${hbarChart((e8d.controls||[]).map(c=>({k:c.n+". "+c.name,c:c.status==="partly"?1:0,label:c.status==="partly"?"partly seen":"no evidence yet"})))}</div></div>`\n+(e8d.controls||[]).map(c=>"<details class=finding open><summary>"+esc(c.n)+". "+esc(c.name)+" <span class=&quot;badge "+(c.status=="partly"?"amber":"")+"&quot;>"+(c.status=="partly"?"Partly seen":"No evidence yet")+"</span></summary>"\n+"<div class=e8bar title=&quot;Evidence seen (not a maturity score)&quot;><i style=&quot;width:"+(c.status=="partly"?"50":"3")+"%;background:"+(c.status=="partly"?"#f2c14e":"#e5484d")+"&quot;></i></div>"\n+"<p>"+esc(c.plain||"")+"</p><p><b>Evidence:</b> "+esc(c.evidence||"")+"</p>"+"<p><b>Gap:</b> "+esc(c.gap||"")+"</p><p><b>Action:</b> "+esc(c.action||"")+"</p><p class=muted>Source: "+esc(c.source||"")+"</p></details>").join("")\n+"<p><b>Next:</b> "+esc(e8d.next||"")+"</p>"+"<p class=muted>All 8 controls expanded above. Indicative guide from logs only — not a formal audit, not a maturity-level claim. Detailed formatted version: Open PDF (new tab).</p>";}soc.innerHTML=`<h3>Security operations panels</h3><div class=grid>${panel(nh,nhExtra,\'wide\')}${panel(socd.assets,assetsExtra,\'wide\')}${panel(socd.identity,donutChart((socd.identity||{}).chart,\'logins\'))}${panel(socd.patch,donutChart((socd.patch||{}).chart,\'patch\'))}${panel(socd.backup,donutChart((socd.backup||{}).chart,\'backup\'))}${panel(socd.weekly,`${hbarChart((socd.weekly||{}).chart)}<p><a class=btn href="/report" target=_blank rel=noopener>Open weekly report</a> <a class=btn href="/api/report.pdf">Download PDF</a> <a class=btn href="/api/report.txt">Text</a></p>`)}<div class=card><h3>Playbooks — what to do</h3>${hbarChart((socd.playbooks||[]).map(p=>({k:p.title.replace(\'Playbook: \',\'\'),c:p.steps.length,label:p.steps.length+\' steps\'})))}${(socd.playbooks||[]).map(p=>`<details class=finding><summary>${esc(p.title)} <span class=badge>${esc(p.source)}</span></summary><ol>${p.steps.map(x=>`<li>${esc(x)}</li>`).join("")}</ol></details>`).join("")}</div><div class=card><h3>Integration hooks</h3>${donutChart([{k:\'Connected\',c:(socd.hooks||[]).filter(h=>h.enabled).length},{k:\'Not connected yet\',c:(socd.hooks||[]).filter(h=>!h.enabled).length}],(socd.hooks||[]).filter(h=>h.enabled).length+\'/\'+(socd.hooks||[]).length+\' on\')}${(socd.hooks||[]).map(h=>`<details class=finding><summary>${esc(h.label)} <span class="badge ${h.enabled?"green":"amber"}">${esc(h.status)}</span></summary><p>${esc(h.plain)}</p><p class=muted>Enable in Integrations tab. API keys stay in KirraNAS secret store — never paste keys here.</p></details>`).join("")}</div></div>`;\n\n talkers.innerHTML=(sm.top_talkers||[]).length?hbarChart((sm.top_talkers||[]).map(t=>({k:t.k,hostname:t.hostname,label:t.label||t.k,c:t.bytes||0,value_label:t.bytes_human+\' · \'+t.flows+\' flows\'}))):"<span class=muted>No flow records yet — enable gateway NetFlow/IPFIX export to this host port 2055.</span>";\n cards.innerHTML=[[\'Events 24h\',s.events_24h,\'\'],[\'Blocked\',s.blocked_24h,\'red\'],[\'Allowed\',s.allowed_24h,\'green\'],[\'Threats\',s.threats_24h,\'red\'],[\'Critical ≥8\',s.critical_24h,\'red\'],[\'Auth failures\',s.auth_fail_24h,\'\'],[\'Intel hits\',s.intel_24h,\'red\'],[\'Unique sources\',s.unique_src,\'\'],[\'Open cases\',s.open_cases,\'\']]\n .map(x=>`<div class="card ${x[2]}">${x[0]}<br><b>${x[1]}</b></div>`).join(\'\');\n bars(\'top_src\',s.top_src||[]);bars(\'top_dst\',s.top_dst||[]);bars(\'top_ports\',s.top_dst_ports||[]);bars(\'top_countries\',s.top_countries||[]);\n bars(\'mitre\',s.mitre||[]);bars(\'categories\',s.categories||[]);bars(\'severity\',s.severity||[]);\n bars(\'proto\',[...(s.protocols||[]),...(s.vendors||[])]);bars(\'actions\',s.actions||[]);\n const tot=Math.max(1,s.events_24h),bp=s.blocked_24h/tot*100,ap=s.allowed_24h/tot*100;\n donut.style.background=`conic-gradient(#e5484d 0 ${bp}%,#3ddc84 ${bp}% ${bp+ap}%,#7b5cff ${bp+ap}% 100%)`;\n donutTxt.innerHTML=`${Math.round(bp)}%<br><small>blocked</small>`;\n const max=Math.max(1,...(s.timeline||[]).map(t=>t.c));\n timeline.innerHTML=(s.timeline||[]).map(t=>`<div title="${t.h}:00 ${t.c} events, ${t.b||0} blocked" style="height:${Math.max(3,t.c/max*100)}%"></div>`).join(\'\');\n alerts.innerHTML=(s.alerts||[]).map(a=>`<div class="alert ${esc(a.severity)}"><b>${esc(a.rule)}</b> <span class=pill>${esc(a.severity)}</span> ${esc(a.detail)}<br><small>${esc(a.mitre||\'\')}</small> <button class=btn data-kind="${esc(a.rule)}" data-params="${esc(encodeURIComponent(JSON.stringify({src_ip:a.src_ip||\'\',dst_ip:a.dst_ip||\'\',dst_port:a.dst_port||\'\'})))}" onclick="investigateWarning(this)">🔎 Investigate</button></div>`).join(\'\');\n rules.innerHTML=(s.alerts||[]).length?alerts.innerHTML:\'<span class=muted>No active alerts</span>\';decorateCards();}\nlet loading=false;\nasync function load(){if(loading)return;loading=true;\n try{const ctl=new AbortController();const to=setTimeout(()=>ctl.abort(),8000);\n  const r=await fetch(\'/api/stats\',{signal:ctl.signal});clearTimeout(to);\n  if(!r.ok)throw new Error(\'stats HTTP \'+r.status);\n  render(await r.json());loadEvents().catch(()=>{});loadActionNeeded().catch(()=>{});\n }catch(e){if(!summary.dataset.done)summary.innerHTML=\'<h2>Could not load summary</h2><p>\'+esc(e.message||e)+\'</p><p><button class=btn onclick="load()">Retry</button></p><p class=muted>Auto-retrying every 30 seconds. If this keeps happening, check the KirraWatch service is running.</p>\';}\n finally{loading=false}}\n\nfunction huntDisconnected(){show(\'events\');q.value=\'disconnected\';vendor.value=\'unifi\';action.value=\'\';loadEvents()}\nfunction sortEvents(k){window._evSort=window._evSort===k?\'-\'+k:k;loadEvents()}\nasync function loadEvents(){const p=new URLSearchParams({q:q.value,action:action.value,vendor:vendor.value,min_severity:minsev.value,country:country.value,port:port.value,limit:200,sort:window._evSort||\'\'});\n const ev=await(await fetch(\'/api/events?\'+p)).json();window.lastEvents=ev;\n events.innerHTML=\'<tr><th>Time</th><th>Sev</th><th>Source</th><th>Action</th><th><button class=btn data-k=hostname onclick="sortEvents(this.dataset.k)">Hostname</button></th><th><button class=btn data-k=ip_address onclick="sortEvents(this.dataset.k)">IP address</button></th><th>Dest hostname</th><th>Dest IP address</th><th>Port/Service</th><th>Category / MITRE</th><th>Message</th><th>Case</th></tr>\'+\n ev.map((e,i)=>`<tr><td>${esc(e.ts)}</td><td><b>${esc(e.severity)}</b></td><td><span class=badge>${esc(e.source||e.vendor)}</span>${e.device?`<br><small>${esc(e.device)}</small>`:""}</td><td class=${esc(e.action)}>${esc(e.action)}</td><td>${esc(e.hostname||e.src_host||\'Unknown\')}</td><td>${esc(e.ip_address||e.src_ip)}<br><small>${esc(e.src_scope)} ${esc(e.country)}</small></td><td>${esc(e.dst_hostname||e.dst_host||\'Unknown\')}</td><td>${esc(e.dst_ip_address||e.dst_ip)}</td><td>${esc(e.dst_port??\'\')} ${esc(e.service)}</td><td>${esc(e.category)}<br><small>${esc(e.mitre)}</small></td><td>${esc(e.message)}</td><td><button class="btn casebtn" onclick="eventCase(${i})">Create Case</button></td></tr>`).join(\'\');}\nasync function post(path,body){const r=await fetch(path,{method:\'POST\',headers:{\'Content-Type\':\'application/json\',\'X-KirraWatch\':\'1\'},body:JSON.stringify(body||{})});return r.json()}\nfunction openHelp(id){show(\'help\');setTimeout(()=>{const el=document.getElementById(\'help-\'+id);if(el){el.scrollIntoView({behavior:\'smooth\',block:\'start\'});el.style.outline=\'2px solid #f2c14e\';setTimeout(()=>el.style.outline=\'\',1800)}},60)}\nfunction filterHelp(q){q=(q||\'\').toLowerCase();document.querySelectorAll(\'#helpGrid .card\').forEach(c=>c.style.display=c.textContent.toLowerCase().includes(q)?\'\':\'none\')}\nfunction addHelpButtons(){const map=[[\'overview\',\'overview\'],[\'where data came from\',\'sources\'],[\'essential eight\',\'essential-eight\'],[\'network health\',\'network\'],[\'asset inventory\',\'sources\'],[\'identity\',\'essential-eight\'],[\'patch\',\'essential-eight\'],[\'backup\',\'essential-eight\'],[\'cases\',\'cases\'],[\'report\',\'report\'],[\'events\',\'events\'],[\'threat intel\',\'intel\'],[\'integrations\',\'integrations\'],[\'settings\',\'settings\'],[\'wazuh\',\'integrations\'],[\'agent\',\'integrations\']];\n document.querySelectorAll(\'h3\').forEach(h=>{if(h.querySelector(\'.helpbtn\'))return;const t=h.textContent.toLowerCase();const m=map.find(x=>t.includes(x[0]));if(!m)return;\n const b=document.createElement(\'button\');b.className=\'btn helpbtn\';b.textContent=\'?\';b.title=\'Help: \'+h.textContent.trim();b.onclick=e=>{e.stopPropagation();openHelp(m[1])};h.appendChild(document.createTextNode(\' \'));h.appendChild(b)})}\nasync function loadCases(){const cs=await(await fetch(\'/api/cases\')).json();\n cases.innerHTML=\'<tr><th>#</th><th>Case</th><th>Hostname</th><th>IP address</th><th>Severity</th><th>Status</th><th>Owner</th><th>Due</th><th>Actions</th></tr>\'+\n cs.map(c=>`<tr id=case-row-${c.id}><td>${c.id}</td><td><b>${esc(c.title)}</b><br><small>${esc(c.agent_label||c.device_label||c.device||\'\')} · ${esc(c.source||\'\')} · created ${esc(c.created||\'\')}${c.closed_by?\' · closed by \'+esc(c.closed_by):\'\'}</small>\n <details class=finding ${c.id==window.openCaseId?"open":""}><summary>Evidence / mitigation checklist / timeline / resolution</summary>\n <p><b>Evidence:</b> ${esc(c.evidence||c.event_ref||\'—\')}</p><p><b>Notes:</b> ${esc(c.notes||\'—\')}</p>\n ${(c.checklist||[]).length?`<p><b>Mitigation checklist</b> — tick as you do each step:</p>${c.checklist.map((it,ix)=>`<label style="display:block;margin:4px 0"><input type=checkbox ${it.done?"checked":""} onchange="caseCheck(${c.id},${ix},this.checked)"> ${esc(it.text)}</label>`).join("")}`:""}\n <p><b>Resolution:</b> ${esc(c.resolution||\'not recorded yet\')}</p>\n <div>${(c.timeline||[]).map(n=>`<p><small>${esc(n.created)} · ${esc(n.author||\'\')} · ${esc(n.kind)}</small><br>${esc(n.text)}</p>`).join(\'\')||\'<p class=muted>No timeline notes yet.</p>\'}</div>\n <input id=note-${c.id} placeholder="Add investigation note" size=38> <button class=btn onclick="caseNote(${c.id})">Add note</button><br>\n <input id=res-${c.id} placeholder="Resolution — fix + verification" size=38> <button class=btn onclick="caseResolve(${c.id})">Save resolution</button>\n </details></td><td>${esc(c.hostname||c.device||\'Unknown\')}</td><td>${esc(c.ip_address||c.device_ip||\'\')}</td><td>${esc(c.severity)}</td><td>${esc(c.status)}</td><td>${esc(c.assignee||\'unassigned\')}</td><td>${esc(c.due||\'—\')}</td>\n <td><button class="btn casebtn" onclick="caseAssign(${c.id})">Assign</button><button class="btn casebtn" onclick="caseStatus(${c.id},\'investigating\')">Investigate</button><button class="btn casebtn" onclick="caseStatus(${c.id},\'resolved\')">Resolved</button><button class="btn casebtn" onclick="caseStatus(${c.id},\'closed\')">Close</button><button class="btn casebtn" onclick="caseStatus(${c.id},\'open\')">Reopen</button></td></tr>`).join(\'\')||\'<tr><td colspan=9>No cases yet. Create one when a warning needs follow-up.</td></tr>\';}\nasync function addCase(){if(!caseTitle.value.trim()){caseMsg.textContent=\'Title required.\';return}\n const d=await post(\'/api/cases\',{title:caseTitle.value,severity:caseSev.value,assignee:caseAssignee.value,due:caseDue.value,device:caseDevice.value,source:caseSource.value,evidence:caseEvidence.value,notes:caseNotes.value});\n caseMsg.textContent=d.ok?(\'Case #\'+d.id+\' created.\'):(d.error||\'Failed\');window.openCaseId=d.id;caseTitle.value=\'\';caseEvidence.value=\'\';caseNotes.value=\'\';loadCases();load()}\nasync function caseStatus(id,status){await post(\'/api/cases/status\',{id,status});loadCases();load()}\nasync function caseAssign(id){const a=await kwPrompt(\'Assign case #\'+id+\' to:\',\'\',\'Assign case\');if(a===null)return;await post(\'/api/cases/update\',{id,assignee:a,status:\'investigating\'});loadCases()}\nasync function caseNote(id){const el=document.getElementById(\'note-\'+id);if(!el.value.trim())return;await post(\'/api/cases/note\',{id,text:el.value});loadCases()}\nasync function caseResolve(id){const el=document.getElementById(\'res-\'+id);await post(\'/api/cases/update\',{id,resolution:el.value,status:\'resolved\'});loadCases();load()}\nasync function loadCfg(){const c=await(await fetch(\'/api/config\')).json();\n cfgRetention.value=c.retention_days;cfgWebhook.value=c.webhook_url||\'\';cfgBlock.value=c.alerts.block_rate_per_min;\n cfgScan.value=c.alerts.scan_distinct_ports;cfgAuth.value=c.alerts.auth_failures;cfgBeacon.value=c.alerts.beacon_events;\n intelIps.value=[...(c.threat_intel.ips||[]),...(c.threat_intel.cidrs||[])].join(\'\\n\');\n mode.textContent=c.auth_enabled?\'login enabled · LAN only\':\'LAN only · no login (set password hash)\';loadSecurity();loadAliases();\n try{var m=c.main||{};var set=function(id,v){var e=document.getElementById(id);if(e)e.textContent=v};\n  set(\'kw_main_state\',\'running · LAN only\');set(\'kw_main_health\',(c.auth_enabled?\'login enabled\':\'no login set — set admin password\')+\' · agent token \'+(m.agent_token_set?\'set\':\'NOT set yet\')+\' · \'+m.agents_reporting+\' agent(s) reporting · heartbeat every \'+m.agent_heartbeat_minutes+\' min\');\n  set(\'kw_port_web\',c.web_port);set(\'kw_st_web\',\'listening\');\n  set(\'kw_port_https\',m.https_port);set(\'kw_st_https\',m.https_enabled?(\'on · \'+m.hostname):\'off\');\n  set(\'kw_port_syslog\',c.syslog_port+((c.syslog_udp?\' UDP\':\'\')+(c.syslog_tcp?\' TCP\':\'\')));set(\'kw_st_syslog\',(c.syslog_udp||c.syslog_tcp)?\'receiving\':\'off\');\n  set(\'kw_port_netflow\',c.netflow_port+\' UDP\');set(\'kw_st_netflow\',c.netflow_enabled?\'receiving\':\'off\');\n  set(\'kw_port_sflow\',m.sflow_port+\' UDP\');set(\'kw_st_sflow\',m.sflow_enabled?\'receiving\':\'off\');\n  set(\'kw_port_snmp\',m.snmp_port+\' UDP\');set(\'kw_st_snmp\',m.snmp_enabled?\'receiving\':\'off\');\n  set(\'kw_st_api\',m.api_token_set?\'token set\':\'no token — LAN only\');\n  set(\'kw_st_agent\',m.agent_token_set?(m.agents_reporting+\' reporting\'):\'token not set\');\n }catch(e){}}\nconst b64uB=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,\'-\').replace(/\\//g,\'_\').replace(/=+$/,\'\');\nconst ub64B=s=>Uint8Array.from(atob(s.replace(/-/g,\'+\').replace(/_/g,\'/\')),c=>c.charCodeAt(0));\nasync function loadSecurity(){try{const d=await(await fetch(\'/api/security/status\')).json();\n applyStepup(d.stepup);secStatus.textContent=\'HTTPS \'+(d.https_enabled?(\'on port \'+d.https_port+\' hostname \'+d.hostname):\'off\')+\' | 2FA \'+(d.totp_enabled?\'enabled\':\'not enabled\')+\' | Passkeys \'+(d.passkeys||[]).length+\' | KirraNAS SSO \'+(d.kirranas_sso_enabled?\'enabled\':\'not enabled\')+\' | CA SHA256 \'+(d.ca_fingerprint_sha256||\'pending\');\n pkList.innerHTML=(d.passkeys||[]).map(k=>\'<div>\'+esc(k.name)+\' <small>\'+esc(k.created||\'\')+\'</small> <button class=btn onclick="pkDelete(\\\'\'+k.id+\'\\\')">Remove</button></div>\').join(\'\')||\'<small class=muted>No passkey yet.</small>\';\n}catch(e){secStatus.textContent=\'security status unavailable\'}}\nasync function totpSetup(){const d=await post(\'/api/security/totp/setup\',{password:secPw.value});secMsg.textContent=d.plain||d.error||\'\';totpSecret.innerHTML=d.secret?(\'<br><b>Secret:</b> <code>\'+esc(d.secret)+\'</code><br><small>\'+esc(d.otpauth)+\'</small>\'):\'\'}\nasync function totpEnable(){const d=await post(\'/api/security/totp/enable\',{code:secCode.value});secMsg.innerHTML=esc(d.plain||d.error||\'\')+(d.recovery_codes?\'<br><b>Recovery codes (save offline, shown once):</b><br><code>\'+d.recovery_codes.map(esc).join(\'<br>\')+\'</code>\':\'\');loadSecurity()}\nasync function totpDisable(){const d=await post(\'/api/security/totp/disable\',{password:secPw.value,code:secCode.value});secMsg.textContent=d.message||d.error||\'\';loadSecurity()}\nasync function pkRegister(){try{const o=await post(\'/api/security/passkey/register/options\',{password:secPw.value});if(o.error)throw new Error(o.error);\n const cred=await navigator.credentials.create({publicKey:{challenge:ub64B(o.challenge),rp:{id:o.rpId,name:\'KirraWatch\'},user:{id:ub64B(o.user.id),name:o.user.name,displayName:o.user.name},pubKeyCredParams:[{type:\'public-key\',alg:-7}],authenticatorSelection:{residentKey:\'preferred\',userVerification:\'preferred\'},attestation:\'none\',timeout:120000,excludeCredentials:(o.excludeCredentials||[]).map(id=>({type:\'public-key\',id:ub64B(id)}))}});\n const d=await post(\'/api/security/passkey/register/verify\',{name:pkName.value,id:b64uB(cred.rawId),response:{clientDataJSON:b64uB(cred.response.clientDataJSON),attestationObject:b64uB(cred.response.attestationObject)}});\n secMsg.textContent=d.message||d.error||\'\';loadSecurity()}catch(e){secMsg.textContent=e.message}}\nasync function pkDelete(id){const d=await post(\'/api/security/passkey/delete\',{password:secPw.value,id});secMsg.textContent=d.message||d.error||\'\';loadSecurity()}\nasync function saveCfg(){const d=await post(\'/api/config\',{retention_days:+cfgRetention.value,webhook_url:cfgWebhook.value,\n alerts:{block_rate_per_min:+cfgBlock.value,scan_distinct_ports:+cfgScan.value,auth_failures:+cfgAuth.value,beacon_events:+cfgBeacon.value}});\n cfgMsg.textContent=d.message||d.error||\'\';load()}\nasync function saveIntel(){const lines=intelIps.value.split(/\\s+/).filter(Boolean);\n const d=await post(\'/api/config\',{threat_intel:{ips:lines.filter(x=>!x.includes(\'/\')),cidrs:lines.filter(x=>x.includes(\'/\'))}});\n intelMsg.textContent=d.message||d.error||\'\'}\nasync function loadIntegrations(){const c=await(await fetch(\'/api/config\')).json();\n const info={graylog:\'Log search/pipelines (Graylog Open)\',elastic:\'Elastic Security search/detections\',security_onion:\'Network security monitoring bundle (intrusion/connection/search)\',velociraptor:\'Endpoint DFIR hunts (VQL)\',thehive:\'Case management (built-in cases also included)\',misp:\'Threat intel indicators/feeds\',suricata:\'IDS EVE JSON parser built in\',zeek:\'Network connection JSON parser built in\',splunk:\'HEC/syslog forward target (roadmap)\',unifi_api:\'Gateway inventory API — device/client names (read-only)\',wazuh:\'Endpoint-manager agents — patch/vuln/FIM evidence\',kirrabackup:\'KirraBackup backup/restore evidence\'};\n integrations.innerHTML=Object.entries(info).map(([k,v])=>`<div class=card><h3>${k}</h3><p class=muted>${v}</p>\n <label><input type=checkbox id=int_${k} ${c.integrations?.[k]?.enabled?\'checked\':\'\'}> enabled</label>\n <input id=inturl_${k} placeholder="https://host" value="${esc(c.integrations?.[k]?.url||\'\')}" size=24>\n <button class=btn onclick="saveInt(\'${k}\')">Save</button>\n ${c.integrations?.[k]?.url?`<a href="${esc(c.integrations[k].url)}" target=_blank rel=noopener style="color:#f2c14e">Open</a>`:\'\'}</div>`).join(\'\');}\nasync function saveInt(k){const c=await(await fetch(\'/api/config\')).json();c.integrations=c.integrations||{};\n c.integrations[k]={enabled:document.getElementById(\'int_\'+k).checked,url:document.getElementById(\'inturl_\'+k).value};\n await post(\'/api/config\',{integrations:c.integrations});loadIntegrations()}\nasync function wazuhLoad(){const w=await(await fetch(\'/api/wazuh\')).json();\n try{const g=await(await fetch(\'/api/wazuh/setup\')).json();w_hook.textContent=g.webhook_url;w_agent_url.textContent=g.agent_url;w_integration.textContent=g.integrator_ossec;w_syslogout.textContent=g.syslog_output_ossec;w_steps.innerHTML=g.steps.map(x=>`<li>${esc(x.replace(/^\\d+\\. /,\'\'))}</li>`).join(\'\')}catch(e){}\n if(document.getElementById(\'w_receive\'))w_receive.checked=w.receive_enabled!==false;\n wazuh_state.textContent=w.state+(w.installed?\' · installed\':\'\');wazuh_warn.textContent=w.resource_warning+\' \'+w.password_warning;\n wazuh_health.textContent=w.health?(\'dashboard \'+(w.health.reachable?\'reachable\':\'not reachable\')):\'\';\n w_manager.value=w.manager_host||\'\';w_forward.checked=!!w.forward_enabled;w_fhost.value=w.forward_host||\'127.0.0.1\';w_fport.value=w.forward_port||514;\n wazuh_link.href=w.dashboard_url;w_agent_deb.textContent=w.agent_debian;w_agent_win.textContent=w.agent_windows;}\nasync function wazuhPost(path,body){const d=await post(path,body);wazuh_msg.textContent=d.message||d.error||JSON.stringify(d);wazuhLoad();return d}\nasync function wazuhInstall(){if(await kwConfirm(\'Install Wazuh? Needs 4GB+ RAM.\',{title:\'Install Wazuh\',okLabel:\'Install\'}))wazuhPost(\'/api/wazuh/install\',{manager_host:w_manager.value})}\nfunction wazuhSave(){wazuhPost(\'/api/wazuh/settings\',{manager_host:w_manager.value,forward_enabled:w_forward.checked,forward_host:w_fhost.value,forward_port:parseInt(w_fport.value)||514,receive_enabled:document.getElementById(\'w_receive\')?w_receive.checked:true})}\nfunction wazuhTest(){wazuhPost(\'/api/wazuh/test\',{})}\nlet agentTokenTimer=null;\nfunction hideAgentToken(){if(agentTokenTimer)clearTimeout(agentTokenTimer);agentTokenTimer=null;const v=document.getElementById(\'agent_token_value\');if(v){v.value=\'\';v.type=\'password\'}const c=document.getElementById(\'agent_token_copy\');if(c)c.disabled=true;const m=document.getElementById(\'agent_token_msg\');if(m)m.innerHTML=\'<small>Token hidden. Admin only: signed-in admin + admin password required to reveal it again.</small>\'}\nasync function showExistingAgentToken(){const pw=document.getElementById(\'agent_token_password\');const v=document.getElementById(\'agent_token_value\');const m=document.getElementById(\'agent_token_msg\');if(!pw.value){m.textContent=\'Type your KirraWatch admin password first, then click Show existing agent token.\';pw.focus();return}const d=await post(\'/api/agent/token/show\',{password:pw.value});pw.value=\'\';if(!d.agent_token){hideAgentToken();m.textContent=d.error||\'Could not show the existing token.\';return}v.value=d.agent_token;v.type=\'text\';document.getElementById(\'agent_token_copy\').disabled=false;m.innerHTML=\'<small>Existing token shown for 60 seconds. Click Copy token, paste it into the installer, then click Hide. Do not share it in chat, email or screenshots.</small>\';if(agentTokenTimer)clearTimeout(agentTokenTimer);agentTokenTimer=setTimeout(hideAgentToken,60000)}\nasync function copyAgentToken(){const v=document.getElementById(\'agent_token_value\');const m=document.getElementById(\'agent_token_msg\');if(!v.value)return;try{await navigator.clipboard.writeText(v.value);m.innerHTML=\'<small>Copied. Paste it into the agent installer now, then click Hide.</small>\'}catch(e){v.select();m.innerHTML=\'<small>Copy was blocked by the browser. The token is selected: press Ctrl+C, paste it into the installer, then click Hide.</small>\'}}\nasync function wazuhGen(kind){if(kind==\'agent\'){const pw=document.getElementById(\'agent_token_password\');if(!await kwConfirm(\'Generate a NEW agent token? This replaces the existing token and every installed agent will stop reporting until updated. For a new Windows install, cancel and use Show existing agent token instead.\'))return;if(!pw.value){agent_token_msg.textContent=\'Type your KirraWatch admin password first to generate a replacement token.\';pw.focus();return}const d=await post(\'/api/wazuh/settings\',{generate_agent_token:true,password:pw.value});pw.value=\'\';const t=d.agent_token||\'\';if(t){agent_token_value.value=t;agent_token_value.type=\'text\';agent_token_copy.disabled=false;agent_token_msg.innerHTML=\'<small>New replacement token shown for 60 seconds. Copy it and update every agent.</small>\';if(agentTokenTimer)clearTimeout(agentTokenTimer);agentTokenTimer=setTimeout(hideAgentToken,60000)}else agent_token_msg.textContent=d.error||\'Could not generate token\';return}const d=await post(\'/api/wazuh/settings\',{generate_webhook_token:true,receive_enabled:true});const t=d.webhook_token||\'\';w_token_msg.innerHTML=t?(\'New webhook token (copy now, shown once): <code>\'+esc(t)+\'</code>\'):(d.error||\'Could not generate token\');}\nasync function wazuhReceiverTest(){const d=await post(\'/api/wazuh/receiver-test\',{});wazuh_msg.textContent=d.message||d.error||\'\';load()}\ntry{const init=JSON.parse(document.getElementById(\'initial-data\').textContent);if(init&&init.summary)render(init);}catch(e){}\ndecorateCards();addHelpButtons();load();loadActionNeeded(true).catch(()=>{});loadCfg().catch(()=>{});setInterval(()=>{load();addHelpButtons();loadActionNeeded()},30000);\n</script></body></html>\n'
_STATS_CACHE={"at":0.0,"data":None,"store":None}
_STATS_LOCK=threading.Lock()
def cached_stats(store,cfg=None,ttl=5):
    """Stats+alerts cached briefly so page first paint and /api/stats stay fast."""
    now=time.time()
    with _STATS_LOCK:
        if _STATS_CACHE["data"] is not None and _STATS_CACHE.get("store") is store and now-_STATS_CACHE["at"]<ttl:
            return _STATS_CACHE["data"]
        data=stats(store,cfg); data["alerts"]=compute_alerts(store,cfg)
        _STATS_CACHE.update(at=now,data=data,store=store)
        return data

NOTIFY_HTML = """
<div class=card id=notificationsCard><h3>Notifications — email, Telegram, webhook</h3>
<p class=muted>Get critical alerts, Action Needed, case/patch updates and the weekly report (PDF) where you already are. Every send/failure is logged in Agent Actions. Secrets are encrypted and never shown again; changing a secret asks Confirm it's you.</p>
<label>Portal link for messages (optional) <input id=ntPortal size=38 placeholder="https://kirrawatch.local:9443"></label>
<h4>Email (SMTP wizard)</h4>
<label><input type=checkbox id=ntEmailOn> Email on</label>
<label>Provider <select id=ntPreset onchange=ntPresetChange()><option value=gmail>Gmail</option><option value=microsoft>Microsoft 365 / Outlook</option><option value=custom>Custom / company mail</option></select></label>
<p class=muted id=ntPresetHelp></p>
<label>SMTP host <input id=ntHost size=28></label> <label>Port <input id=ntPort type=number size=6></label>
<label>Security <select id=ntTls><option value=starttls>STARTTLS (587)</option><option value=ssl>SSL/TLS (465)</option><option value=none>None (not recommended)</option></select></label><br>
<label>Username <input id=ntUser size=30 autocomplete=username></label>
<label>App password <input id=ntPass type=password size=24 autocomplete=new-password placeholder="leave blank to keep saved"></label> <span id=ntPassSaved class=muted></span><br>
<label>From name <input id=ntFromName size=18></label> <label>From address <input id=ntFrom size=30></label><br>
<label>Recipients (comma separated) <input id=ntRcpt size=44 placeholder="you@example.com"></label>
<button class=btn onclick="ntTest('email')">Send test email</button>
<h4>Telegram</h4>
<label><input type=checkbox id=ntTgOn> Telegram on</label>
<p class=muted>Message @BotFather &gt; /newbot &gt; copy bot token. Message your bot once, chat ID from @userinfobot.</p>
<label>Bot token <input id=ntTgToken type=password size=34 autocomplete=new-password placeholder="leave blank to keep saved"></label> <span id=ntTgSaved class=muted></span>
<label>Chat ID <input id=ntTgChat size=18></label>
<button class=btn onclick="ntTest('telegram')">Send Telegram test</button>
<h4>Generic webhook (Discord / Slack / Teams / n8n)</h4>
<label><input type=checkbox id=ntWhOn> Webhook on</label>
<label>Webhook URL <input id=ntWhUrl size=44 placeholder="https://discord.com/api/webhooks/..."></label><br>
<label>Signing secret (optional) <input id=ntWhSecret type=password size=28 autocomplete=new-password placeholder="leave blank to keep saved"></label> <span id=ntWhSaved class=muted></span>
<button class=btn onclick="ntTest('webhook')">Send webhook test</button>
<p class=muted>WhatsApp: planned via the official WhatsApp Business API only — no unofficial bridge (number-ban risk).</p>
<h4>Send me…</h4>
<label><input type=checkbox id=ntEv_critical_alert> Critical alert</label>
<label><input type=checkbox id=ntEv_action_needed> Action Needed</label>
<label><input type=checkbox id=ntEv_case_created> Case created</label>
<label><input type=checkbox id=ntEv_case_closed> Case closed</label>
<label><input type=checkbox id=ntEv_patch_done> Patch done</label>
<label><input type=checkbox id=ntEv_patch_failed> Patch failed/blocked</label>
<label><input type=checkbox id=ntEv_weekly_report> Weekly report</label>
<h4>Weekly report schedule</h4>
<label><input type=checkbox id=ntWeeklyOn> Send weekly report</label>
<label>Day <select id=ntWeeklyDay><option value=0>Monday</option><option value=1>Tuesday</option><option value=2>Wednesday</option><option value=3>Thursday</option><option value=4>Friday</option><option value=5>Saturday</option><option value=6>Sunday</option></select></label>
<label>Time <input id=ntWeeklyTime type=time value=08:00></label>
<label><input type=checkbox id=ntWk_email> Email PDF</label>
<label><input type=checkbox id=ntWk_telegram> Telegram PDF</label>
<label><input type=checkbox id=ntWk_webhook> Webhook summary + link</label>
<button class=btn onclick=ntWeeklyNow()>Send weekly report now</button>
<h4>Confirm it's you (only when changing a secret)</h4>
<label>Username <input id=ntStepUser autocomplete=username></label>
<label>Password <input id=ntStepPw type=password autocomplete=current-password></label>
<label>Authenticator code <input id=ntStepTotp inputmode=numeric size=14></label>
<p><button class=btn onclick=ntSave()>Save notifications</button> <span id=ntMsg></span></p>
<p class=muted>Queue retries with backoff; dedupe + rate-limit stop spam. Check Agent Actions for plain-English send/failure detail.</p></div>
"""
NOTIFY_JS = """
<script>
let NT=null;
function ntPresetChange(){const p=ntPreset.value;const presets=(NT&&NT.email.presets)||{};
 const pr=presets[p];if(pr){ntPresetHelp.textContent=pr.plain;
  if(p!='custom'){ntHost.value=pr.host;ntPort.value=pr.port;ntTls.value=pr.tls;}}}
async function loadNotifications(){try{NT=await(await fetch('/api/notifications')).json();
 ntPortal.value=NT.portal_url||'';ntEmailOn.checked=NT.email.enabled;ntPreset.value=NT.email.preset;
 ntHost.value=NT.email.host;ntPort.value=NT.email.port;ntTls.value=NT.email.tls;ntUser.value=NT.email.username;
 ntPass.value='';ntPassSaved.textContent=NT.email.password_masked;ntFromName.value=NT.email.from_name;
 ntFrom.value=NT.email.from_address;ntRcpt.value=(NT.email.recipients||[]).join(', ');
 ntTgOn.checked=NT.telegram.enabled;ntTgToken.value='';ntTgSaved.textContent=NT.telegram.bot_token_masked;ntTgChat.value=NT.telegram.chat_id;
 ntWhOn.checked=NT.webhook.enabled;ntWhUrl.value=NT.webhook.url;ntWhSecret.value='';ntWhSaved.textContent=NT.webhook.secret_masked;
 for(const k of Object.keys(NT.events)){const el=document.getElementById('ntEv_'+k);if(el)el.checked=NT.events[k];}
 ntWeeklyOn.checked=NT.weekly.enabled;ntWeeklyDay.value=NT.weekly.weekday;ntWeeklyTime.value=NT.weekly.time;
 for(const k of ['email','telegram','webhook']){document.getElementById('ntWk_'+k).checked=NT.weekly.channels[k];}
 ntPresetChange();}catch(e){ntMsg.textContent='notifications unavailable: '+e.message}}
function ntBody(){const ev={};for(const k of ['critical_alert','action_needed','case_created','case_closed','patch_done','patch_failed','weekly_report'])ev[k]=document.getElementById('ntEv_'+k).checked;
 return {portal_url:ntPortal.value,
  email:{enabled:ntEmailOn.checked,preset:ntPreset.value,host:ntHost.value,port:+ntPort.value,tls:ntTls.value,
   username:ntUser.value,password:ntPass.value,from_name:ntFromName.value,from_address:ntFrom.value,recipients:ntRcpt.value},
  telegram:{enabled:ntTgOn.checked,bot_token:ntTgToken.value,chat_id:ntTgChat.value},
  webhook:{enabled:ntWhOn.checked,url:ntWhUrl.value,secret:ntWhSecret.value},
  events:ev,weekly:{enabled:ntWeeklyOn.checked,weekday:+ntWeeklyDay.value,time:ntWeeklyTime.value,
   channels:{email:ntWk_email.checked,telegram:ntWk_telegram.checked,webhook:ntWk_webhook.checked}},
  username:ntStepUser.value,password:ntStepPw.value,totp:ntStepTotp.value};}
async function ntSave(){const d=await post('/api/notifications/settings',ntBody());
 ntMsg.textContent=d.message||d.error||'';if(d.ok){ntPass.value='';ntTgToken.value='';ntWhSecret.value='';ntStepPw.value='';loadNotifications();}}
async function ntTest(ch){ntMsg.textContent='Saving then sending '+ch+' test...';
 const s=await post('/api/notifications/settings',ntBody());
 if(!s.ok){ntMsg.textContent=s.error||'Save failed first';return;}
 const d=await post('/api/notifications/test',{channel:ch});
 ntMsg.textContent=d.message||d.error||'';loadNotifications();}
async function ntWeeklyNow(){const d=await post('/api/notifications/weekly/send-now',{});
 ntMsg.textContent=d.message||d.error||'';}
loadNotifications();
</script>
"""


OS_HTML_JS = """
<script>
(function(){
 // --- OS Logs tab + nav + floating dock menu entry ---
 // nav + dock entries are static in PAGE tabs/dockMenu
 var tab=document.createElement('div');tab.className='tab';tab.id='t-oslogs';
 tab.innerHTML=`<div class=card><h3>OS Logs — every device timeline in plain English</h3>
 <p class=muted>Live agent capture: Windows Event Log, Linux journald/auth, macOS Unified Log (Apple may redact private values).
 Android/iOS: import bugreport/logcat or sysdiagnose/logarchive + device health — mobile sandboxes do not stream full system logs live.</p>
 <p id=osWeekly class=muted>Loading weekly OS summary…</p>
 <label>OS <select id=osFilter><option value="">All OS</option><option value=windows>Windows</option><option value=linux>Linux</option><option value=macos>macOS</option><option value=android>Android</option><option value=ios>iOS</option><option value=other>Other</option></select></label>
 <label>Device <input id=osDevice size=18 placeholder="hostname"></label>
 <label>Category <input id=osCat size=14 placeholder="authentication"></label>
 <label>Search user/device/Event ID <input id=osQ size=22></label>
 <label>Days <input id=osDays type=number value=7 min=1 max=90 size=4></label>
 <button class=btn onclick=loadOsLogs()>Search OS Logs</button> <span id=osMsg></span>
 <div class=tablewrap><table><thead><tr><th>When</th><th>Device / OS</th><th>Channel / Event</th><th>User</th><th>What happened (plain English)</th><th>Severity</th><th>Action</th></tr></thead><tbody id=osRows></tbody></table></div>
 <details><summary>Import mobile / other OS logs (Android bugreport/logcat, iOS sysdiagnose/logarchive text/ndjson)</summary>
 <label>OS <select id=osImpOs><option value=android>Android</option><option value=ios>iOS</option><option value=macos>macOS</option><option value=windows>Windows</option><option value=linux>Linux</option><option value=other>Other</option></select></label>
 <label>Device <input id=osImpDevice size=18></label>
 <input type=file id=osImpFile><br>
 <textarea id=osImpText rows=6 style="width:100%" placeholder="Paste logcat / sysdiagnose / ndjson lines here, or choose a file above"></textarea><br>
 <button class=btn onclick=osImport()>Import OS logs</button> <span id=osImpMsg></span></details></div>`;
 var casesTab=document.getElementById('t-cases');
 if(casesTab&&casesTab.parentNode)casesTab.parentNode.insertBefore(tab,casesTab.nextSibling);
 else document.querySelector('main').appendChild(tab);

 window.loadOsLogs=async function(){
  var qs=new URLSearchParams({os:osFilter.value,device:osDevice.value,category:osCat.value,q:osQ.value,days:osDays.value||7,limit:200});
  var d=await (await fetch('/api/os-logs?'+qs)).json();
  osWeekly.textContent=(d.weekly&&d.weekly.plain)||'';
  osMsg.textContent=(d.events||[]).length+' event(s)';
  osRows.innerHTML=(d.events||[]).map(function(e){
   return '<tr><td>'+esc(e.ts)+'</td><td>'+hostCell(e.src_ip,e.hostname||e.device,e.label)+'<br><small>'+esc(e.os)+'</small></td><td>'+esc(e.os_channel)+(e.event_code?'<br><small>Event '+esc(e.event_code)+'</small>':'')+(e.subsystem?'<br><small>'+esc(e.subsystem)+'</small>':'')+'</td><td>'+esc(e.user_name||'-')+'</td><td><b>'+esc(e.explanation)+'</b><br><small>'+esc(e.message)+'</small></td><td>'+esc(e.severity)+'<br><small>'+esc(e.category)+'</small></td><td><button class="btn casebtn" onclick="osInvestigate(this)" data-device="'+esc(e.device)+'" data-cat="'+esc(e.category)+'">Investigate</button><button class="btn casebtn" onclick="createCaseFromEventId('+e.id+')">Create Case</button></td></tr>';
  }).join('')||'<tr><td colspan=7>No OS log events yet — install/update the agent, or import mobile logs below.</td></tr>';
 };
 window.osInvestigate=function(btn){show('overview');
  var fake=document.createElement('button');fake.dataset.kind='all';
  fake.dataset.params=encodeURIComponent(JSON.stringify({device:btn.dataset.device,category:btn.dataset.cat}));
  investigateWarning(fake);};
 window.osImport=async function(){
  var text=osImpText.value;
  var f=osImpFile.files&&osImpFile.files[0];
  if(f)text=await f.text();
  var d=await post('/api/os-logs/import',{os:osImpOs.value,device:osImpDevice.value,text:text});
  osImpMsg.textContent=(d.plain||d.error||'')+' '+(d.honest||'');
  if(d.ok)loadOsLogs();};

 // --- Ticketing settings card (after Notifications card) ---
 var nt=document.getElementById('notificationsCard');
 if(nt){var card=document.createElement('div');card.className='card';card.id='ticketingCard';
  card.innerHTML=`<h3>Ticketing — send to your own ticketing system</h3>
  <p class=muted>Email reuses the Notifications SMTP above; webhook is signed the same way. Queue + retry, every send/failure in Agent Actions. You manage recipients, events, templates and weekly schedule.</p>
  <label><input type=checkbox id=tkOn> Ticketing on</label>
  <label><input type=checkbox id=tkEmailOn> Email</label>
  <label>Ticketing recipients <input id=tkRcpt size=40 placeholder="tickets@yourcompany.example"></label><br>
  <label><input type=checkbox id=tkWhOn> Webhook</label>
  <label>Ticketing webhook URL <input id=tkWhUrl size=44 placeholder="https://tickets.example/webhook"></label><br>
  <label><input type=checkbox id=tkEv_job_complete> Job complete</label>
  <label><input type=checkbox id=tkEv_case_created> Case created</label>
  <label><input type=checkbox id=tkEv_case_closed> Case closed</label>
  <label><input type=checkbox id=tkEv_critical> Critical</label>
  <label><input type=checkbox id=tkEv_weekly_logs> Weekly OS logs</label><br>
  <label>Subject template <input id=tkSubject size=52></label><br>
  <label>Body template<br><textarea id=tkBody rows=5 style="width:100%"></textarea></label>
  <p class=muted>Variables: {event} {case} {device} {plain} {tech} {portal} {severity}</p>
  <label>Attachment <select id=tkAttach><option value=none>None</option><option value=pdf>PDF report</option><option value=csv>CSV OS logs</option></select></label>
  <h4>Weekly OS logs schedule</h4>
  <label><input type=checkbox id=tkWeeklyOn> Send weekly OS logs</label>
  <label>Day <select id=tkWeeklyDay><option value=0>Monday</option><option value=1>Tuesday</option><option value=2>Wednesday</option><option value=3>Thursday</option><option value=4>Friday</option><option value=5>Saturday</option><option value=6>Sunday</option></select></label>
  <label>Time <input id=tkWeeklyTime type=time value=08:30></label>
  <button class=btn onclick=tkWeeklyNow()>Send weekly OS logs now</button><br>
  <button class=btn onclick=tkSave()>Save ticketing</button>
  <button class=btn onclick=tkTest()>Send ticketing test</button> <span id=tkMsg></span>`;
  nt.parentNode.insertBefore(card,nt.nextSibling);}
 window.loadTicketing=async function(){try{var t=await (await fetch('/api/ticketing')).json();
  tkOn.checked=t.enabled;tkEmailOn.checked=t.email_enabled;tkRcpt.value=(t.recipients||[]).join(', ');
  tkWhOn.checked=t.webhook_enabled;tkWhUrl.value=t.webhook_url||'';
  for(var k of Object.keys(t.events)){var el=document.getElementById('tkEv_'+k);if(el)el.checked=t.events[k];}
  tkSubject.value=t.subject_template||'';tkBody.value=t.body_template||'';tkAttach.value=t.attach||'none';
  tkWeeklyOn.checked=t.weekly.enabled;tkWeeklyDay.value=t.weekly.weekday;tkWeeklyTime.value=t.weekly.time;
  if(!t.smtp_ready)tkMsg.textContent='Note: email ticketing needs Notifications SMTP turned on above.';
 }catch(e){}};
 function tkPayload(){var ev={};for(var k of ['job_complete','case_created','case_closed','critical','weekly_logs'])ev[k]=document.getElementById('tkEv_'+k).checked;
  return {enabled:tkOn.checked,email_enabled:tkEmailOn.checked,recipients:tkRcpt.value,
   webhook_enabled:tkWhOn.checked,webhook_url:tkWhUrl.value,events:ev,
   subject_template:tkSubject.value,body_template:tkBody.value,attach:tkAttach.value,
   weekly:{enabled:tkWeeklyOn.checked,weekday:+tkWeeklyDay.value,time:tkWeeklyTime.value}};}
 window.tkSave=async function(){var d=await post('/api/ticketing/settings',tkPayload());
  tkMsg.textContent=d.message||d.error||'';};
 window.tkTest=async function(){await tkSave();var d=await post('/api/ticketing/test',{});
  tkMsg.textContent=d.message||d.error||'';};
 window.tkWeeklyNow=async function(){await tkSave();var d=await post('/api/ticketing/weekly/send-now',{});
  tkMsg.textContent=d.message||d.error||'';};

 var _show=show;
 show=function(id){_show(id);if(id=='oslogs')loadOsLogs();if(id=='settings')loadTicketing();};
 loadTicketing();
})();
</script>
"""



# Floating action window (Rasel 28 Dec 2026): any Apps/Patch command that
# makes the user wait opens a floating portal window with progress bar,
# step + plain log, result, next-step options, minimise + close. Result
# never hides next to a search box again.
# Inbuilt floating portal confirmation: replaces every browser
# browser dialogs in the portal. kwConfirm/kwAlert/kwPrompt
# return Promises; callers await them. Queued one at a time, Esc cancels,
# Enter confirms, focus returns to the button that opened it.
CONFIRM_JS = """
<style>
#kwConfirmWrap{position:fixed;inset:0;z-index:11000;background:rgba(10,6,24,.55);display:none;align-items:flex-end;justify-content:flex-end;padding:16px}
#kwConfirmWrap.on{display:flex}
#kwConfirm{background:#241a45;border:2px solid #f2c14e;border-radius:14px;box-shadow:0 12px 40px rgba(0,0,0,.6);color:#f4f1ff;width:min(460px,94vw);overflow:hidden;margin-bottom:76px}
#kwConfirm .kchead{padding:11px 14px;background:#2d1f57;color:#f2c14e;font-weight:700}
#kwConfirm .kcbody{padding:14px;overflow-wrap:anywhere;white-space:pre-wrap}
#kwConfirm .kcbtns{display:flex;gap:8px;justify-content:flex-end;padding:0 14px 14px;flex-wrap:wrap}
#kwConfirm input,#kwConfirm textarea{width:100%;box-sizing:border-box;margin:10px 0 0}
#kwConfirm .kcok{background:#f2c14e;color:#241a45;font-weight:700;border:1px solid #f2c14e}
@media(max-width:700px){#kwConfirmWrap{padding:8px}#kwConfirm{margin-bottom:84px}}
@media print{#kwConfirmWrap{display:none !important}}
</style>
<script>
(function(){
 if(window.kwConfirm)return;
 var wrap=document.createElement('div');wrap.id='kwConfirmWrap';
 wrap.innerHTML='<div id=kwConfirm role=alertdialog aria-modal=true aria-labelledby=kwConfirmTitle aria-describedby=kwConfirmMsg>'
  +'<div class=kchead id=kwConfirmTitle>Please confirm</div>'
  +'<div class=kcbody><div id=kwConfirmMsg></div><div id=kwConfirmInput></div></div>'
  +'<div class=kcbtns><button type=button class=btn id=kwConfirmCancel>Cancel</button>'
  +'<button type=button class="btn kcok" id=kwConfirmOk>Confirm</button></div></div>';
 document.body.appendChild(wrap);
 var queue=[],active=null,lastFocus=null;
 function showNext(){
  if(active||!queue.length)return;
  active=queue.shift();lastFocus=document.activeElement;
  var o=active.opts;
  document.getElementById('kwConfirmTitle').textContent=o.title||'Please confirm';
  document.getElementById('kwConfirmMsg').textContent=active.msg||'';
  var inp=document.getElementById('kwConfirmInput');inp.innerHTML='';
  var field=null;
  if(o.input){
   field=document.createElement(o.multiline?'textarea':'input');
   field.id='kwConfirmField';field.value=o.defaultValue||'';
   if(o.multiline)field.rows=6;
   inp.appendChild(field);
  }
  var ok=document.getElementById('kwConfirmOk'),cancel=document.getElementById('kwConfirmCancel');
  ok.textContent=o.okLabel||(o.input?'OK':'Confirm');
  cancel.textContent=o.cancelLabel||'Cancel';
  cancel.style.display=o.hideCancel?\'none\':\'\';
  wrap.classList.add('on');
  function done(val){
   wrap.classList.remove('on');active=null;
   document.removeEventListener('keydown',onKey,true);
   if(lastFocus&&lastFocus.focus)lastFocus.focus();
   activeResolve(val);showNext();
  }
  var activeResolve=active.resolve;
  ok.onclick=function(){done(o.input?(field?field.value:''):true)};
  cancel.onclick=function(){done(o.input?null:false)};
  wrap.onclick=function(e){if(e.target===wrap)done(o.input?null:false)};
  function onKey(e){
   if(e.key==='Escape'){e.preventDefault();done(o.input?null:false)}
   else if(e.key==='Enter'&&!o.multiline){e.preventDefault();done(o.input?(field?field.value:''):true)}
  }
  document.addEventListener('keydown',onKey,true);
  setTimeout(function(){(field||ok).focus();if(field&&field.select)field.select()},30);
 }
 function enqueue(msg,opts){
  return new Promise(function(resolve){
   queue.push({msg:msg,opts:opts||{},resolve:resolve});showNext();
  });
 }
 window.kwConfirm=function(msg,opts){return enqueue(msg,opts)};
 window.kwAlert=function(msg,title){
  return enqueue(msg,{title:title||'KirraWatch',okLabel:'OK',hideCancel:true});
 };
 window.kwPrompt=function(msg,defaultValue,title){
  return enqueue(msg,{title:title||'KirraWatch',input:true,
   multiline:String(defaultValue||'').length>80,defaultValue:defaultValue||''});
 };
 // Safety net: any future bare browser alert also lands in the portal window.
 window.alert=function(msg){window.kwAlert(String(msg))};
})();
</script>
"""


ACTION_WIN_JS = """
<script>
(function(){
 if(window.kwActionStart)return;
 var css=document.createElement('style');
 css.textContent='#kwActionWin{position:fixed;right:16px;bottom:92px;width:min(440px,94vw);z-index:10000;background:#241a45;border:2px solid #f2c14e;border-radius:14px;box-shadow:0 12px 40px rgba(0,0,0,.55);color:#f4f1ff;overflow:hidden}'
 +'#kwActionWin .kwhead{display:flex;gap:8px;align-items:center;padding:10px 12px;background:#2d1f57;cursor:pointer}'
 +'#kwActionWin .kwtitle{font-weight:700;color:#f2c14e;flex:1;overflow-wrap:anywhere}'
 +'#kwActionWin .kwbtn{background:#17102b;color:#fff;border:1px solid #57439a;border-radius:8px;width:32px;height:32px;cursor:pointer;font-size:16px}'
 +'#kwActionWin .kwbody{padding:12px;max-height:62vh;overflow:auto}'
 +'#kwActionWin .kwbar{height:14px;background:#17102b;border-radius:8px;overflow:hidden;margin:8px 0}'
 +'#kwActionWin .kwbar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#7b5cff,#f2c14e);transition:width .35s}'
 +'#kwActionWin .kwbar.err i{background:#e5484d}#kwActionWin .kwbar.ok i{background:#3ddc84}'
 +'#kwActionWin .kwlog{font-size:13px;color:#cbbfff;white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto}'
 +'#kwActionWin .kwnext{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}'
 +'@media(max-width:700px){#kwActionWin{right:8px;bottom:84px}}'
 +'@media print{#kwActionWin{display:none}}';
 document.head.appendChild(css);
 var win=document.createElement('div');win.id='kwActionWin';win.style.display='none';
 win.setAttribute('role','dialog');win.setAttribute('aria-label','Action progress');
 win.innerHTML='<div class=kwhead><span class=kwtitle id=kwTitle>Action</span>'
  +'<span id=kwPct class=pill>0%</span>'
  +'<button class=kwbtn id=kwMin title="Minimise" aria-label="Minimise">–</button>'
  +'<button class=kwbtn id=kwClose title="Close" aria-label="Close">×</button></div>'
  +'<div class=kwbody id=kwBody><div id=kwStep>Starting…</div>'
  +'<div class="kwbar" id=kwBarWrap><i id=kwBar></i></div>'
  +'<div class=kwlog id=kwLog></div><div id=kwResult style="margin-top:8px;overflow-wrap:anywhere"></div>'
  +'<div class=kwnext id=kwNext></div></div>';
 document.body.appendChild(win);
 var pct=0,timer=null,minimised=false;
 function setPct(v){pct=Math.max(0,Math.min(100,Math.round(v)));
  document.getElementById('kwBar').style.width=pct+'%';
  document.getElementById('kwPct').textContent=pct+'%';}
 function log(line){var el=document.getElementById('kwLog');
  el.textContent+=(el.textContent?'\\n':'')+line;el.scrollTop=el.scrollHeight;}
 function stopTimer(){if(timer){clearInterval(timer);timer=null;}}
 document.getElementById('kwClose').onclick=function(e){e.stopPropagation();stopTimer();win.style.display='none';};
 document.getElementById('kwMin').onclick=function(e){e.stopPropagation();window.kwActionMinimise();};
 win.querySelector('.kwhead').onclick=function(){if(minimised)window.kwActionRestore();};
 window.kwActionMinimise=function(){minimised=true;
  document.getElementById('kwBody').style.display='none';
  document.getElementById('kwMin').textContent='+';};
 window.kwActionRestore=function(){minimised=false;win.style.display='block';
  document.getElementById('kwBody').style.display='';
  document.getElementById('kwMin').textContent='–';};
 window.kwActionStart=function(title,step){
  stopTimer();window.kwActionRestore();
  document.getElementById('kwTitle').textContent=title;
  document.getElementById('kwStep').textContent=step||'Working…';
  document.getElementById('kwLog').textContent='';
  document.getElementById('kwResult').textContent='';
  document.getElementById('kwNext').innerHTML='';
  document.getElementById('kwBarWrap').className='kwbar';
  setPct(8);log(step||'Working…');
  timer=setInterval(function(){if(pct<90)setPct(pct+3);},450);};
 window.kwActionProgress=function(v,step){setPct(v);
  if(step){document.getElementById('kwStep').textContent=step;log(step);}};
 window.kwActionDone=function(ok,result,next){
  stopTimer();window.kwActionRestore();setPct(100);
  document.getElementById('kwBarWrap').className='kwbar '+(ok?'ok':'err');
  document.getElementById('kwStep').textContent=ok?'Done ✓':'Needs attention';
  document.getElementById('kwResult').textContent=result||'';
  log(ok?'Done.':'Stopped — see result above.');
  var box=document.getElementById('kwNext');box.innerHTML='';
  (next||[]).forEach(function(n){var b=document.createElement('button');
   b.className='btn casebtn';b.textContent=n.label;
   b.onclick=function(){if(n.fn)n.fn();};box.appendChild(b);});
  var c=document.createElement('button');c.className='btn casebtn';c.textContent='Close';
  c.onclick=function(){win.style.display='none';};box.appendChild(c);};
 window.kwActionFail=function(result,next){window.kwActionDone(false,result,next);};
 // Patch commands: wrap the portal functions so dry-run / patch / revoke
 // report in this window too (result also stays in the Patching card).
 function wrapPatch(name,title){
  var orig=window[name];if(typeof orig!='function'||orig._kwWrapped)return;
  var fn=async function(){
   var dev=(document.getElementById('patchDevice')||{}).value||'';
   window.kwActionStart(title+(dev?' — '+dev:''),'Working — signed allowlisted job only (sample)…');
   try{var r=await orig.apply(this,arguments);
    var msg=(document.getElementById('patchMsg')||{}).textContent||'';
    var pkgs=(document.getElementById('patchPkgs')||{}).textContent||'';
    var bad=/fail|error|type the device|blocked/i.test(msg);
    window.kwActionDone(!bad,(msg||pkgs||'Done.').trim(),[
     {label:'View Patching',fn:function(){show('patching');}},
     {label:'Agent Actions',fn:function(){show('agent-actions');}},
     {label:'Cases',fn:function(){show('cases');}}]);
    return r;
   }catch(e){window.kwActionFail(String(e),[{label:'View Patching',fn:function(){show('patching');}}]);}};
  fn._kwWrapped=true;window[name]=fn;}
 wrapPatch('patchDryRun','Check packages (dry-run)');
 wrapPatch('patchNow','Patch now (sample)');
 wrapPatch('patchRevoke','Revoke patch consent');
})();
</script>
"""

FEATURE_HTML_JS = """
<script>
(function(){
 // --- Installed Apps tab: inventory + unused/rubbish suggestions ---
 // nav + dock entries are static in PAGE tabs/dockMenu
 var tab=document.createElement('div');tab.className='tab';tab.id='t-apps';
 tab.innerHTML=`<div class=card><h3>Installed Apps — unused / rubbish suggestions</h3>
 <p class=muted>Agent lists installed apps (name, publisher, version, size, install date, last used where the OS provides it, start-up). KirraWatch suggests likely unused/rubbish with plain-English reasons — <b>it never auto-uninstalls</b>. You confirm each app: Keep, Ignore, Review later, or Remove confirmed (then uninstall in the OS before imaging).</p>
 <p id=appsSummary class=muted>Loading…</p>
 <label>Device <input id=appsDevice size=18 placeholder="hostname"></label>
 <label>Search <input id=appsQ size=20></label>
 <label>Status <select id=appsStatus><option value="">All</option><option value=review>Review</option><option value=keep>Keep</option><option value=ignore>Ignore</option><option value=review_later>Review later</option><option value=remove_confirmed>Remove confirmed</option></select></label>
 <label>Min score <input id=appsScore type=number value=0 min=0 max=100 size=4></label>
 <button class=btn onclick=loadApps()>Search apps</button> <span id=appsMsg></span>
 <div id=appActionPanel class=card style="display:none;margin-top:10px"><h4 id=appActionTitle>App action</h4>
 <p class=muted id=appActionPlain></p>
 <label><input type=radio name=appConsent value=once checked> This once only</label>
 <label id=appConsentAlways><input type=radio name=appConsent value=always_apps> Always app updates (this device)</label><br>
 <label>Username <input id=appStepUser size=14 autocomplete=username></label>
 <label>Password <input id=appStepPass type=password size=16 autocomplete=current-password></label>
 <label>Authenticator code <input id=appStepTotp size=8 inputmode=numeric></label>
 <p class=muted>Confirm it's you: passkey if enrolled, else password + authenticator, else re-enter full login credentials. No master password. Signed allowlisted agent job only — no arbitrary shell. SAMPLE mock executor: nothing really updates/uninstalls/toggles/opens until real executor is enabled on a named test device.</p>
 <button class=btn id=appActionGo>Confirm + run (sample)</button>
 <button class=btn onclick="document.getElementById('appActionPanel').style.display='none'">Cancel</button></div>
 <div id=appInvestigatePanel class=card style="display:none;margin-top:10px"><h4 id=appInvestigateTitle>Investigate app</h4>
 <p id=appInvestigatePlain style="white-space:pre-wrap"></p>
 <p class=muted id=appInvestigateSteps style="white-space:pre-wrap"></p>
 <button class=btn onclick=appCopyInvestigate()>Copy investigation summary</button>
 <button class=btn onclick="document.getElementById('appInvestigatePanel').style.display='none'">Close</button></div>
 <div class=tablewrap><table><thead><tr><th>Score</th><th>App</th><th>Device / OS</th><th>Size</th><th>Installed / last used</th><th>Why suggested</th><th>Your decision</th><th>Action</th></tr></thead><tbody id=appsRows></tbody></table></div></div>`;
 var osTab=document.getElementById('t-oslogs');
 if(osTab&&osTab.parentNode)osTab.parentNode.insertBefore(tab,osTab.nextSibling);
 else document.querySelector('main').appendChild(tab);
 window.loadApps=async function(){
  var qs=new URLSearchParams({device:appsDevice.value,q:appsQ.value,status:appsStatus.value,min_score:appsScore.value||0,limit:500});
  var d=await (await fetch('/api/apps?'+qs)).json();
  appsSummary.textContent=(d.summary&&d.summary.plain)||'';
  window._appsById={};(d.apps||[]).forEach(function(a){window._appsById[a.id]=a;});
  appsRows.innerHTML=(d.apps||[]).map(function(a){
   var btns=['keep','ignore','review_later','remove_confirmed'].map(function(st){
    return '<button class="btn casebtn" onclick="appDecision('+a.id+',\\''+st+'\\')">'+st.replace('_',' ')+'</button>';}).join('');
   return '<tr><td><b>'+esc(a.suggestion_score)+'</b><br><small>'+esc(a.label)+'</small></td><td><b>'+esc(a.name)+'</b><br><small>'+esc(a.publisher||'publisher unknown')+' · '+esc(a.version||'version unknown')+(a.startup?' · starts at logon':'')+'</small></td><td>'+hostCell(a.device_ip,a.hostname||a.device,a.device_label)+'<br><small>'+esc(a.os)+'</small></td><td>'+esc(Math.round(a.size_mb||0))+' MB</td><td><small>Installed '+esc(a.install_date||'unknown')+'<br>Last used '+esc(a.last_used||'unknown')+'</small></td><td><small>'+(a.reasons||[]).map(esc).join('<br>')+'</small></td><td><span class=pill>'+esc(a.status)+'</span><br>'+btns+'</td><td><details><summary class="btn casebtn">Action \u25be</summary>'
   +'<br><small><b>Investigate</b></small><br>'
   +'<button class="btn casebtn" onclick="appInvestigate('+a.id+')">Investigate app</button>'
   +'<button class="btn casebtn" onclick="appCreateCase('+a.id+')">Create Case</button>'
   +'<button class="btn casebtn" onclick="appSearchEvents('+a.id+')">Search Events</button>'
   +'<button class="btn casebtn" onclick="appSearchOsLogs('+a.id+')">Search OS Logs</button>'
   +'<button class="btn casebtn" onclick="appCopyDetails('+a.id+')">Copy details</button>'
   +'<br><small><b>Your decision</b></small><br>'
   +'<button class="btn casebtn" data-st=keep onclick="appDecision('+a.id+',this.dataset.st)">Keep</button>'
   +'<button class="btn casebtn" data-st=ignore onclick="appDecision('+a.id+',this.dataset.st)">Ignore</button>'
   +'<button class="btn casebtn" data-st=review_later onclick="appDecision('+a.id+',this.dataset.st)">Review later</button>'
   +'<br><small><b>Update / remove</b></small><br>'
   +'<button class="btn casebtn" onclick="appCheck('+a.id+')">Check update</button>'
   +'<button class="btn casebtn" data-k=update onclick="appActionOpen('+a.id+',this.dataset.k)">Update\u2026</button>'
   +'<button class="btn casebtn" data-k=uninstall onclick="appActionOpen('+a.id+',this.dataset.k)">Uninstall\u2026</button>'
   +'<br><small><b>Device (sample)</b></small><br>'
   +'<button class="btn casebtn" data-k=startup_toggle onclick="appActionOpen('+a.id+',this.dataset.k)">'+(a.startup?'Turn startup off\u2026':'Turn startup on\u2026')+'</button>'
   +'<button class="btn casebtn" data-k=open_location onclick="appActionOpen('+a.id+',this.dataset.k)">Open location\u2026</button>'
   +(a.winget_id?'<br><small>winget: '+esc(a.winget_id)+'</small>':'<br><small>no winget id known</small>')
   +(a.install_location?'<br><small>location: '+esc(a.install_location)+'</small>':'<br><small>location not reported yet</small>')
   +(a.update_available?'<br><small><b>Update available: '+esc(a.latest_version)+'</b></small>':(a.update_checked_at?'<br><small>checked '+esc(a.update_checked_at)+'</small>':''))
   +'</details></td>'+'</tr>';
  }).join('')||'<tr><td colspan=8>No app inventory yet — update/run the agent (apps inventory), or POST /api/agent/apps.</td></tr>';
 };
 window._appAction={};
 window.appCheck=async function(id){var a=(window._appsById||{})[id]||{};
  kwActionStart('Check update — '+(a.name||'app'),'Checking winget for a newer version (sample)…');
  appsMsg.textContent='Checking winget update (sample)…';
  try{var d=await post('/api/apps/action',{id:id,action:'check'});
  appsMsg.textContent=d.message||d.error||'';loadApps();
  var next=[];
  if(d.ok&&d.update_available)next.push({label:'Update…',fn:function(){appActionOpen(id,'update');}});
  if(d.ok)next.push({label:'Investigate app',fn:function(){appInvestigate(id);}});
  next.push({label:'Agent Actions',fn:function(){show('agent-actions');}});
  kwActionDone(!!d.ok,d.message||d.error||'',next);
  }catch(e){kwActionFail(String(e),[]);}};
 window.appInvestigate=async function(id){var _a=(window._appsById||{})[id]||{};
  kwActionStart('Investigate — '+(_a.name||'app'),'Gathering score, related events and next steps…');
  appsMsg.textContent='Investigating app…';
  var d=await post('/api/apps/action',{id:id,action:'investigate'});
  if(!d.ok){appsMsg.textContent=d.error||'';kwActionFail(d.error||'',[]);return;}
  window._appInvestigate=d;var a=(window._appsById||{})[id]||{};
  appInvestigateTitle.textContent='Investigate — '+(a.name||'app')+' on '+(a.device||'');
  appInvestigatePlain.textContent=d.message||'';
  appInvestigateSteps.textContent='Next steps:'+String.fromCharCode(10)+(d.next_steps||[]).map(function(x){return '- '+x;}).join(String.fromCharCode(10));
  appInvestigatePanel.style.display='block';
  appInvestigatePanel.scrollIntoView({behavior:'smooth',block:'nearest'});
  appsMsg.textContent='Investigation ready — read-only, nothing changed.';
  kwActionDone(true,d.message||'Investigation ready.',[
   {label:'Check update',fn:function(){appCheck(id);}},
   {label:'Create Case',fn:function(){appCreateCase(id);}},
   {label:'Copy summary',fn:function(){appCopyInvestigate();}}]);};
 window.appCopyInvestigate=async function(){var t=(window._appInvestigate||{}).copy_text||'';
  try{await navigator.clipboard.writeText(t);appsMsg.textContent='Investigation summary copied.';}
  catch(e){appsMsg.textContent=t;}};
 window.appCreateCase=async function(id){var a=(window._appsById||{})[id]||{};
  kwActionStart('Create Case — '+(a.name||'app'),'Creating case with checklist…');
  var d=await post('/api/apps/action',{id:id,action:'create_case'});
  appsMsg.textContent=d.message||d.error||'';
  kwActionDone(!!d.ok,d.message||d.error||'',[
   {label:'Open Cases',fn:function(){show('cases');}},
   {label:'Agent Actions',fn:function(){show('agent-actions');}}]);};
 window.appCopyDetails=async function(id){var a=(window._appsById||{})[id];if(!a)return;
  var t=[a.name+' '+(a.version||''),'Device: '+a.device+' ('+a.os+')',
   'Publisher: '+(a.publisher||'unknown'),'Size: '+Math.round(a.size_mb||0)+' MB',
   'Installed: '+(a.install_date||'unknown')+'  Last used: '+(a.last_used||'unknown'),
   'Startup: '+(a.startup?'yes':'no')+(a.startup_name?' ('+a.startup_name+')':''),
   'Location: '+(a.install_location||'not reported yet'),
   'Winget: '+(a.winget_id||'no known id'),'Score: '+a.suggestion_score+'/100 — '+a.label,
   'Reasons: '+((a.reasons||[]).join('; ')||'none'),'Decision: '+a.status].join(String.fromCharCode(10));
  try{await navigator.clipboard.writeText(t);appsMsg.textContent='App details copied.';}
  catch(e){appsMsg.textContent=t;}};
 window.appSearchEvents=function(id){var a=(window._appsById||{})[id];if(!a)return;
  show('events');var qel=document.getElementById('q');if(qel)qel.value=a.name;
  ['vendor','action','country','port'].forEach(function(i){var el=document.getElementById(i);if(el)el.value='';});
  if(typeof loadEvents=='function')loadEvents();};
 window.appSearchOsLogs=function(id){var a=(window._appsById||{})[id];if(!a)return;
  show('oslogs');osDevice.value=a.device;osQ.value=a.name;osCat.value='';
  if(typeof loadOsLogs=='function')loadOsLogs();};
 window.appActionOpen=function(id,kind){window._appAction={id:id,kind:kind};
  appActionPanel.style.display='block';
  var a=(window._appsById||{})[id]||{};
  var titles={update:'Update app',uninstall:'Uninstall app',
   startup_toggle:(a.startup?'Turn startup off':'Turn startup on'),
   open_location:'Open install location'};
  var plains={update:'Update via signed allowlisted winget job. Choose once or always app updates.',
   uninstall:'Uninstall via signed allowlisted winget job. One-time consent only — no always-uninstall.',
   startup_toggle:'Signed allowlisted agent job to toggle the startup entry. One-time consent only. SAMPLE mock executor — nothing really changes yet.',
   open_location:'Signed allowlisted agent job to open '+(a.install_location||'the install folder (not reported yet — update agent + re-run inventory)')+' in Explorer on that device. One-time consent only. SAMPLE mock executor — nothing really opens yet.'};
  appActionTitle.textContent=(titles[kind]||kind)+' — '+(a.name||'')+' — consent + Confirm it’s you';
  appActionPlain.textContent=plains[kind]||'';
  kwActionStart((titles[kind]||kind)+' — '+(a.name||''),'Choose consent + Confirm it’s you in the Apps panel, then Confirm + run.');
  kwActionProgress(25,'Waiting for your consent + Confirm it’s you…');
  appConsentAlways.style.display=kind=='update'?'':'none';
  document.querySelector('input[name=appConsent][value=once]').checked=true;
  appActionPanel.scrollIntoView({behavior:'smooth',block:'nearest'});};
 document.addEventListener('click',async function(e){if(e.target.id!='appActionGo')return;
  var a=window._appAction;if(!a.id)return;
  if(!await kwConfirm(a.kind.replace('_',' ')+' for this app? SAMPLE mock executor — nothing really changes yet.',{title:'Confirm app action',okLabel:'Confirm + run'}))return;
  var consent=document.querySelector('input[name=appConsent]:checked').value;
  kwActionProgress(55,'Signed allowlisted job running (sample mock executor)…');
  var d=await post('/api/apps/action',{id:a.id,action:a.kind,consent:consent,confirm:true,
   username:appStepUser.value,password:appStepPass.value,totp:appStepTotp.value});
  appStepPass.value='';appStepTotp.value='';
  appsMsg.textContent=d.message||d.error||'';
  if(d.ok){appActionPanel.style.display='none';loadApps();}
  kwActionDone(!!d.ok,d.message||d.error||'',[
   {label:'Agent Actions',fn:function(){show('agent-actions');}},
   {label:'Open Cases',fn:function(){show('cases');}},
   {label:'Back to Apps',fn:function(){show('apps');loadApps();}}]);});
 window.appDecision=async function(id,status){
  if(status=='remove_confirmed'&&!await kwConfirm('Confirm removal decision? KirraWatch will not uninstall it — you uninstall in the OS, then re-run inventory.',{title:'Confirm removal decision',okLabel:'Confirm removal'}))return;
  kwActionStart('App decision — '+status.replace('_',' '),'Saving your decision…');
  var d=await post('/api/apps/status',{id:id,status:status});
  appsMsg.textContent=d.message||d.error||'';loadApps();
  kwActionDone(!!d.ok,d.message||d.error||'',[{label:'Agent Actions',fn:function(){show('agent-actions');}}]);};

 // --- Alert disposition card in Cases: Confirm / False alarm / Ignore ---
 var casesTab=document.getElementById('t-cases');
 if(casesTab){var card=document.createElement('div');card.className='card';card.id='alertDispositionCard';
  card.innerHTML=`<h3>Alert decision — Confirm, False alarm, Ignore</h3>
  <p class=muted>Red alert expected (for example an endpoint-manager login you recognise)? Confirm it is real, mark False alarm, or Ignore/suppress matching alerts for a scope + expiry. Events stay stored and searchable; every decision is audited in Agent Actions. Resolve/Reopen work on a case.</p>
  <label>Case # <input id=adCase size=8></label>
  <label>Rule <input id=adRule size=22 placeholder="repeated-auth-failures"></label>
  <label>Device/IP <input id=adDevice size=18></label>
  <label>Category <input id=adCat size=16 placeholder="authentication"></label><br>
  <label>Suppress scope <select id=adScope><option value="">Auto</option><option value=rule>Rule</option><option value=device>Device</option><option value=category>Category</option><option value=device_category>Device + category</option></select></label>
  <label>Expiry days <input id=adDays type=number value=30 min=1 max=365 size=5></label>
  <label>Reason <input id=adReason size=34 placeholder="Expected admin login from office PC"></label><br>
  <button class=btn onclick="alertDecision('confirm')">Confirm</button>
  <button class=btn onclick="alertDecision('false_alarm')">False alarm</button>
  <button class=btn onclick="alertDecision('ignore')">Ignore / suppress</button>
  <button class=btn onclick="alertDecision('resolve')">Resolve</button>
  <button class=btn onclick="alertDecision('reopen')">Reopen</button>
  <span id=adMsg></span><div id=adSuppressions></div>`;
  var grid=casesTab.querySelector('.grid')||casesTab;grid.appendChild(card);}
 window.loadSuppressions=async function(){try{
  var d=await (await fetch('/api/alerts/suppressions')).json();
  adSuppressions.innerHTML='<h4>Active ignore/suppress rules</h4>'+((d.suppressions||[]).map(function(s){
   return '<p><span class=pill>'+esc(s.scope)+'</span> '+esc(s.rule||s.device||s.category)+' '+esc(s.category)+' — '+esc(s.reason)+' <small>by '+esc(s.created_by)+' until '+esc(s.expires)+'</small> <button class="btn casebtn" onclick="removeSuppression('+s.id+')">Remove</button></p>';
  }).join('')||'<p class=muted>None. '+esc(d.plain||'')+'</p>');}catch(e){}};
 window.removeSuppression=async function(id){var d=await post('/api/alerts/suppressions/remove',{id:id});
  adMsg.textContent=d.message||d.error||'';loadSuppressions();if(typeof load=='function')load();};
 window.alertDecision=async function(action){
  var d=await post('/api/alerts/disposition',{action:action,case_id:adCase.value||null,
   rule:adRule.value,device:adDevice.value,category:adCat.value,scope:adScope.value,
   expiry_days:+adDays.value||30,reason:adReason.value});
  adMsg.textContent=d.message||d.error||'';loadSuppressions();
  if(typeof loadCases=='function')loadCases();if(typeof loadActionNeeded=='function')loadActionNeeded();if(typeof load=='function')load();};

 // --- Log Forwarder settings card (after Ticketing/Notifications) ---
 var anchor=document.getElementById('ticketingCard')||document.getElementById('notificationsCard');
 if(anchor){var fc=document.createElement('div');fc.className='card';fc.id='forwarderCard';
  fc.innerHTML=`<h3>Log Forwarder — receive once, fan-out to many SIEM/SOC</h3>
  <p class=muted id=fwPlain>Gateway/firewall allows only one SIEM destination? Point it at KirraWatch once (syslog 5514, flow 2055); KirraWatch forwards a filtered copy to every destination below — syslog, CEF, JSON or webhook, with queue + retry and per-destination rate limit. Gateway APIs give inventory/health, not the full event log, so push + relay is the reliable path.</p>
  <label><input type=checkbox id=fwOn> Log Forwarder on</label>
  <div id=fwDests></div>
  <button class=btn onclick=fwAdd()>Add destination</button>
  <button class=btn onclick=fwSave()>Save forwarder</button> <span id=fwMsg></span>
  <p class=muted>Filters: min severity, categories/vendors/actions (comma separated, blank = all). Webhook secret is encrypted, never shown; changing it needs Confirm it's you.</p>`;
  anchor.parentNode.insertBefore(fc,anchor.nextSibling);}
 window._fwDests=[];
 function fwRow(d,i){
  return '<fieldset style="margin:8px 0"><legend>'+esc(d.name||('Destination '+(i+1)))+'</legend>'
  +'<label><input type=checkbox id=fwEn'+i+(d.enabled?' checked':'')+'> On</label> '
  +'<label>Name <input id=fwName'+i+' size=18 value="'+esc(d.name||'')+'"></label> '
  +'<label>Format <select id=fwFmt'+i+'>'+['syslog','cef','json','webhook'].map(function(f){return '<option'+(d.format==f?' selected':'')+'>'+f+'</option>'}).join('')+'</select></label> '
  +'<label>Protocol <select id=fwProto'+i+'>'+['udp','tcp','tls','https'].map(function(p){return '<option'+(d.protocol==p?' selected':'')+'>'+p+'</option>'}).join('')+'</select></label><br>'
  +'<label>Host <input id=fwHost'+i+' size=24 value="'+esc(d.host||'')+'"></label> '
  +'<label>Port <input id=fwPort'+i+' type=number size=6 value="'+esc(d.port||514)+'"></label> '
  +'<label>Webhook URL <input id=fwUrl'+i+' size=36 value="'+esc(d.url||'')+'"></label> '
  +'<label>Secret <input id=fwSecret'+i+' type=password size=16 placeholder="'+(d.secret_saved?'saved — blank keeps':'optional')+'"></label><br>'
  +'<label>Min severity <input id=fwSev'+i+' type=number min=1 max=10 size=4 value="'+esc(d.min_severity||1)+'"></label> '
  +'<label>Categories <input id=fwCats'+i+' size=22 value="'+esc((d.categories||[]).join(', '))+'"></label> '
  +'<label>Vendors <input id=fwVendors'+i+' size=18 value="'+esc((d.vendors||[]).join(', '))+'"></label> '
  +'<label>Actions <input id=fwActions'+i+' size=16 value="'+esc((d.actions||[]).join(', '))+'"></label> '
  +'<label>Rate/min <input id=fwRate'+i+' type=number size=7 value="'+esc(d.rate_per_minute||6000)+'"></label><br>'
  +'<small>Queue: '+esc(JSON.stringify(d.queue||{}))+' Last: '+esc(JSON.stringify(d.last||{}))+'</small> '
  +'<button class=btn onclick="fwTest(\\''+esc(d.id||'')+'\\')">Send test</button> '
  +'<button class=btn onclick="fwRemove('+i+')">Remove</button></fieldset>';}
 window.fwRender=function(){fwDests.innerHTML=window._fwDests.map(fwRow).join('')||'<p class=muted>No destinations yet — Add destination.</p>';};
 window.fwCollect=function(){return window._fwDests.map(function(d,i){return {id:d.id,
  enabled:document.getElementById('fwEn'+i).checked,name:document.getElementById('fwName'+i).value,
  format:document.getElementById('fwFmt'+i).value,protocol:document.getElementById('fwProto'+i).value,
  host:document.getElementById('fwHost'+i).value,port:+document.getElementById('fwPort'+i).value||514,
  url:document.getElementById('fwUrl'+i).value,secret:document.getElementById('fwSecret'+i).value,
  min_severity:+document.getElementById('fwSev'+i).value||1,
  categories:document.getElementById('fwCats'+i).value,vendors:document.getElementById('fwVendors'+i).value,
  actions:document.getElementById('fwActions'+i).value,
  rate_per_minute:+document.getElementById('fwRate'+i).value||6000};});};
 window.fwAdd=function(){window._fwDests=fwCollect();window._fwDests.push({name:'SIEM '+(window._fwDests.length+1),enabled:true,format:'cef',protocol:'udp',port:514,min_severity:1,rate_per_minute:6000});fwRender();};
 window.fwRemove=function(i){window._fwDests=fwCollect();window._fwDests.splice(i,1);fwRender();};
 window.loadForwarder=async function(){try{var d=await (await fetch('/api/forwarder')).json();
  fwOn.checked=d.enabled;window._fwDests=d.destinations||[];fwPlain.textContent=d.plain||fwPlain.textContent;fwRender();}catch(e){}};
 window.fwSave=async function(){var d=await post('/api/forwarder/settings',{enabled:fwOn.checked,destinations:fwCollect()});
  fwMsg.textContent=d.message||d.error||'';if(d.forwarder){window._fwDests=d.forwarder.destinations;fwRender();}};
 window.fwTest=async function(id){await fwSave();var d=await post('/api/forwarder/test',{destination_id:id});
  fwMsg.textContent=d.message||d.error||'';loadForwarder();};

 var _show2=show;
 show=function(id){_show2(id);if(id=='apps')loadApps();if(id=='cases')loadSuppressions();
  if(id=='settings')loadForwarder();};
 loadSuppressions();loadForwarder();
})();
</script>
"""

FILTER_JS = """
<script>
(function(){
 // Grouped searchable dropdowns (Rasel 28 Dec 2026): options come from
 // /api/filter-options, built automatically from live data — nobody
 // maintains a list. Searchable combobox = datalist + grouped panel with
 // counts, All option, recent/favourite (this browser only), free text
 // always allowed if a value is not listed yet.
 var FO=null, panels={};
 var css=document.createElement('style');
 css.textContent='.kwcombo{position:relative;display:inline-block}.kwpanel{position:fixed;z-index:9999;min-width:min(320px,calc(100vw - 16px));max-width:min(94vw,520px);max-height:min(70vh,440px);overflow-y:auto;overflow-x:hidden;overscroll-behavior:contain;background:#1d1438;border:1px solid #7b5cff;border-radius:10px;padding:8px;box-shadow:0 14px 40px rgba(0,0,0,.65)}.kwpanel h5{margin:8px 4px 4px;color:#f2c14e;font-size:12px;text-transform:uppercase;letter-spacing:.04em;overflow-wrap:anywhere}.kwopt{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;width:100%;text-align:left;background:transparent;color:#f4f1ff;border:0;border-radius:7px;padding:7px 8px;cursor:pointer}.kwopt:hover,.kwopt:focus{background:#3b2566}.kwopt span{min-width:0;overflow-wrap:anywhere}.kwopt small{color:#b9aede;white-space:nowrap;flex:0 0 auto;padding-top:2px}.kwfav{padding:7px 9px}.kwdrop{padding:7px 10px;font-weight:700}#t-patching .card p,#t-patching .alert{overflow-wrap:anywhere;white-space:normal;max-width:100%}#t-patching input,#t-patching select{max-width:100%}#patchPlatform,#patchScope{min-width:150px}';
 document.head.appendChild(css);
 function flat(groups){var out=[];(groups||[]).forEach(function(g){(g.options||[]).forEach(function(o){out.push(Object.assign({group:g.group},o))})});return out}
 function storeGet(k){try{return JSON.parse(localStorage.getItem(k)||'[]')}catch(e){return[]}}
 function storeSet(k,v){try{localStorage.setItem(k,JSON.stringify(v.slice(0,8)))}catch(e){}}
 function remember(id,val){if(!val)return;var r=storeGet('kw-recent-'+id).filter(function(x){return x!==val});r.unshift(val);storeSet('kw-recent-'+id,r)}
 function optLabel(o){return o.label+(o.count!=null?' ('+o.count+')':'')}
 function fillDatalist(id,groups,allLabel){
  var dl=document.getElementById(id+'-list');
  if(!dl){dl=document.createElement('datalist');dl.id=id+'-list';document.body.appendChild(dl)}
  dl.innerHTML='';
  if(allLabel){var a=document.createElement('option');a.value='';a.label=allLabel;dl.appendChild(a)}
  flat(groups).forEach(function(o){var el=document.createElement('option');el.value=o.value;el.label=optLabel(o)+' · '+o.group;dl.appendChild(el)});
 }
 function panelFor(input,groups,allLabel,onPick){
  var wrap=document.createElement('span');wrap.className='kwcombo';
  input.parentNode.insertBefore(wrap,input);wrap.appendChild(input);
  var fav=document.createElement('button');fav.type='button';fav.className='btn kwfav';fav.textContent='☆';
  fav.title='Favourite this value (saved in this browser)';fav.setAttribute('aria-label','Favourite '+input.id);
  fav.onclick=function(){var v=input.value.trim();if(!v)return;var f=storeGet('kw-fav-'+input.id);
   f=f.indexOf(v)>=0?f.filter(function(x){return x!==v}):[v].concat(f);storeSet('kw-fav-'+input.id,f);
   fav.textContent=f.indexOf(v)>=0?'★':'☆';renderPanel();};
  var drop=document.createElement('button');drop.type='button';drop.className='btn kwdrop';drop.textContent='▾';
  drop.title='Show grouped options';drop.setAttribute('aria-label','Show options for '+input.id);
  drop.onmousedown=function(e){e.preventDefault();input.focus();showPanel();};
  wrap.appendChild(drop);wrap.appendChild(fav);
  var panel=document.createElement('div');panel.className='kwpanel';panel.hidden=true;
  panel.setAttribute('role','listbox');document.body.appendChild(panel);panels[input.id]=panel;
  function placePanel(){
   var r=input.getBoundingClientRect(),vw=window.innerWidth,vh=window.innerHeight;
   var w=Math.min(Math.max(320,r.width+70),vw-16);
   panel.style.width=w+'px';
   panel.style.left=Math.max(8,Math.min(r.left,vw-w-8))+'px';
   var below=vh-r.bottom-10,above=r.top-10;
   if(below>=220||below>=above){panel.style.top=(r.bottom+4)+'px';panel.style.bottom='auto';
    panel.style.maxHeight=Math.max(160,Math.min(440,below))+'px';}
   else{panel.style.top='auto';panel.style.bottom=(vh-r.top+4)+'px';
    panel.style.maxHeight=Math.max(160,Math.min(440,above))+'px';}
  }
  function showPanel(){renderPanel();panel.hidden=false;placePanel();
   input.setAttribute('aria-expanded','true')}
  window.addEventListener('resize',function(){if(!panel.hidden)placePanel()});
  window.addEventListener('scroll',function(){if(!panel.hidden)placePanel()},true);
  function pick(v,o){input.value=v;remember(input.id,v);panel.hidden=true;
   input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));
   if(onPick)onPick(v,o||{});}
  function row(v,label,meta,o){var b=document.createElement('button');b.type='button';b.className='kwopt';
   b.setAttribute('role','option');b.innerHTML='<span>'+esc(label)+'</span><small>'+esc(meta||'')+'</small>';
   b.onmousedown=function(e){e.preventDefault();pick(v,o)};return b}
  function renderPanel(){
   var q=input.value.trim().toLowerCase();panel.innerHTML='';
   var favs=storeGet('kw-fav-'+input.id),recent=storeGet('kw-recent-'+input.id);
   function special(title,vals){var shown=vals.filter(function(v){return !q||v.toLowerCase().indexOf(q)>=0});
    if(!shown.length)return;var h=document.createElement('h5');h.textContent=title;panel.appendChild(h);
    shown.forEach(function(v){panel.appendChild(row(v,v,title))});}
   if(allLabel&&(!q||'all'.indexOf(q)>=0)){panel.appendChild(row('',allLabel,'clear filter'))}
   special('★ Favourites',favs);special('Recent',recent.filter(function(v){return favs.indexOf(v)<0}));
   (groups()||[]).forEach(function(g){
    var opts=(g.options||[]).filter(function(o){return !q||(o.value+' '+o.label+' '+g.group).toLowerCase().indexOf(q)>=0});
    if(!opts.length)return;var h=document.createElement('h5');h.textContent=g.group;panel.appendChild(h);
    opts.slice(0,60).forEach(function(o){panel.appendChild(row(o.value,optLabel(o),o.status||o.os||'',o))});});
   var note=document.createElement('p');note.className='muted';
   note.textContent='Type to search · counts from live data · free text allowed if not listed yet.';
   panel.appendChild(note);
  }
  input.setAttribute('role','combobox');input.setAttribute('aria-expanded','false');
  input.setAttribute('list',input.id+'-list');input.autocomplete='off';
  input.addEventListener('focus',showPanel);
  input.addEventListener('click',showPanel);
  input.addEventListener('input',function(){showPanel();
   fav.textContent=storeGet('kw-fav-'+input.id).indexOf(input.value.trim())>=0?'★':'☆'});
  input.addEventListener('change',function(){remember(input.id,input.value.trim())});
  input.addEventListener('blur',function(){setTimeout(function(){panel.hidden=true;input.setAttribute('aria-expanded','false')},180)});
  input.addEventListener('keydown',function(e){if(e.key==='Escape')panel.hidden=true});
  return renderPanel;
 }
 function fillSelect(sel,groups,allLabel){
  if(!sel)return;var cur=sel.value;sel.innerHTML='';
  if(allLabel!=null){var a=document.createElement('option');a.value='';a.textContent=allLabel;sel.appendChild(a)}
  (groups||[]).forEach(function(g){var og=document.createElement('optgroup');og.label=g.group;
   (g.options||[]).forEach(function(o){var el=document.createElement('option');el.value=o.value;
    el.textContent=optLabel(o);og.appendChild(el)});sel.appendChild(og)});
  if([].some.call(sel.options,function(o){return o.value===cur}))sel.value=cur;
 }
 function combo(id,groupsFn,allLabel,placeholder,onPick){
  var input=document.getElementById(id);if(!input||input.dataset.kwcombo)return;
  input.dataset.kwcombo='1';if(placeholder)input.placeholder=placeholder;
  fillDatalist(id,groupsFn(),allLabel);
  panelFor(input,groupsFn,allLabel,onPick);
 }
 function refreshCombos(){
  [['osDevice',function(){return FO.devices},'All devices ('+(FO.device_total||0)+')'],
   ['osCat',function(){return FO.os_categories},'All categories'],
   ['appsDevice',function(){return FO.devices},'All devices ('+(FO.device_total||0)+')'],
   ['aaDevice',function(){return FO.devices},'All devices ('+(FO.device_total||0)+')'],
   ['patchDevice',function(){return FO.devices},null]
  ].forEach(function(c){fillDatalist(c[0],c[1](),c[2])});
 }
 async function loadFilterOptions(){
  try{FO=await (await fetch('/api/filter-options')).json();}catch(e){return}
  combo('osDevice',function(){return FO.devices},'All devices ('+(FO.device_total||0)+')','device — type or pick');
  combo('osCat',function(){return FO.os_categories},'All categories','category — type or pick');
  combo('osQ',function(){return (FO.os_users||[]).concat(FO.os_event_codes||[],FO.os_channels||[])},null,'user / Event ID / channel — type or pick');
  combo('appsDevice',function(){return FO.devices},'All devices ('+(FO.device_total||0)+')','device — type or pick');
  combo('appsQ',function(){return (FO.apps_names||[]).concat(FO.apps_publishers||[])},null,'app / publisher — type or pick');
  combo('aaDevice',function(){return FO.devices},'All devices ('+(FO.device_total||0)+')','device — type or pick');
  combo('patchDevice',function(){return FO.devices},null,'device — type or pick',function(v,o){
   var pd=document.getElementById('patchDevice');if(pd)pd.dataset.ip=o.ip||'';
   var pp=document.getElementById('patchPlatform');
   if(pp&&(o.os==='windows'||o.os==='linux'))pp.value=o.os;
   if(typeof patchAgentLabel==='function')patchAgentLabel();});
  fillSelect(document.getElementById('osFilter'),FO.os,'All OS');
  fillSelect(document.getElementById('appsStatus'),FO.apps_statuses,'All statuses');
  fillSelect(document.getElementById('aaAction'),FO.agent_actions,'All actions');
  fillSelect(document.getElementById('aaStatus'),FO.agent_statuses,'All statuses');
  fillSelect(document.getElementById('patchPlatform'),FO.patch_platforms,null);
  fillSelect(document.getElementById('patchScope'),FO.patch_scopes,null);
  var score=document.getElementById('appsScore');
  if(score&&score.tagName!=='SELECT'){
   var sel=document.createElement('select');sel.id='appsScore';sel.setAttribute('aria-label','Minimum suggestion score');
   score.parentNode.replaceChild(sel,score);fillSelect(sel,FO.apps_scores,null);sel.value='0';
  }else if(score){fillSelect(score,FO.apps_scores,null)}
  refreshCombos();
 }
 window.loadFilterOptions=loadFilterOptions;
 loadFilterOptions();setInterval(loadFilterOptions,60000);
})();
</script>
"""

SETTINGS_JS = """
<style>
#t-settings .setwrap{display:grid;grid-template-columns:210px minmax(0,1fr);gap:14px;align-items:start;margin-top:12px}
#t-settings .setnav{display:flex;flex-direction:column;gap:6px;position:sticky;top:86px;background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:10px}
#t-settings .setnav button{text-align:left;background:transparent;color:#f4f1ff;border:1px solid transparent;border-radius:10px;padding:11px 12px;cursor:pointer;font-size:15px}
#t-settings .setnav button:hover{border-color:#57439a}
#t-settings .setnav button.on{background:#f2c14e;color:#241a45;font-weight:700}
#t-settings .setpanel{min-width:0}
#t-settings .setpanel>.card{display:none;max-width:980px}
#t-settings .setpanel>.card.seton{display:block}
#t-settings input,#t-settings textarea,#t-settings select{max-width:100%}
#t-apps .card p,#t-apps td,#t-apps th{overflow-wrap:anywhere;word-break:break-word;white-space:normal}
#t-apps table{table-layout:auto;max-width:100%}
@media(max-width:820px){#t-settings .setwrap{grid-template-columns:1fr}#t-settings .setnav{flex-direction:row;overflow-x:auto;position:static}#t-settings .setnav button{white-space:nowrap}}
</style>
<script>
(function(){
 var sec=document.getElementById('t-settings'); if(!sec||sec.dataset.submenu)return; sec.dataset.submenu='1';
 var grid=sec.querySelector('.grid'); if(!grid)return;
 var defs=[['general','⚙ General',/Configuration GUI/i],['notifications','✉ Notifications',/^Notifications/i],['ticketing','🎫 Ticketing',/^Ticketing/i],['forwarder','⇄ Log Forwarder',/^Log Forwarder/i],['security','🔐 Security',/^Security/i],['receiver','📥 Log Receiver',/Point any device/i]];
 var wrap=document.createElement('div');wrap.className='setwrap';
 var nav=document.createElement('div');nav.className='setnav';nav.setAttribute('role','tablist');nav.setAttribute('aria-label','Settings submenu');
 var panel=document.createElement('div');panel.className='setpanel';
 grid.parentNode.insertBefore(wrap,grid);wrap.appendChild(nav);wrap.appendChild(panel);
 function collect(){
  grid.querySelectorAll(':scope > .card').forEach(function(c){
   var h=c.querySelector('h3');var title=h?h.textContent.trim():'';
   var d=defs.find(function(x){return x[2].test(title)}); if(!d)d=defs[0];
   c.dataset.setpanel=d[0];panel.appendChild(c);
  });
 }
 collect();
 new MutationObserver(collect).observe(grid,{childList:true});
 function showSet(id){
  nav.querySelectorAll('button').forEach(function(b){b.classList.toggle('on',b.dataset.set===id);b.setAttribute('aria-selected',b.dataset.set===id)});
  panel.querySelectorAll(':scope > .card').forEach(function(c){c.classList.toggle('seton',c.dataset.setpanel===id)});
  try{localStorage.setItem('kirrawatch-settings',id)}catch(e){}
 }
 defs.forEach(function(d){
  var b=document.createElement('button');b.type='button';b.textContent=d[1];b.dataset.set=d[0];b.setAttribute('role','tab');
  b.onclick=function(){showSet(d[0])};nav.appendChild(b);
 });
 var saved='general';try{saved=localStorage.getItem('kirrawatch-settings')||'general'}catch(e){}
 if(!defs.some(function(d){return d[0]===saved}))saved='general';
 showSet(saved);
 grid.style.display='none';
 window.kirraSettingsShow=showSet;
})();
</script>
"""


SUBMENU_JS = """
<style>
.kwsubwrap{display:grid;grid-template-columns:230px minmax(0,1fr);gap:14px;align-items:start;margin-top:12px}
.kwsubnav{display:flex;flex-direction:column;gap:6px;position:sticky;top:86px;max-height:calc(100vh - 104px);overflow:auto;background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:10px}
.kwsubnav button{text-align:left;background:transparent;color:#f4f1ff;border:1px solid transparent;border-radius:10px;padding:11px 12px;cursor:pointer;font-size:15px}
.kwsubnav button:hover{border-color:#57439a}
.kwsubnav button.on{background:#f2c14e;color:#241a45;font-weight:700}
.kwsubpanelarea{min-width:0}
.kwsubpanel{display:none;min-width:0}
.kwsubpanel.kwon{display:block}
.kwsubpanel>.card{max-width:1180px}
@media(max-width:820px){.kwsubwrap{grid-template-columns:1fr}.kwsubnav{flex-direction:row;overflow-x:auto;overflow-y:hidden;position:static;max-height:none}.kwsubnav button{white-space:nowrap}}
</style>
<script>
(function(){
 var subs={};
 function slug(x){return String(x||'panel').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'')||'panel'}
 function heading(card){var h=card.querySelector('h3');if(!h)return 'Panel';var c=h.cloneNode(true);c.querySelectorAll('button').forEach(function(b){b.remove()});return c.textContent.trim()}
 function shortLabel(card){return heading(card).split(' — ')[0].split(' - ')[0].trim()}
 function cardKey(card){
  if(card.id&&card.id.indexOf('help-')===0)return card.id.slice(5);
  var inp=card.querySelector('input[id^="int_"]');if(inp)return inp.id.slice(4);
  if(card.id)return slug(card.id);
  return slug(shortLabel(card));
 }
 function makeSub(tabId,defs,opts){
  opts=opts||{};var tab=document.getElementById('t-'+tabId);if(!tab||tab.dataset.kwsubmenu)return null;
  tab.dataset.kwsubmenu='1';
  var wrap=document.createElement('div');wrap.className='kwsubwrap';wrap.dataset.submenu=tabId;
  var nav=document.createElement('div');nav.className='kwsubnav';nav.setAttribute('role','tablist');
  nav.setAttribute('aria-label',(opts.title||tabId)+' submenu');
  var area=document.createElement('div');area.className='kwsubpanelarea';
  wrap.appendChild(nav);wrap.appendChild(area);
  var before=opts.before?tab.querySelector(opts.before):tab.firstChild;
  if(before)tab.insertBefore(wrap,before);else tab.appendChild(wrap);
  var panels={},order=[];
  function ensure(def){
   if(panels[def.id])return panels[def.id];
   var p=document.createElement('div');p.className='kwsubpanel';p.dataset.subpanel=def.id;
   var b=document.createElement('button');b.type='button';b.textContent=def.label;b.dataset.sub=def.id;
   b.setAttribute('role','tab');b.onclick=function(){show(def.id)};
   nav.appendChild(b);area.appendChild(p);order.push(def.id);
   panels[def.id]={def:def,panel:p,button:b};return panels[def.id];
  }
  function show(id,save){
   if(!panels[id])id=order[0];if(!id)return;
   order.forEach(function(k){var x=panels[k];x.panel.classList.toggle('kwon',k===id);
    x.button.classList.toggle('on',k===id);x.button.setAttribute('aria-selected',k===id?'true':'false')});
   if(save!==false){try{localStorage.setItem('kirrawatch-sub-'+tabId,id)}catch(e){}}
   subs[tabId].current=id;
  }
  function addNodes(def,nodes){
   var rec=ensure(def);
   (nodes||[]).forEach(function(n){if(n)rec.panel.appendChild(n)});
   return rec;
  }
  function collectCards(source,labelFn){
   if(!source)return;
   source.querySelectorAll(':scope > .card').forEach(function(card){
    var id=cardKey(card),label=labelFn?labelFn(card,id):shortLabel(card);
    var rec=ensure({id:id,label:label});
    rec.button.textContent=label;
    rec.panel.querySelectorAll(':scope > .card').forEach(function(old){if(old!==card)old.remove()});
    rec.panel.appendChild(card);
   });
   if(subs[tabId]&&subs[tabId].current)show(subs[tabId].current,false);
  }
  defs.forEach(function(def){
   if(def.cards){collectCards(def.cards,def.labelFn)}
   else addNodes(def,typeof def.nodes==='function'?def.nodes():def.nodes);
  });
  subs[tabId]={show:show,collectCards:collectCards,nav:nav,area:area,panels:panels,current:null};
  var saved=opts.default||order[0];
  try{saved=localStorage.getItem('kirrawatch-sub-'+tabId)||saved}catch(e){}
  if(!panels[saved])saved=opts.default||order[0];
  show(saved,false);
  (opts.observe||[]).forEach(function(src){
   if(src)new MutationObserver(function(){collectCards(src,opts.observeLabel)}).observe(src,{childList:true});
  });
  return subs[tabId];
 }
 function q(sel,root){return (root||document).querySelector(sel)}
 function qa(sel,root){return Array.prototype.slice.call((root||document).querySelectorAll(sel))}
 function wrapCard(title,nodes){
  var c=document.createElement('div');c.className='card';
  var h=document.createElement('h3');h.textContent=title;c.appendChild(h);
  (nodes||[]).forEach(function(n){if(n)c.appendChild(n)});return c;
 }
 // Overview: summary first, warnings, charts grouped
 var chartCards=qa('#t-overview .chartgrid > .card');
 function chartGrid(cards){var g=document.createElement('div');g.className='grid chartgrid';
  cards.forEach(function(c){g.appendChild(c)});return g}
 makeSub('overview',[
  {id:'summary',label:'🏠 Summary',nodes:[q('#actionNeededCard'),q('#t-overview .dashgrid')]},
  {id:'warnings',label:'⚠ Warnings',nodes:[q('#alerts'),q('#investigation'),q('#cards')]},
  {id:'activity',label:'📈 Activity',nodes:[chartGrid(chartCards.slice(0,4))]},
  {id:'network',label:'🌐 Network',nodes:[chartGrid(chartCards.slice(4))]}
 ],{title:'Overview',default:'summary'});
 // Events / Hunt
 var evCard=q('#t-events > .card');
 makeSub('events',[
  {id:'search',label:'🔎 Search & results',nodes:[evCard]},
  {id:'export',label:'⬇ Export',nodes:[wrapCard('Export events',qa('a[href^="/api/export"],a[href^="/api/events"]',evCard))]}
 ],{title:'Events / Hunt',default:'search'});
 // OS Logs
 var osCard=q('#t-oslogs > .card');
 makeSub('oslogs',[
  {id:'timeline',label:'🖥 Timeline',nodes:[osCard]},
  {id:'weekly',label:'📅 Weekly summary',nodes:[wrapCard('Weekly OS summary',[q('#osWeekly')])]},
  {id:'import',label:'⬆ Import logs',nodes:[wrapCard('Import mobile / other OS logs',[q('#t-oslogs details')])]}
 ],{title:'OS Logs',default:'timeline'});
 // Apps
 var appsCard=q('#t-apps > .card');
 makeSub('apps',[
  {id:'list',label:'🧹 Apps list',nodes:[appsCard]},
  {id:'action',label:'⚙ Action / consent',nodes:[wrapCard('App action — consent & confirm',[q('#appActionPanel')])]},
  {id:'investigate',label:'🔎 Investigate',nodes:[wrapCard('Investigate app',[q('#appInvestigatePanel')])]}
 ],{title:'Installed Apps',default:'list'});
 // Cases / Report / Intel: one card per submenu panel
 makeSub('cases',[{cards:q('#t-cases > .grid')}],{title:'Cases',default:'cases'});
 var casesGrid=q('#t-cases > .grid');if(casesGrid)casesGrid.style.display='none';
 makeSub('report',[{cards:q('#t-report > .grid')}],{title:'Report',default:'report'});
 var reportGrid=q('#t-report > .grid');if(reportGrid)reportGrid.style.display='none';
 makeSub('intel',[{cards:q('#t-intel > .grid')}],{title:'Threat Intel & Rules',default:'threat-intelligence'});
 var intelGrid=q('#t-intel > .grid');if(intelGrid)intelGrid.style.display='none';
 // Agent Actions
 var aaCard=q('#t-agent-actions > .card')||q('#agentActionsCard');
 makeSub('agent-actions',[
  {id:'log',label:'🤖 Agent log',nodes:[aaCard]},
  {id:'weekly',label:'📅 Weekly summary',nodes:[wrapCard('Agent Actions — weekly summary',[q('#aaWeekly')])]}
 ],{title:'Agent Actions',default:'log'});
 // Patching: dry-run first, then consent + confirm
 var patchCard=q('#patchCard');
 var consentNodes=[];
 if(patchCard){
  qa('p',patchCard).forEach(function(p){
   if(p.querySelector('input[name="patchConsent"]')||p.querySelector('#patchAskReboot')||
      /Windows: security\\/all/.test(p.textContent))consentNodes.push(p);
  });
  ['#patchStepupWarn','#patchUser','#patchPw','#patchTotp','#patchPkBtn','#patchMsg','#patchJobs']
   .forEach(function(s){var n=q(s,patchCard);if(n)consentNodes.push(n)});
  qa('button',patchCard).forEach(function(b){
   if(/patchNow|patchRevoke/.test(b.getAttribute('onclick')||''))consentNodes.push(b);
  });
 }
 consentNodes.sort(function(a,b){return a.compareDocumentPosition(b)&4?-1:1});
 makeSub('patching',[
  {id:'dry-run',label:'🔎 Dry-run',nodes:[patchCard]},
  {id:'consent',label:'✅ Consent & confirm',nodes:[wrapCard('Consent & Confirm it\\'s you',consentNodes)]}
 ],{title:'Patching',default:'dry-run'});
 // Integrations: Wazuh card + dynamic integration cards
 var intGrid=document.getElementById('integrations');
 var kwMainCard=document.getElementById('kwMainCard');
 var wazuhCard=q('#t-integrations > .card:not(#kwMainCard)');
 makeSub('integrations',[
  {id:'kirrawatch-main',label:'⭐ KirraWatch — main settings',nodes:[kwMainCard]},
  {id:'wazuh',label:'🛡 Wazuh advanced',nodes:[wazuhCard]},
  {cards:intGrid,labelFn:function(card,id){return '🔌 '+id.replace(/_/g,' ')}}
 ],{title:'Integrations',default:'kirrawatch-main',observe:[intGrid],
    observeLabel:function(card,id){return '🔌 '+id.replace(/_/g,' ')}});
 if(intGrid)intGrid.style.display='none';
 // Help: same left submenu, one topic panel; search filters submenu
 var helpGrid=document.getElementById('helpGrid');
 makeSub('help',[{cards:helpGrid}],{title:'Help',default:'overview',before:'#helpGrid'});
 if(helpGrid)helpGrid.style.display='none';
 window.kirraSubShow=function(tab,id){if(subs[tab])subs[tab].show(id)};
 window.openHelp=function(id){
  show('help');if(subs.help)subs.help.show(id);
  setTimeout(function(){var el=document.getElementById('help-'+id);
   if(el){el.scrollIntoView({behavior:'smooth',block:'start'});
    el.style.outline='2px solid #f2c14e';setTimeout(function(){el.style.outline=''},1800)}},60);
 };
 window.filterHelp=function(query){
  query=(query||'').toLowerCase();if(!subs.help)return;
  var first=null;
  Object.keys(subs.help.panels).forEach(function(id){
   var rec=subs.help.panels[id];
   var hit=!query||rec.panel.textContent.toLowerCase().includes(query);
   rec.button.style.display=hit?'':'none';if(hit&&!first)first=id;
  });
  if(first)subs.help.show(first,false);
 };
 // Cross-links land on the right panel
 var origShow=window.show;
 if(typeof origShow==='function'){
  window.show=function(id){
   var r=origShow(id);
   if(id==='cases'&&subs.cases)subs.cases.show('cases',false);
   if(id==='events'&&subs.events)subs.events.show('search',false);
   if(id==='oslogs'&&subs.oslogs)subs.oslogs.show('timeline',false);
   if(id==='apps'&&subs.apps)subs.apps.show('list',false);
   return r;
  };
 }
 ['appActionOpen','appInvestigate'].forEach(function(name){
  var orig=window[name];if(typeof orig!=='function')return;
  window[name]=function(){
   var r=orig.apply(this,arguments);
   if(subs.apps)subs.apps.show(name==='appInvestigate'?'investigate':'action',false);
   return r;
  };
 });
 var origDockAction=window.dockGoAction;
 if(typeof origDockAction==='function'){
  window.dockGoAction=function(){var r=origDockAction();
   if(subs.overview)subs.overview.show('summary',false);return r};
 }
 var origInvestigate=window.investigateWarning;
 if(typeof origInvestigate==='function'){
  window.investigateWarning=function(){
   var r=origInvestigate.apply(this,arguments);
   if(subs.overview)subs.overview.show('warnings',false);return r;
  };
 }
})();
</script>
"""

DASH_JS = """
<style>
/* ALIGNMENT STANDARD (Rasel 31 Dec 2026): header, top menu, submenu and content share one 16px left gutter; full width, never centred, cards stretch evenly */
html,body{width:100%;max-width:none;margin:0}body{overflow-x:hidden}
header,nav{padding-left:16px;padding-right:16px}
main{width:100%;max-width:none;margin:0;padding-left:16px;padding-right:16px;justify-content:stretch}
.kwsubwrap,#t-settings .setwrap{display:grid;grid-template-columns:220px minmax(0,1fr);gap:14px;width:100%;max-width:none;margin-left:0;margin-right:0;align-items:start;justify-content:stretch}
.kwsubnav,#t-settings .setnav{width:100%;min-width:0;justify-self:stretch}
.kwsubpanel,#t-settings .setpanel{min-width:0;width:100%;justify-self:stretch}
.grid,.cards{align-items:stretch;justify-content:stretch}.grid>.card,.cards>.card{margin-top:0}
@media(max-width:820px){.kwsubwrap,#t-settings .setwrap{grid-template-columns:minmax(0,1fr)}}

.kwsubpanel>.card,#t-settings .setpanel>.card{max-width:none;width:100%}
.kwsubwrap,#t-settings .setwrap{width:100%}
.kwsubpanel .grid,.kwsubpanel .cards,.kwsubpanel .chartgrid,.kwsubpanel .dashgrid{width:100%}
table th{white-space:nowrap}
#t-events td:first-child{white-space:nowrap}
/* Custom Dashboard widgets */
#t-dashboard .dashbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:12px 0}
#t-dashboard .dashbar .sp{flex:1}
.kwdash{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:12px;width:100%;align-items:stretch}
.kwwidget{background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:14px;min-width:0;overflow:hidden;overflow-wrap:anywhere}
.kwwidget h3{margin:0 0 8px;color:#f2c14e;font-size:16px}
.kwwidget .big{font-size:38px;color:#f2c14e;font-weight:700;line-height:1.1}
.kwwidget .wtools{display:none;gap:4px;float:right}
.kwdash.editing .kwwidget{outline:2px dashed #57439a;cursor:grab}
.kwdash.editing .wtools{display:inline-flex}
.kwwidget.dragging{opacity:.45}
.kwwidget.dragover{outline:2px solid #f2c14e}
.wtools button{background:#2d1f57;color:#fff;border:1px solid #57439a;border-radius:7px;padding:2px 8px;cursor:pointer}
.kwwidget ul{margin:6px 0;padding-left:18px}
@media(max-width:900px){.kwwidget{grid-column:span 12 !important}}
</style>
<script>
(function(){
 var esc2=function(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})};
 var CATALOG={
  status:{label:'🚦 Overall status',w:6,h:1},
  action:{label:'⚠ Action Needed',w:3,h:1},
  events:{label:'📥 Events (24h)',w:3,h:1},
  blocked:{label:'🛡 Blocked (24h)',w:3,h:1},
  critical:{label:'🔴 Critical + threats (24h)',w:3,h:1},
  auth:{label:'🔑 Failed logins (24h)',w:3,h:1},
  cases:{label:'🗂 Open cases',w:3,h:1},
  warnings:{label:'⚠ Warnings',w:6,h:2},
  timeline:{label:'📈 Events timeline',w:6,h:2},
  categories:{label:'🏷 Top categories',w:4,h:2},
  devices:{label:'💻 Top devices / sources',w:4,h:2},
  countries:{label:'🌍 Top countries',w:4,h:2},
  ports:{label:'🔌 Top destination ports',w:4,h:2},
  sources:{label:'📡 Where data came from',w:6,h:2},
  e8:{label:'🇦🇺 Essential Eight',w:6,h:2},
  weekly:{label:'📅 Weekly summary (plain English)',w:12,h:1}
 };
 var DEFAULT=['status','action','events','blocked','warnings','timeline','categories','devices','countries','e8'];
 var KEY='kirrawatch-dashboard-layout';
 var layout=null;
 function loadLayout(){
  try{layout=JSON.parse(localStorage.getItem(KEY)||'null')}catch(e){layout=null}
  if(!Array.isArray(layout)||!layout.length)
   layout=DEFAULT.map(function(id){return {id:id,w:CATALOG[id].w,h:CATALOG[id].h}});
  layout=layout.filter(function(x){return CATALOG[x.id]});
 }
 function saveLayout(msg){
  try{localStorage.setItem(KEY,JSON.stringify(layout))}catch(e){}
  var m=document.getElementById('dashSaved');
  if(m)m.textContent=msg||'Layout saved ✓ (this browser)';
 }
 loadLayout();
 // Nav + dock entries, right after Overview
 var nav=document.getElementById('nav');
 if(nav&&!nav.querySelector('[data-t="dashboard"]')){
  var b=document.createElement('button');b.dataset.t='dashboard';b.textContent='📊 Dashboard';
  b.onclick=function(){show('dashboard')};
  var ev=nav.querySelector('[data-t="events"]');
  if(ev)nav.insertBefore(b,ev);else nav.appendChild(b);
 }
 var dockMenu=document.getElementById('dockMenu');
 if(dockMenu&&!dockMenu.querySelector('[data-dock="dashboard"]')){
  var db=document.createElement('button');db.type='button';db.setAttribute('role','menuitem');
  db.dataset.dock='dashboard';db.textContent='📊 Dashboard';
  db.onclick=function(){if(typeof dockGo==='function')dockGo('dashboard');else show('dashboard')};
  var dev=dockMenu.querySelector('[data-dock="events"]');
  if(dev)dockMenu.insertBefore(db,dev);else dockMenu.appendChild(db);
 }
 // Section
 var main=document.querySelector('main');
 var sec=document.createElement('section');sec.className='tab';sec.id='t-dashboard';
 sec.innerHTML='<div class=dashbar><h2 style="margin:0;color:#f2c14e">📊 My Dashboard</h2>'+
  '<span class=muted>Your widgets, your layout. Edit → drag to move, −/+ resize, × remove.</span><span class=sp></span>'+
  '<select id=dashAdd aria-label="Add widget"></select><button class=btn id=dashAddBtn type=button>＋ Add widget</button>'+
  '<button class=btn id=dashEdit type=button>✏ Edit layout</button>'+
  '<button class=btn id=dashSave type=button>💾 Save layout</button>'+
  '<button class=btn id=dashReset type=button>↺ Reset</button>'+
  '<span class=muted id=dashSaved></span></div>'+
  '<div class=kwdash id=kwDash></div>'+
  '<p class=muted>Layout is saved in this browser and restored next visit. Data refreshes from live KirraWatch stats.</p>';
 var ov=document.getElementById('t-overview');
 if(ov&&ov.nextSibling)main.insertBefore(sec,ov.nextSibling);else main.appendChild(sec);
 var grid=sec.querySelector('#kwDash');
 var addSel=sec.querySelector('#dashAdd');
 function refreshAdd(){
  addSel.innerHTML=Object.keys(CATALOG).filter(function(id){
   return !layout.some(function(x){return x.id===id});
  }).map(function(id){return '<option value="'+id+'">'+esc2(CATALOG[id].label)+'</option>'}).join('')
   ||'<option value="">All widgets added</option>';
 }
 var DATA=null,ACTIONN=null;
 function bars(items){
  if(!items||!items.length)return '<p class=muted>No data yet.</p>';
  var mx=Math.max.apply(null,items.map(function(x){return x.c||0}).concat([1]));
  return items.slice(0,8).map(function(x){
   return '<p style="margin:4px 0">'+esc2(x.label||x.k)+' <span class=badge>'+esc2(x.c)+'</span></p>'+
    '<div class=hbar><i style="width:'+Math.round((x.c||0)/mx*100)+'%"></i></div>';
  }).join('');
 }
 function body(id){
  if(!DATA)return '<p class=muted>Loading live data…</p>';
  var s=DATA,sm=s.summary||{};
  switch(id){
   case 'status':return '<p><span class="light '+esc2(sm.status||'amber')+'"></span><b>'+esc2(sm.headline||'')+'</b></p><p>'+esc2(sm.action_text||'')+'</p>';
   case 'action':return '<div class=big>'+esc2(ACTIONN==null?'…':ACTIONN)+'</div><p class=muted>waiting for you</p><button class=btn onclick="dockGoAction()">Open Action Needed</button>';
   case 'events':return '<div class=big>'+esc2(s.events_24h||0)+'</div><p class=muted>'+esc2(s.unique_src||0)+' unique sources</p>';
   case 'blocked':return '<div class=big>'+esc2(s.blocked_24h||0)+'</div><p class=muted>allowed '+esc2(s.allowed_24h||0)+'</p>';
   case 'critical':return '<div class=big>'+esc2(s.critical_24h||0)+'</div><p class=muted>threats '+esc2(s.threats_24h||0)+' · intel hits '+esc2(s.intel_24h||0)+'</p>';
   case 'auth':return '<div class=big>'+esc2(s.auth_fail_24h||0)+'</div><p class=muted>failed login events</p>';
   case 'cases':return '<div class=big>'+esc2(s.open_cases||0)+'</div><p><button class=btn onclick="show(\\'cases\\')">Open Cases</button></p>';
   case 'warnings':return (sm.warnings||[]).length?'<ul>'+sm.warnings.map(function(w){
     return '<li><span class="badge '+esc2(w.level)+'">'+esc2(String(w.level||'').toUpperCase())+'</span> '+esc2(w.title)+'</li>'}).join('')+'</ul>'
     :'<p class=muted>No warnings. Green means nothing needs your action.</p>';
   case 'timeline':{
     var tl=s.timeline||[];if(!tl.length)return '<p class=muted>No timeline data yet.</p>';
     var mx=Math.max.apply(null,tl.map(function(x){return x.c||0}).concat([1]));
     return '<div class=bar>'+tl.map(function(x){
       return '<div title="'+esc2(x.h||x.k||'')+': '+esc2(x.c)+'" style="height:'+Math.max(3,Math.round((x.c||0)/mx*100))+'%"></div>'}).join('')+'</div>';
    }
   case 'categories':return bars(s.categories);
   case 'devices':return bars(s.top_src);
   case 'countries':return bars(s.top_countries);
   case 'ports':return bars(s.top_dst_ports);
   case 'sources':return (sm.sources||[]).length?'<ul>'+sm.sources.map(function(x){
     return '<li>'+esc2(x.label)+' — <b>'+esc2(x.c)+'</b> events, '+esc2(x.blocked||0)+' blocked</li>'}).join('')+'</ul>'
     :'<p class=muted>No sources yet.</p>';
   case 'e8':{var e=sm.essential_eight||{};var partly=(e.controls||[]).filter(function(c){return c.status==='partly'}).length;
     return '<div class=big>'+partly+'/8</div><p>'+esc2(e.overall||'controls with some evidence')+'</p>';}
   case 'weekly':return '<p>'+esc2(((sm.soc||{}).weekly||{}).plain||'Weekly summary will appear once logs arrive.')+'</p>';
  }
  return '';
 }
 function renderDash(){
  grid.innerHTML='';
  layout.forEach(function(item,idx){
   var w=document.createElement('div');w.className='kwwidget';w.dataset.id=item.id;w.dataset.idx=idx;
   w.style.gridColumn='span '+item.w;w.style.gridRow='span '+item.h;
   w.style.minHeight=(item.h*150)+'px';
   w.innerHTML='<span class=wtools>'+
    '<button type=button data-act=narrow title="Narrower">−</button>'+
    '<button type=button data-act=wider title="Wider">＋</button>'+
    '<button type=button data-act=taller title="Taller / shorter">↕</button>'+
    '<button type=button data-act=remove title="Remove widget">×</button></span>'+
    '<h3>'+esc2(CATALOG[item.id].label)+'</h3><div class=wbody>'+body(item.id)+'</div>';
   w.querySelectorAll('.wtools button').forEach(function(btn){
    btn.onclick=function(){
     var widths=[3,4,6,8,12],i=widths.indexOf(item.w);
     if(btn.dataset.act==='wider')item.w=widths[Math.min(widths.length-1,i+1)];
     if(btn.dataset.act==='narrow')item.w=widths[Math.max(0,i-1)];
     if(btn.dataset.act==='taller')item.h=item.h>=3?1:item.h+1;
     if(btn.dataset.act==='remove')layout=layout.filter(function(x){return x!==item});
     saveLayout();refreshAdd();renderDash();
    };
   });
   w.draggable=grid.classList.contains('editing');
   w.addEventListener('dragstart',function(e){
    w.classList.add('dragging');e.dataTransfer.setData('text/plain',String(idx));
    e.dataTransfer.effectAllowed='move';
   });
   w.addEventListener('dragend',function(){w.classList.remove('dragging')});
   w.addEventListener('dragover',function(e){
    if(!grid.classList.contains('editing'))return;
    e.preventDefault();w.classList.add('dragover');
   });
   w.addEventListener('dragleave',function(){w.classList.remove('dragover')});
   w.addEventListener('drop',function(e){
    e.preventDefault();w.classList.remove('dragover');
    var from=parseInt(e.dataTransfer.getData('text/plain'),10);
    if(isNaN(from)||from===idx)return;
    var moved=layout.splice(from,1)[0];layout.splice(idx,0,moved);
    saveLayout();renderDash();
   });
   grid.appendChild(w);
  });
 }
 function loadDash(){
  fetch('/api/stats').then(function(r){return r.json()}).then(function(d){
   DATA=d;renderDash();
  }).catch(function(){});
  fetch('/api/action-needed').then(function(r){return r.json()}).then(function(d){
   ACTIONN=d.count||0;renderDash();
  }).catch(function(){});
 }
 sec.querySelector('#dashEdit').onclick=function(){
  var on=grid.classList.toggle('editing');
  this.textContent=on?'✓ Done editing':'✏ Edit layout';
  renderDash();
 };
 sec.querySelector('#dashSave').onclick=function(){saveLayout('Layout saved ✓ (this browser)')};
 sec.querySelector('#dashReset').onclick=function(){
  layout=DEFAULT.map(function(id){return {id:id,w:CATALOG[id].w,h:CATALOG[id].h}});
  saveLayout('Layout reset ✓');refreshAdd();renderDash();
 };
 sec.querySelector('#dashAddBtn').onclick=function(){
  var id=addSel.value;if(!id||!CATALOG[id])return;
  layout.push({id:id,w:CATALOG[id].w,h:CATALOG[id].h});
  saveLayout();refreshAdd();renderDash();
 };
 refreshAdd();renderDash();
 var origShow=window.show;
 if(typeof origShow==='function'){
  window.show=function(id){
   var r=origShow(id);
   if(id==='dashboard')loadDash();
   return r;
  };
 }
 setInterval(function(){if(sec.classList.contains('on'))loadDash()},30000);
 window.kirraDashboard={load:loadDash,render:renderDash,catalog:CATALOG};
})();
</script>
"""


# Rescan machine (Apps + OS Logs) + agent interval display. Request is
# queued server-side; agent picks it up on next heartbeat check-in and
# sends fresh apps inventory / OS logs, then marks the command done.
RESCAN_JS = """
<script>
(function(){
 if(window.kirraRescan)return;
 function esc3(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
 var agents=[];
 function intervalText(device){
  var a=agents.find(function(x){return x.device.toLowerCase()===String(device||'').toLowerCase()});
  if(a)return 'Agent checks in every '+a.interval_minutes+' min · last seen '+a.last_seen+
   (a.version?' · agent '+a.version:'');
  if(agents.length===1)return 'Agent checks in every '+agents[0].interval_minutes+
   ' min ('+agents[0].device+') · last seen '+agents[0].last_seen;
  return 'Agent check-in interval shows here once a machine reports (default every 5 min).';
 }
 function refreshStatus(){
  return fetch('/api/agent-status').then(function(r){return r.json()}).then(function(d){
   agents=d.agents||[];
   document.querySelectorAll('.kwAgentInterval').forEach(function(el){
    var inp=document.getElementById(el.dataset.input);
    el.textContent=intervalText(inp?inp.value:'');
   });
  }).catch(function(){});
 }
 window.kirraRescan=async function(kind,inputId){
  var inp=document.getElementById(inputId);
  var device=inp?inp.value.trim():'';
  if(!device&&agents.length===1)device=agents[0].device;
  if(!device){
   device=await kwPrompt('Which machine should rescan? Type its device name exactly as shown in the list.',
    agents.map(function(a){return a.device}).join(', '),'Rescan machine');
   if(!device)return; device=device.split(',')[0].trim();
  }
  var what=kind==='apps'?'installed-apps inventory':kind==='oslogs'?'OS logs':'apps inventory + OS logs';
  if(!await kwConfirm('Rescan '+device+' now? Fresh '+what+' will be requested. '+
    intervalText(device)+'. The agent picks the request up on its next check-in.',
    {title:'Rescan machine',okLabel:'Rescan machine'}))return;
  if(typeof kwActionStart==='function'){
   kwActionStart('Rescan machine — '+device,'Sending rescan request…');
   kwActionProgress(35,'Queueing request for the agent…');
  }
  try{
   var d=await post('/api/agent/rescan',{device:device,kind:kind});
   if(typeof kwActionDone==='function')kwActionDone(!!d.ok,d.message||d.error||'',
    [{label:'Agent Actions',fn:function(){show('agent-actions')}},
     {label:'Refresh list',fn:function(){
       if(kind!=='oslogs'&&typeof loadApps==='function')loadApps();
       if(kind!=='apps'&&typeof loadOsLogs==='function')loadOsLogs();}}]);
   refreshStatus();
  }catch(e){
   if(typeof kwActionDone==='function')kwActionDone(false,'Rescan request failed: '+(e.message||e),[]);
  }
 };
 function addBar(cardSel,kind,inputId,label){
  var card=document.querySelector(cardSel);if(!card||card.querySelector('.kwRescanBar'))return;
  var bar=document.createElement('p');bar.className='kwRescanBar';
  bar.innerHTML='<button type=button class=btn>🔄 Rescan machine</button> '+
   '<span class="muted kwAgentInterval" data-input="'+inputId+'"></span>';
  bar.querySelector('button').onclick=function(){window.kirraRescan(kind,inputId)};
  bar.title=label;
  var h=card.querySelector('h3');
  if(h&&h.nextSibling)card.insertBefore(bar,h.nextSibling);else card.insertBefore(bar,card.firstChild);
 }
 addBar('#t-apps .card','apps','appsDevice','Request fresh installed-apps inventory from the agent');
 addBar('#t-oslogs .card','oslogs','osDevice','Request fresh OS logs from the agent');
 refreshStatus();setInterval(refreshStatus,60000);
})();
</script>
"""

RESPONSIVE_JS = """
<style>
/* Responsive screen adaptation — every portal window adapts to screen size.
   Wide: content stretches, charts grow, no dead gaps. Narrow: panels stack,
   submenus scroll sideways, tables scroll instead of compressing. */
html,body{max-width:100%;overflow-x:hidden}
main{width:100%;max-width:none;padding-left:clamp(10px,1.6vw,34px);padding-right:clamp(10px,1.6vw,34px)}
img,svg,canvas,video{max-width:100%;height:auto}
input,select,textarea{max-width:100%;min-width:0}
.card,.summary,.srccard,.kwwidget{min-width:0}
.grid,.cards,.chartgrid,.dashgrid,.srcgrid,.repgrid,.repkpis{align-items:stretch}
.grid>*,.cards>*,.chartgrid>*,.repgrid>*{min-width:0}
.grid>.card,.chartgrid>.card{height:100%}
/* Charts fill their window: donut scales with screen, legend takes the rest */
.chartrow{display:flex;gap:clamp(12px,2vw,28px);align-items:center;flex-wrap:wrap;width:100%}
.donut{width:clamp(120px,16vw,210px);height:clamp(120px,16vw,210px);flex:0 0 auto}
.donut span{width:62%;height:62%}
.donut.sm{width:clamp(110px,14vw,190px);height:clamp(110px,14vw,190px)}
.donut.sm span{width:62%;height:62%}
.legend{flex:1 1 180px;min-width:min(180px,100%)}
.hbar,.e8bar{width:100%}
/* Report / Network health / Essential Eight: donut column sized to content,
   bars column takes all remaining width — no empty gap in the middle */
#report-e8 .repgrid{grid-template-columns:minmax(280px,440px) minmax(0,1fr)}
#report-visual .repgrid{grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr))}
#report-network .chartrow .legend{flex:1 1 240px}
@media(min-width:1600px){#report-visual .repgrid{grid-template-columns:repeat(4,minmax(0,1fr))}
 #report-e8 .repgrid{grid-template-columns:minmax(320px,520px) minmax(0,1fr)}}
@media(max-width:900px){#report-e8 .repgrid{grid-template-columns:1fr}}
/* Submenus scale with screen, then become a sideways strip */
.kwsubwrap{grid-template-columns:clamp(190px,16vw,260px) minmax(0,1fr)}
#t-settings .setwrap{grid-template-columns:clamp(180px,15vw,240px) minmax(0,1fr)}
.kwsubpanel,.kwsubpanelarea,#t-settings .setpanel{min-width:0;width:100%}
@media(max-width:1100px){.kwsubwrap{grid-template-columns:190px minmax(0,1fr)}
 #t-settings .setwrap{grid-template-columns:180px minmax(0,1fr)}}
@media(max-width:820px){.kwsubwrap,#t-settings .setwrap{grid-template-columns:1fr}
 .kwsubnav,#t-settings .setnav{flex-direction:row;overflow-x:auto;overflow-y:hidden;position:static;max-height:none;scroll-snap-type:x proximity}
 .kwsubnav button,#t-settings .setnav button{flex:0 0 auto;white-space:nowrap;scroll-snap-align:start}}
/* Top nav scrolls sideways instead of wrapping into a tall block */
@media(max-width:1400px){nav{flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:thin}
 nav button{flex:0 0 auto}}
/* Tables: scroll inside their window, never compress columns or overflow page */
.tablewrap{width:100%;max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}
.tablewrap>table{min-width:min(720px,100%)}
#events,.evtable{min-width:1420px}
td,th{overflow-wrap:break-word}
/* Floating windows / dock / modal fit any screen */
.dockmenu{max-width:calc(100vw - 28px)}
.modal{max-width:min(640px,calc(100vw - 32px));max-height:calc(100dvh - 32px);overflow:auto}
[class*="kwaction"],[class*="kcwin"]{max-width:calc(100vw - 24px);max-height:calc(100dvh - 24px)}
@media(max-width:640px){main{padding:10px}h1{font-size:21px}header{flex-wrap:wrap}
 .donut,.donut.sm{width:110px;height:110px}.card{padding:12px}
 .repkpis{grid-template-columns:repeat(auto-fit,minmax(min(100%,120px),1fr))}}
</style>
<script>
(function(){
 // Wrap every table in a scroll window (incl. tables added later) so no
 // window ever squeezes columns or pushes the page sideways.
 function wrapTables(root){
  (root||document).querySelectorAll('table').forEach(function(t){
   if(t.parentNode&&t.parentNode.classList&&t.parentNode.classList.contains('tablewrap'))return;
   if(!t.parentNode)return;
   var w=document.createElement('div');w.className='tablewrap';
   t.parentNode.insertBefore(w,t);w.appendChild(t);
  });
 }
 wrapTables(document);
 new MutationObserver(function(ms){
  ms.forEach(function(m){m.addedNodes.forEach(function(n){
   if(n.nodeType===1)wrapTables(n.parentNode||document);});});
 }).observe(document.body,{childList:true,subtree:true});
 window.kirraWrapTables=wrapTables;
})();
</script>
"""


THEME_JS = """
<style>
/* Theme picker — Kirra standard for all repos/portals: Purple (default),
   White, Kirra (clean light, purple accent), Midnight,
   Ocean. Choice saved in this browser (localStorage kirrawatch-theme) and
   applied before first paint, so it survives reloads/logins on this device. */
#themePick{margin-left:6px}
html[data-theme=white]{--bg:#f4f5f7;--panel:#ffffff;--panel2:#eef0f4;--header:#ffffff;--text:#1c1e26;--muted:#5b6070;--border:#d7dae2;--accent:#6d28d9;--accent2:#6d28d9;--onaccent:#ffffff;--input:#ffffff;color-scheme:light}
html[data-theme=simple]{--bg:#fafafa;--panel:#ffffff;--panel2:#f3f0ff;--header:#ffffff;--text:#171717;--muted:#666666;--border:#e5e5e5;--accent:#7c3aed;--accent2:#7c3aed;--onaccent:#ffffff;--input:#ffffff;color-scheme:light}
html[data-theme=midnight]{--bg:#0b0e14;--panel:#141a24;--panel2:#1b2432;--header:#10151f;--text:#e6edf3;--muted:#93a1b3;--border:#2a3547;--accent:#f2c14e;--accent2:#7dd3fc;--onaccent:#141a24;--input:#0b0e14;color-scheme:dark}
html[data-theme=ocean]{--bg:#06202b;--panel:#0a2e3d;--panel2:#0e3a4d;--header:#082635;--text:#e6f6fb;--muted:#9fc6d4;--border:#17506a;--accent:#2dd4bf;--accent2:#5eead4;--onaccent:#04202b;--input:#06202b;color-scheme:dark}
html[data-theme] body{background:var(--bg)!important;color:var(--text)!important}
html[data-theme] header{background:var(--header)!important;border-bottom-color:var(--accent)!important;color:var(--text)}
html[data-theme] header a{color:var(--accent2)!important}
html[data-theme] h1,html[data-theme] .card b,html[data-theme] .repkpi b{color:var(--accent2)!important}
html[data-theme] h2,html[data-theme] h3,html[data-theme] h4{color:var(--text)!important}
html[data-theme] .sub,html[data-theme] .muted,html[data-theme] small{color:var(--muted)!important}
html[data-theme] a{color:var(--accent2)}
html[data-theme] nav button,html[data-theme] .btn,html[data-theme] .dockbtn,html[data-theme] .dockmenu button{background:var(--panel2)!important;color:var(--text)!important;border-color:var(--border)!important}
html[data-theme] nav button.on,html[data-theme] .kwsubnav button.on,html[data-theme] #t-settings .setnav button.on,html[data-theme] .dockmenu button.on{background:var(--accent)!important;color:var(--onaccent)!important}
html[data-theme] .card,html[data-theme] .repkpi,html[data-theme] .srccard,html[data-theme] .summary,html[data-theme] .finding,html[data-theme] .pendingitem,html[data-theme] .kwwidget{background:var(--panel)!important;border-color:var(--border)!important;color:var(--text)}
html[data-theme] input,html[data-theme] select,html[data-theme] textarea{background:var(--input)!important;color:var(--text)!important;border-color:var(--border)!important}
html[data-theme] td,html[data-theme] th{border-bottom-color:var(--border)!important;color:var(--text)}
html[data-theme] .kwsubnav,html[data-theme] #t-settings .setnav,html[data-theme] .dock,html[data-theme] .dockmenu{background:var(--panel)!important;border-color:var(--border)!important;color:var(--text)}
html[data-theme] .kwsubnav button,html[data-theme] #t-settings .setnav button{color:var(--text)!important}
html[data-theme] .modal,html[data-theme] #kwActionWin{background:var(--panel)!important;color:var(--text)!important;border-color:var(--accent)!important}
html[data-theme] #kwActionWin .kwhead{background:var(--panel2)!important}
html[data-theme] #kwActionWin .kwtitle{color:var(--accent2)!important}
html[data-theme] .pill,html[data-theme] .badge{background:var(--panel2);color:var(--text);border:1px solid var(--border)}
html[data-theme] .alert{color:var(--text)}
html[data-theme] code,html[data-theme] pre{background:var(--panel2);color:var(--text)}
html[data-theme=simple] .card,html[data-theme=simple] .modal,html[data-theme=simple] #kwActionWin{border-radius:8px!important;box-shadow:none!important}
html[data-theme=simple] header{border-bottom-width:1px!important}
</style>
<script>
(function(){
 var THEMES=[['purple','\U0001F7E3 Purple (default)'],['white','\u26AA White'],['simple','\u25FB Kirra'],['midnight','\U0001F319 Midnight'],['ocean','\U0001F30A Ocean']];
 function valid(t){return THEMES.some(function(x){return x[0]===t})}
 function apply(t){
  if(!valid(t))t='purple';
  if(t==='purple')document.documentElement.removeAttribute('data-theme');
  else document.documentElement.dataset.theme=t;
  var p=document.getElementById('themePick');if(p)p.value=t;
  return t;
 }
 window.kirraSetTheme=function(t){
  t=apply(t);
  try{localStorage.setItem('kirrawatch-theme',t)}catch(e){}
 };
 var header=document.querySelector('header');
 if(header&&!document.getElementById('themePick')){
  var label=document.createElement('label');
  label.style.cssText='margin-left:12px;font-size:13px;white-space:nowrap';
  label.textContent='Theme';
  var sel=document.createElement('select');
  sel.id='themePick';sel.setAttribute('aria-label','Theme');
  THEMES.forEach(function(x){
   var o=document.createElement('option');o.value=x[0];o.textContent=x[1];sel.appendChild(o);
  });
  sel.onchange=function(){window.kirraSetTheme(sel.value)};
  label.appendChild(sel);
  (header.lastElementChild||header).appendChild(label);
 }
 var saved='purple';
 try{saved=localStorage.getItem('kirrawatch-theme')||'purple'}catch(e){}
 apply(saved);
})();
</script>
"""


def render_page(store,cfg=None):
    """Server-render initial stats into the page: summary/cards show on first
    paint even before (or if) the /api/stats fetch completes."""
    try:
        init=json.dumps(cached_stats(store,cfg)).replace("</","<\\/")
    except Exception:
        init="{}"
    page = PAGE.replace("__INITIAL_STATS__",init).replace("__HELP_CARDS__",help_html()).replace("__APP_VERSION__",APP_VERSION)
    page = page.replace('<meta name=viewport content="width=device-width,initial-scale=1">',
        '<meta name=viewport content="width=device-width,initial-scale=1">'
        "<script>try{var _t=localStorage.getItem('kirrawatch-theme');"
        "if(_t&&_t!='purple')document.documentElement.dataset.theme=_t}catch(e){}</script>", 1)
    page = page.replace("<div class=card><h3>Security — HTTPS", NOTIFY_HTML + "<div class=card><h3>Security — HTTPS", 1)
    return page.replace("</body></html>", CONFIRM_JS + NOTIFY_JS + OS_HTML_JS + ACTION_WIN_JS + FEATURE_HTML_JS + FILTER_JS + SETTINGS_JS + SUBMENU_JS + DASH_JS + RESCAN_JS + RESPONSIVE_JS + THEME_JS + LOGIN_SOP_JS + "</body></html>", 1)

def hash_password(pw,salt=None):
    salt=salt or secrets.token_hex(16)
    h=hashlib.pbkdf2_hmac("sha256",pw.encode(),bytes.fromhex(salt),200000).hex()
    return f"pbkdf2${salt}${h}"
def check_password(pw,stored):
    try:
        _,salt,h=stored.split("$"); return hmac.compare_digest(hash_password(pw,salt).split("$")[2],h)
    except Exception: return False
SESSIONS = {}
LOGIN_FAILS = {}
def _hash_pw(pw, salt=None):
    salt=salt or secrets.token_hex(16)
    return {"salt":salt,"hash":hashlib.pbkdf2_hmac(
        "sha256",pw.encode(),bytes.fromhex(salt),200_000).hex()}
def _check_pw(pw, rec):
    try: return hmac.compare_digest(_hash_pw(pw,rec["salt"])["hash"],rec["hash"])
    except Exception: return False
def username_key(username):
    """Kirra standard: a username is an identifier, not a secret, so it is
    matched case-insensitively (Rasel = rasel = RASEL) with spaces trimmed.
    Passwords are never normalised - they stay fully case-sensitive.
    The stored/display username is preserved and used for session/audit."""
    return str(username or "").strip().casefold()
def usernames_match(a, b):
    ka, kb = username_key(a), username_key(b)
    return bool(ka) and ka == kb
def canonical_username(cfg, typed):
    """Return the stored username when `typed` matches it in any case."""
    rec=(cfg or {}).get("admin") or {}
    if usernames_match(typed, rec.get("username")):
        return rec.get("username")
    return str(typed or "").strip()
def setup_state(cfg):
    has_admin=bool((cfg.get("admin") or {}).get("hash"))
    return {"needs_setup": not has_admin and not cfg.get("setup_done"),
            "has_admin": has_admin}
def create_own_admin(cfg, cfg_path, username, password, confirm):
    username=(username or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,32}",username):
        return {"ok":False,"error":"Username: 2-32 letters, numbers, . _ or -"}
    if len(password or "")<8:
        return {"ok":False,"error":"Password must be at least 8 characters."}
    if password!=confirm:
        return {"ok":False,"error":"Passwords do not match — type the same password twice."}
    existing=(cfg.get("admin") or {}).get("username")
    if existing and usernames_match(username, existing):
        return {"ok":False,"error":"That username is already taken (usernames are not case-sensitive)."}
    cfg["admin"]={"username":username, **_hash_pw(password)}
    cfg["setup_done"]=True
    if cfg_path: save_config(cfg, cfg_path)
    return {"ok":True,"username":username}
def auth_page(title, err="", setup=False, cfg=None):
    cfg=cfg or {}; sso=cfg.get("kirranas_sso") or {}; tls=cfg.get("tls") or {}
    form=('<form method=POST action=/setup><input name=username placeholder=Username required>'
          '<input name=password type=password placeholder="Password (8+ characters)" required>'
          '<input name=confirm type=password placeholder="Repeat password" required>'
          '<button>Create admin &amp; open KirraWatch</button></form>'
          '<form method=POST action=/setup/skip><button style="background:#4a3a7a;color:#fff">'
          'Continue without login (trusted LAN only)</button></form>'
          '<p class=muted>Behind KirraNAS? Its landing-page login (with its 2FA/passkey) '
          'can sign you in here by SSO; an own account adds a second lock for direct access.</p>'
          if setup else
          '<form method=POST action=/login><input name=username placeholder=Username required autocomplete=username>'
          '<input name=password type=password placeholder=Password required autocomplete=current-password>'
          '<input name=totp inputmode=numeric autocomplete=one-time-code placeholder="2FA code (if enabled)">'
          '<button>Login</button></form>'
          '<p class=muted>Username is not case-sensitive (Rasel = rasel). Password is case-sensitive.</p>'
          '<button id=pk style="background:#4a3a7a;color:#fff">Login with passkey</button>'
          + (f'<a href="{html.escape(str(sso.get("login_url") or "#"))}"><button type=button>Login via KirraNAS</button></a>' if sso.get("enabled") and sso.get("login_url") else '')
          + '<p class=muted>Passkeys need the KirraWatch hostname over HTTPS (not an IP address). '
            'First time: <a style="color:#f2c14e" href=/kirrawatch-ca.crt>download KirraWatch CA certificate</a> and trust it, '
            f'then open https://{html.escape(str(tls.get("hostname") or "kirrawatch.local"))}:{int(tls.get("https_port") or 9443)}/</p>'
          '<p id=pkmsg class=err></p><script>'
          'const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"");'
          'const ub64=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));'
          'document.getElementById("pk").onclick=async()=>{try{'
          'const o=await(await fetch("/api/security/passkey/login/options",{method:"POST",headers:{"X-KirraWatch":"1","Content-Type":"application/json"},body:"{}"})).json();'
          'if(o.error)throw new Error(o.error);'
          'const cred=await navigator.credentials.get({publicKey:{challenge:ub64(o.challenge),rpId:o.rpId,timeout:120000,userVerification:"preferred",allowCredentials:o.allowCredentials.map(id=>({type:"public-key",id:ub64(id)}))}});'
          'const r=await fetch("/api/security/passkey/login/verify",{method:"POST",headers:{"X-KirraWatch":"1","Content-Type":"application/json"},body:JSON.stringify({id:b64u(cred.rawId),response:{clientDataJSON:b64u(cred.response.clientDataJSON),authenticatorData:b64u(cred.response.authenticatorData),signature:b64u(cred.response.signature)}})});'
          'const d=await r.json();if(!r.ok)throw new Error(d.error||"passkey failed");location.href="/";'
          '}catch(e){document.getElementById("pkmsg").textContent=e.message}};'
          '</script>')
    return ('<!doctype html><html><head><meta charset=utf-8>'
      '<meta name=viewport content="width=device-width,initial-scale=1">'
      f'<title>{title}</title><link rel=icon href=/icon.webp><style>body{{font-family:system-ui;background:#17102b;'
      'color:#fff;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}'
      '.card{background:#241a45;padding:28px;border-radius:16px;max-width:440px;width:100%}'
      'input,button{display:block;margin:10px 0;padding:11px;width:100%;border-radius:8px;box-sizing:border-box}'
      'button{background:#e8b64c;border:0;font-weight:700;cursor:pointer}'
      '.muted{color:#cbbcff;font-size:13px}.err{color:#ff9d9d}</style></head>'
      f'<body><div class=card><div style="display:flex;gap:12px;align-items:center"><img src=/icon.webp alt="KirraWatch logo" style="width:56px;height:56px;border-radius:12px"><img src=/kirrasync-logo.png alt="KirraSync AU logo" style="width:56px;height:56px;border-radius:12px"></div><h1>KirraWatch</h1><p class=muted>by KirraSyncAU — Syncing Technology for You</p><p>{title}</p>'
      f'<p class=err>{html.escape(err)}</p>{form}</div>' + LOGIN_SOP_JS + '</body></html>')
def _token_ok(cfg, headers, kind):
    """Shared-secret check for machine receivers. If no token is configured
    yet, accept on the trusted LAN and warn in the response (set one in GUI)."""
    if kind=="universal":
        want=(cfg.get("ingestion",{}) or {}).get("api_token","") or (cfg.get("agent",{}) or {}).get("token","")
    else:
        want=((cfg.get("wazuh",{}) or {}).get("webhook_token","") if kind=="wazuh"
              else (cfg.get("agent",{}) or {}).get("token",""))
    if not want: return True, "no token set yet — set one in Integrations (LAN only until then)"
    got=headers.get("X-KirraWatch-Token","") or headers.get("Authorization","").removeprefix("Bearer ").strip()
    return hmac.compare_digest(str(got),str(want)), ""
def ingest_payload_detailed(store, body_bytes, expect="", sender_ip="", filename=""):
    """Universal API/webhook/file import. JSON object/list, NDJSON, CSV with
    or without header, XML, CEF/LEEF/key=value/syslog/plain lines.
    Unknown lines are stored raw + searchable, never dropped.
    Returns {received, formats:{...}, categories:{...}}."""
    text=body_bytes.decode(errors="replace").strip()
    result={"received":0,"formats":{},"categories":{}}
    if not text: return result
    def add(ev):
        if ev:
            store.add(ev); result["received"]+=1
            result["formats"][ev.get("format","log")]=result["formats"].get(ev.get("format","log"),0)+1
            result["categories"][ev.get("category","network")]=result["categories"].get(ev.get("category","network"),0)+1
    items=None
    try:
        data=json.loads(text)
        if isinstance(data,dict) and isinstance(data.get("alerts"),list): items=data["alerts"]
        elif isinstance(data,dict) and isinstance(data.get("events"),list) and not data.get("kirrawatch_agent"): items=data["events"]
        elif isinstance(data,list): items=data
        else: items=[data]
    except Exception:
        items=None
    if items is not None:
        for it in items:
            if isinstance(it,dict) and it.get("kirrawatch_agent"):
                if isinstance(it.get("installed_apps"),list) and it["installed_apps"]:
                    result["apps"]=ingest_apps(store,it["installed_apps"],
                        it.get("hostname",""),(it.get("inventory") or {}).get("os",""))["stored"]
                add(parse_line(json.dumps(it),sender_ip=sender_ip))
                for sub in it.get("events",[]) or []:
                    if isinstance(sub,dict):
                        sub.setdefault("kirrawatch_agent",1); sub.setdefault("hostname",it.get("hostname",""))
                        sub.setdefault("ip",it.get("ip",""))
                        add(parse_line(json.dumps(sub),sender_ip=sender_ip))
                continue
            line=it if isinstance(it,str) else json.dumps(it)
            add(parse_line(line,sender_ip=sender_ip))
    elif text.lstrip().startswith("<"):
        # XML: one document, or repeated <event> children under a root.
        try:
            import xml.etree.ElementTree as ET
            root=ET.fromstring(text[text.find("<"):])
            children=[c for c in root if len(c) or c.attrib]
            if children and str(root.tag).split("}")[-1].lower() in ("events","logs","records","root"):
                for c in children: add(parse_line(ET.tostring(c,encoding="unicode"),sender_ip=sender_ip))
            else: add(parse_line(text,sender_ip=sender_ip))
        except Exception:
            for line in text.splitlines():
                if line.strip(): add(parse_line(line,sender_ip=sender_ip))
    else:
        lines=[ln for ln in text.splitlines() if ln.strip()]
        header=None
        if lines and "," in lines[0]:
            first=[h.strip().lower().replace(" ","_") for h in next(csv.reader(io.StringIO(lines[0])))]
            known={"src_ip","dst_ip","source_ip","destination_ip","action","message","category","user","username","device","hostname","dst_port","severity","timestamp","time"}
            if len(set(first)&known)>=2: header=first; lines=lines[1:]
        if header:
            for row in csv.reader(io.StringIO("\n".join(lines))):
                if not any(x.strip() for x in row): continue
                fields={header[i]:row[i] for i in range(min(len(header),len(row)))}
                raw=",".join(row)
                add(enrich(_event_from_fields(fields,raw,"CSV (header)",source="Universal log receiver (CSV file)")))
        else:
            for line in lines:
                try:
                    obj=json.loads(line); add(parse_line(json.dumps(obj),sender_ip=sender_ip))
                except Exception:
                    add(parse_line(line,sender_ip=sender_ip))
    if result["received"]: _STATS_CACHE.update(at=0.0,data=None)
    return result
def ingest_payload(store, body_bytes, expect=""):
    return ingest_payload_detailed(store,body_bytes,expect)["received"]


# ---------------------------------------------------------------- security: TOTP, passkeys, TLS CA, KirraNAS SSO
def _b64u(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")
def _b64ud(x):
    x=str(x or ""); return base64.urlsafe_b64decode(x+"="*(-len(x)%4))
def totp_code(secret, at=None, digits=6):
    try: key=base64.b32decode(re.sub(r"[^A-Z2-7]","",str(secret).upper()))
    except Exception: return ""
    counter=int((at if at is not None else time.time())//30)
    mac=hmac.new(key,struct.pack(">Q",counter),hashlib.sha1).digest()
    o=mac[-1]&15; val=struct.unpack(">I",mac[o:o+4])[0]&0x7fffffff
    return str(val%(10**digits)).zfill(digits)
def verify_totp(secret, code, at=None):
    code=re.sub(r"\D","",str(code or ""))
    if len(code)!=6: return False
    t=at if at is not None else time.time()
    return any(hmac.compare_digest(code,totp_code(secret,t+d*30)) for d in (-1,0,1))
def _recovery_hash(code): return hashlib.sha256(re.sub(r"[^A-Z0-9]","",str(code).upper()).encode()).hexdigest()
def check_second_factor(rec, code):
    if not rec.get("totp_enabled"): return True, False
    if verify_totp(rec.get("totp_secret",""),code): return True, False
    h=_recovery_hash(code or "")
    if h in (rec.get("recovery_code_hashes") or []):
        rec["recovery_code_hashes"].remove(h); return True, True
    return False, False
def _cbor(data, i=0):
    b=data[i]; i+=1; major,info=b>>5,b&31
    if info<24: n=info
    elif info==24: n=data[i]; i+=1
    elif info==25: n=struct.unpack(">H",data[i:i+2])[0]; i+=2
    elif info==26: n=struct.unpack(">I",data[i:i+4])[0]; i+=4
    elif info==27: n=struct.unpack(">Q",data[i:i+8])[0]; i+=8
    else: raise ValueError("cbor")
    if major==0: return n,i
    if major==1: return -1-n,i
    if major==2: return data[i:i+n],i+n
    if major==3: return data[i:i+n].decode(),i+n
    if major==4:
        out=[]
        for _ in range(n): v,i=_cbor(data,i); out.append(v)
        return out,i
    if major==5:
        out={}
        for _ in range(n):
            k,i=_cbor(data,i); v,i=_cbor(data,i); out[k]=v
        return out,i
    if major==7: return {20:False,21:True,22:None}.get(info,info),i
    raise ValueError("cbor major")
_P=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_A=_P-3; _B=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_Gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
_Gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
_N=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
def _padd(P,Q):
    if P is None: return Q
    if Q is None: return P
    x1,y1=P; x2,y2=Q
    if x1==x2 and (y1+y2)%_P==0: return None
    lam=((3*x1*x1+_A)*pow(2*y1,_P-2,_P) if P==Q else (y2-y1)*pow(x2-x1,_P-2,_P))%_P
    x3=(lam*lam-x1-x2)%_P; return x3,(lam*(x1-x3)-y1)%_P
def _pmul(k,P):
    R=None
    while k:
        if k&1: R=_padd(R,P)
        P=_padd(P,P); k>>=1
    return R
def es256_verify(x,y,msg,sig_der):
    try:
        assert sig_der[0]==0x30; i=2
        if sig_der[1]&0x80: i=2+(sig_der[1]&0x7f)
        assert sig_der[i]==2; rl=sig_der[i+1]; r=int.from_bytes(sig_der[i+2:i+2+rl],"big"); i+=2+rl
        assert sig_der[i]==2; sl=sig_der[i+1]; s=int.from_bytes(sig_der[i+2:i+2+sl],"big")
        if not (1<=r<_N and 1<=s<_N): return False
        if (y*y-(x*x*x+_A*x+_B))%_P: return False
        z=int.from_bytes(hashlib.sha256(msg).digest(),"big"); w=pow(s,_N-2,_N)
        Pt=_padd(_pmul(z*w%_N,(_Gx,_Gy)),_pmul(r*w%_N,(x,y)))
        return Pt is not None and Pt[0]%_N==r
    except Exception: return False
WEBAUTHN_CHALLENGES={}
def _challenge(purpose, username=""):
    c=_b64u(secrets.token_bytes(32))
    WEBAUTHN_CHALLENGES[c]={"purpose":purpose,"username":username,"exp":time.time()+300}
    return c
def _take_challenge(c,purpose):
    rec=WEBAUTHN_CHALLENGES.pop(str(c or ""),None)
    return bool(rec and rec["purpose"]==purpose and rec["exp"]>time.time())
def _rp_id(cfg, host):
    host=(host or "").split(":")[0].strip().lower()
    try: ipaddress.ip_address(host); return ""
    except Exception: pass
    return host if re.fullmatch(r"[a-z0-9.-]+",host or "") else ""
def _passkey_host_msg(cfg):
    tls=cfg.get("tls") or {}
    return ("Passkeys need a hostname over HTTPS, not an IP. Trust the KirraWatch CA, add "
      f"{tls.get('hostname') or 'kirrawatch.local'} in your router/DNS/hosts pointing to this server, open "
      f"https://{tls.get('hostname') or 'kirrawatch.local'}:{int(tls.get('https_port') or 9443)}/ then try again.")
def _client_data(raw, typ, cfg, host, scheme, purpose=None):
    cd=json.loads(raw.decode())
    if cd.get("type")!=typ: raise ValueError("clientData type")
    if not _take_challenge(cd.get("challenge"), purpose or ("register" if typ.endswith(".create") else "login")):
        raise ValueError("challenge expired - try again")
    origin=str(cd.get("origin",""))
    if urlparse(origin).hostname!=(host or "").split(":")[0].lower(): raise ValueError("origin host mismatch")
    if scheme=="https" and not origin.startswith("https://"): raise ValueError("passkey needs HTTPS")
    return cd
def passkey_register_verify(cfg, host, scheme, payload, name="Passkey"):
    rec=cfg.get("admin") or {}; rp=_rp_id(cfg,host)
    if not rp: raise ValueError(_passkey_host_msg(cfg))
    resp=payload.get("response") or {}
    _client_data(_b64ud(resp.get("clientDataJSON")),"webauthn.create",cfg,host,scheme)
    att,_=_cbor(_b64ud(resp.get("attestationObject")))
    if att.get("fmt") not in ("none","packed"): raise ValueError("unsupported attestation "+str(att.get("fmt")))
    ad=att["authData"]
    if ad[:32]!=hashlib.sha256(rp.encode()).digest(): raise ValueError("rpId hash mismatch")
    if not ad[32]&1: raise ValueError("user presence missing")
    if not ad[32]&0x40: raise ValueError("no attested credential")
    cred_len=struct.unpack(">H",ad[53:55])[0]; cred_id=ad[55:55+cred_len]
    cose,_=_cbor(ad,55+cred_len)
    if cose.get(3)!=-7 or cose.get(-1)!=1: raise ValueError("only ES256 (P-256) passkeys supported")
    pk={"id":_b64u(cred_id),"name":str(name or "Passkey")[:60],"x":_b64u(cose[-2]),"y":_b64u(cose[-3]),
        "sign_count":struct.unpack(">I",ad[33:37])[0],
        "created":datetime.now(timezone.utc).isoformat(timespec="seconds")}
    rec["passkeys"]=[k for k in rec.get("passkeys",[]) if k.get("id")!=pk["id"]]+[pk]
    cfg["admin"]=rec; return pk
def passkey_login_verify(cfg, host, scheme, payload, purpose="login"):
    rec=cfg.get("admin") or {}; rp=_rp_id(cfg,host)
    if not rp: raise ValueError(_passkey_host_msg(cfg))
    pk=next((k for k in rec.get("passkeys",[]) if k.get("id")==payload.get("id")),None)
    if not pk: raise ValueError("passkey not registered")
    resp=payload.get("response") or {}; cd_raw=_b64ud(resp.get("clientDataJSON"))
    _client_data(cd_raw,"webauthn.get",cfg,host,scheme,purpose=purpose)
    ad=_b64ud(resp.get("authenticatorData"))
    if ad[:32]!=hashlib.sha256(rp.encode()).digest(): raise ValueError("rpId hash mismatch")
    if not ad[32]&1: raise ValueError("user presence missing")
    count=struct.unpack(">I",ad[33:37])[0]
    if count and pk.get("sign_count") and count<=pk["sign_count"]: raise ValueError("passkey counter went backwards (possible clone)")
    if not es256_verify(int.from_bytes(_b64ud(pk["x"]),"big"),int.from_bytes(_b64ud(pk["y"]),"big"),
                        ad+hashlib.sha256(cd_raw).digest(),_b64ud(resp.get("signature"))):
        raise ValueError("passkey signature invalid")
    pk["sign_count"]=count; return rec.get("username","admin")
def tls_paths(cfg, cfg_path=None):
    d=str((cfg.get("tls") or {}).get("cert_dir") or "tls")
    if not os.path.isabs(d):
        base=os.path.dirname(os.path.abspath(cfg_path)) if cfg_path else BASE
        d=os.path.join(base,d)
    return d,os.path.join(d,"ca.crt"),os.path.join(d,"ca.key"),os.path.join(d,"server.crt"),os.path.join(d,"server.key")
def _local_ips():
    ips={"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(),None,socket.AF_INET): ips.add(info[4][0])
    except Exception: pass
    try:
        sk=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); sk.connect(("192.0.2.1",80)); ips.add(sk.getsockname()[0]); sk.close()
    except Exception: pass
    return sorted(ips)
def ensure_tls(cfg, cfg_path=None):
    tls=cfg.get("tls") or {}
    d,ca,ca_key,crt,key=tls_paths(cfg,cfg_path)
    os.makedirs(d,exist_ok=True)
    def run(*a): subprocess.run(a,check=True,capture_output=True,text=True,timeout=60)
    def fresh(path):
        return os.path.exists(path) and subprocess.run(["openssl","x509","-in",path,"-noout","-checkend","86400"],capture_output=True).returncode==0
    host=str(tls.get("hostname") or "kirrawatch.local")
    def _cert_covers():
        # Hostname inclusion: an old cert must not keep a stale name/IP set.
        # Regenerate (same CA, so trusted devices stay trusted) when the
        # configured hostname, kirrawatch.local or a current LAN IP is absent.
        if not (fresh(crt) and os.path.exists(key)): return False
        try:
            out=subprocess.run(["openssl","x509","-in",crt,"-noout","-ext","subjectAltName"],
                               capture_output=True,text=True,timeout=10).stdout
        except Exception:
            return False
        want=["DNS:"+host,"DNS:kirrawatch.local"]+["IP:"+ip for ip in _local_ips()]
        return all(w in out for w in want)
    if not (fresh(ca) and os.path.exists(ca_key)):
        run("openssl","req","-x509","-newkey","rsa:3072","-sha256","-days","3650","-nodes",
            "-keyout",ca_key,"-out",ca,"-subj","/O=KirraSync AU/CN=KirraWatch CA",
            "-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign,cRLSign")
    if not _cert_covers():
        sans=["DNS:"+host,"DNS:localhost","DNS:kirrawatch","DNS:kirrawatch.local"]
        for x in tls.get("extra_sans") or []:
            x=str(x).strip(); sans.append(x if ":" in x else ("IP:"+x if re.fullmatch(r"[\d.]+",x) else "DNS:"+x))
        sans+=["IP:"+ip for ip in _local_ips()]
        csr=os.path.join(d,"server.csr"); ext=os.path.join(d,"server.ext")
        open(ext,"w").write("subjectAltName="+",".join(dict.fromkeys(sans))+"\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
        run("openssl","req","-newkey","rsa:2048","-sha256","-nodes","-keyout",key,"-out",csr,"-subj","/O=KirraSync AU/CN="+host)
        run("openssl","x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial","-days","825","-sha256","-out",crt,"-extfile",ext)
    for f in (ca_key,key):
        try: os.chmod(f,0o600)
        except Exception: pass
    fp=""
    try:
        out=subprocess.run(["openssl","x509","-in",ca,"-noout","-fingerprint","-sha256"],capture_output=True,text=True,timeout=10).stdout
        fp=out.strip().split("=",1)[-1]
    except Exception: pass
    return {"dir":d,"ca":ca,"cert":crt,"key":key,"ca_fingerprint_sha256":fp,"hostname":host,
            "https_port":int(tls.get("https_port") or 9443),"sans_ips":_local_ips()}
def sso_session(cfg, headers, remote):
    s=cfg.get("kirranas_sso") or {}
    if not s.get("enabled") or not s.get("shared_secret"): return None
    if remote not in (s.get("trusted_proxies") or []): return None
    user=str(headers.get(s.get("user_header") or "X-KirraNAS-User","")).strip()
    groups=str(headers.get(s.get("groups_header") or "X-KirraNAS-Groups","")).strip()
    ts=str(headers.get("X-KirraNAS-Timestamp","")).strip()
    sig=str(headers.get("X-KirraNAS-Signature","")).strip()
    if not user or not ts or not sig: return None
    try:
        if abs(time.time()-int(ts))>300: return None
    except Exception: return None
    want=hmac.new(str(s["shared_secret"]).encode(),f"{ts}.{user}.{groups}".encode(),hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig,want): return None
    gl=[g.strip().lower() for g in re.split(r"[,; ]+",groups) if g.strip()]
    admin=usernames_match(user,(cfg.get("admin") or {}).get("username")) or bool(set(gl)&{str(g).lower() for g in s.get("admin_groups") or ["admin"]})
    return {"username":canonical_username(cfg,user),"groups":gl,"via":"kirranas-sso","sso_admin":admin,"exp":time.time()+3600}


def _app_version():
    # Live LXC128 patch (30 Dec 2026) read VERSION at runtime; keep that
    # fallback so a kit/repo copy without a bumped APP_VERSION still
    # reports the deployed version truthfully on /health.
    try:
        return open(os.path.join(BASE, "VERSION")).read().strip() or APP_VERSION
    except Exception:
        return APP_VERSION


def health_payload(store, cfg):
    """Public LAN health (Kirra standard): no secrets, no log data.
    GET /health -> 200 {"status":"ok",...} / 503 when a check fails."""
    checks={}
    try:
        with store.lock: store.db.execute("SELECT 1").fetchone()
        checks["database"]="ok"
    except Exception:
        checks["database"]="error"
    tls=cfg.get("tls") or {}
    checks["hostname"]=str(tls.get("hostname") or "kirrawatch.local")
    checks["https_port"]=int(tls.get("https_port") or 9443)
    ok=checks["database"]=="ok"
    return (200 if ok else 503), {"status":"ok" if ok else "error",
        "app":"KirraWatch","version":_app_version(),
        "uptime_seconds":max(0,int(time.time()-START_TIME)),"checks":checks}


def make_handler(store, cfg, cfg_path=None, demo=False):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def _send(self, code, body, ctype="application/json", headers=None, head_only=False):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k,v in (headers or {}).items(): self.send_header(k,v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only: self.wfile.write(body)
        def _scheme(self):
            if isinstance(self.connection, ssl.SSLSocket): return "https"
            trusted=(cfg.get("kirranas_sso") or {}).get("trusted_proxies") or []
            return "https" if self.headers.get("X-Forwarded-Proto")=="https" and self.client_address[0] in trusted else "http"
        def _session(self):
            sso=sso_session(cfg,self.headers,self.client_address[0])
            if sso: return sso
            m=re.search(r"kirrawatch=([A-Za-z0-9_-]+)", self.headers.get("Cookie",""))
            sess=SESSIONS.get(m.group(1)) if m else None
            if sess and sess.get("exp") and sess["exp"]<time.time():
                SESSIONS.pop(m.group(1),None); return None
            return sess
        def _authed(self):
            return demo or not setup_state(cfg)["has_admin"] or bool(self._session())
        def _admin_session(self):
            rec=cfg.get("admin") or {}; sess=self._session() or {}
            return bool(not demo and rec.get("username") and rec.get("hash")
                        and (usernames_match(sess.get("username"),rec.get("username")) or sess.get("sso_admin")))
        def _new_session(self, username, via="password"):
            token=secrets.token_urlsafe(32)
            hours=float((cfg.get("security") or {}).get("session_hours") or 12)
            SESSIONS[token]={"username":username,"via":via,"exp":time.time()+hours*3600}
            secure="; Secure" if self._scheme()=="https" else ""
            return f"kirrawatch={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={int(hours*3600)}{secure}"
        def _redirect(self, loc, cookie=None):
            h={"Location":loc}
            if cookie: h["Set-Cookie"]=cookie
            return self._send(302,"","text/html",headers=h)
        def do_HEAD(self):
            # HEAD /health: same status/headers as GET, no body (probes).
            if urlparse(self.path).path == "/health":
                code,payload=health_payload(store,cfg)
                return self._send(code,payload,headers={"Cache-Control":"no-store"},head_only=True)
            return self._send(404,{"error":"not found"},head_only=True)
        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/health":
                code,payload=health_payload(store,cfg)
                return self._send(code,payload,headers={"Cache-Control":"no-store"})
            if u.path in ("/kirrawatch-ca.crt","/ca.crt"):
                try:
                    info=ensure_tls(cfg,cfg_path)
                    return self._send(200,open(info["ca"],"rb").read(),"application/x-x509-ca-cert",
                        headers={"Content-Disposition":'attachment; filename="kirrawatch-ca.crt"',"Cache-Control":"no-store"})
                except Exception as e: return self._send(500,{"error":f"CA not available: {e}"})
            tls=cfg.get("tls") or {}
            if tls.get("enabled",True) and self._scheme()=="http" and not demo:
                host=(self.headers.get("Host","") or "").split(":")[0] or str(tls.get("hostname") or "kirrawatch.local")
                return self._redirect(f"https://{host}:{int(tls.get('https_port') or 9443)}{u.path}" + (("?"+u.query) if u.query else ""))
            if u.path == "/setup":
                if demo or not setup_state(cfg)["needs_setup"]:
                    return self._redirect("/" if self._authed() else "/login")
                return self._send(200, auth_page(
                    "Setup wizard — first time here? Create your own admin, "
                    "or continue without login.", setup=True,cfg=cfg),
                    "text/html; charset=utf-8")
            if u.path == "/login":
                if setup_state(cfg)["needs_setup"] and not demo:
                    return self._redirect("/setup")
                if self._authed(): return self._redirect("/")
                return self._send(200, auth_page(
                    "Sign in with your KirraWatch account."),
                    "text/html; charset=utf-8")
            if u.path in ("/icon.webp","/kirrasync-logo.png","/kirrawatch-logo.jpg","/kirrasync-logo.jpg","/help-agent-token.jpg","/help-windows-agent.jpg") or re.fullmatch(r"/help-\d{2}-[a-z-]+\.png",u.path):
                fn=u.path.lstrip("/"); p=os.path.join(BASE,"assets",fn)
                if os.path.exists(p):
                    ct="image/webp" if fn.endswith(".webp") else "image/png" if fn.endswith(".png") else "image/jpeg"
                    return self._send(200, open(p,"rb").read(), ct)
                return self._send(404, {"error":"no logo"})
            if u.path == "/logout":
                return self._redirect("/login","kirrawatch=; Max-Age=0; Path=/")
            if not self._authed():
                if u.path.startswith("/api/"):
                    return self._send(401, {"error":"login required"})
                return self._redirect("/login")
            if u.path == "/" and setup_state(cfg)["needs_setup"] and not demo:
                return self._redirect("/setup")
            if u.path == "/":
                return self._send(200, render_page(store,cfg), "text/html; charset=utf-8")
            if u.path == "/api/stats":
                return self._send(200, cached_stats(store, cfg))
            if u.path == "/api/wazuh":
                return self._send(200, wazuh_status(cfg, demo=demo))
            if u.path == "/api/wazuh/health":
                return self._send(200, wazuh_health(cfg))
            if u.path == "/api/wazuh/setup":
                host=(self.headers.get("Host","") or "KIRRAWATCH-HOST").split(":")[0]
                return self._send(200, wazuh_setup_guide(cfg, host))
            if u.path == "/api/wazuh/integrator.py":
                return self._send(200, WAZUH_INTEGRATOR, "text/x-python; charset=utf-8",
                    headers={"Content-Disposition":'attachment; filename="custom-kirrawatch"'})
            if u.path == "/api/investigate":
                q=parse_qs(u.query)
                try: prm=json.loads(q.get("params",["{}"])[0] or "{}")
                except Exception: prm={}
                if not isinstance(prm,dict): prm={}
                return self._send(200, investigate(store,cfg,q.get("kind",["all"])[0],prm))
            if u.path == "/api/events":
                q = parse_qs(u.query)
                where, args = ["1=1"], []
                if q.get("q", [""])[0]:
                    where.append("(raw LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR message LIKE ? OR device LIKE ? OR user_name LIKE ? OR category LIKE ? OR format LIKE ? OR explanation LIKE ? OR src_ip IN (SELECT ip FROM device_aliases WHERE alias LIKE ?) OR dst_ip IN (SELECT ip FROM device_aliases WHERE alias LIKE ?))")
                    like = "%" + q["q"][0] + "%"; args += [like] * 11
                if q.get("action", [""])[0]:
                    where.append("action=?"); args.append(q["action"][0])
                if q.get("vendor", [""])[0]:
                    where.append("vendor=?"); args.append(q["vendor"][0])
                if q.get("min_severity", ["0"])[0] not in ("","0"):
                    where.append("severity>=?"); args.append(int(q["min_severity"][0]))
                if q.get("country", [""])[0]:
                    where.append("country=?"); args.append(q["country"][0].upper())
                if q.get("port", [""])[0]:
                    where.append("dst_port=?"); args.append(int(q["port"][0]))
                limit = min(int(q.get("limit", ["100"])[0] or 100), 1000)
                rows = store.query(
                    f"SELECT id,ts,vendor,source,device,user_name,format,explanation,action,src_ip,dst_ip,src_port,dst_port,protocol,country,threat,message,raw,severity,category,mitre,service,src_scope,risk,bytes,packets"
                    f" FROM events WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?", args + [limit])
                rows = decorate_hosts(store, rows)
                _sort = q.get("sort", [""])[0]
                if _sort.lstrip("-") in ("hostname","ip_address"):
                    rows.sort(key=lambda r: str(r.get(_sort.lstrip("-")) or "").casefold(),
                              reverse=_sort.startswith("-"))
                return self._send(200, rows)
            if u.path == "/api/agent-actions":
                q=parse_qs(u.query)
                return self._send(200,{"ok":True,"actions":agent_actions_list(store,
                    q.get("device",[""])[0],q.get("action",[""])[0],q.get("status",[""])[0],
                    int(q.get("days",["30"])[0] or 30)),"weekly":agent_actions_weekly(store)})
            if u.path == "/api/action-needed":
                pending=pending_actions(store)
                return self._send(200,{"ok":True,"count":len(pending),
                    "popup_count":sum(1 for x in pending if x["popup_due"]),
                    "pending":pending,
                    "plain":(f"Action Needed: {len(pending)} reboot confirmation(s) waiting. Nothing reboots until you confirm."
                             if pending else "Action Needed: nothing waiting.")})
            if u.path == "/api/patch/status":
                q=parse_qs(u.query); device=(q.get("device",[""])[0] or "").strip()
                row=patch_consent_row(store,device) if device else None
                jobs=store.query("SELECT id,job_uid,device,device_ip,scope,status,packages,case_id,created,reboot_required,snooze_until,sample FROM patch_jobs ORDER BY id DESC LIMIT 20")
                for j in jobs:
                    try: j["packages"]=json.loads(j.get("packages") or "[]")
                    except Exception: j["packages"]=[]
                    j["agent_label"]=agent_label(store,j.get("device",""),j.get("device_ip",""))
                if row: row["agent_label"]=agent_label(store,row.get("device",""))
                return self._send(200,{"ok":True,"sample":True,"device":device,
                    "agent_label":agent_label(store,device) if device else "",
                    "consent":row,"jobs":jobs,"pending_actions":pending_actions(store),
                    "plain":"Phase 1 SAMPLE: consent + signed-job flow with a mock executor. Nothing is patched on any real device yet."})
            if u.path == "/api/cases":
                rows=store.query("SELECT * FROM cases ORDER BY id DESC LIMIT 200")
                for r in rows:
                    try: r["checklist"]=json.loads(r.get("checklist") or "[]")
                    except Exception: r["checklist"]=[]
                    r["agent_label"]=agent_label(store,r.get("device",""),r.get("device_ip","")) if r.get("device") else ""
                    _h=host_identity(store,r.get("device_ip",""),r.get("device","")) if r.get("device_ip") else None
                    r["hostname"]=(_h["hostname"] if _h and _h["hostname"] else (r.get("device") or "Unknown"))
                    r["ip_address"]=r.get("device_ip","") or ""
                    r["device_label"]=(_h["label"] if _h else r.get("device",""))
                    r["timeline"]=store.query("SELECT * FROM case_notes WHERE case_id=? ORDER BY id",(r["id"],))
                return self._send(200, rows)
            if u.path in ("/api/help.pdf","/help.pdf"):
                return self._send(200, help_pdf(), "application/pdf",
                    headers={"Content-Disposition":'attachment; filename="kirrawatch-how-to-sop.pdf"'})
            if u.path == "/api/security/status":
                rec=cfg.get("admin") or {}; tls=cfg.get("tls") or {}; sso=cfg.get("kirranas_sso") or {}
                try: info=ensure_tls(cfg,cfg_path) if tls.get("enabled",True) else {}
                except Exception as e: info={"error":str(e)}
                return self._send(200,{"https_enabled":bool(tls.get("enabled",True)),
                    "https_port":int(tls.get("https_port") or 9443),"hostname":tls.get("hostname") or "kirrawatch.local",
                    "ca_download":"/kirrawatch-ca.crt","ca_fingerprint_sha256":info.get("ca_fingerprint_sha256",""),
                    "totp_enabled":bool(rec.get("totp_enabled")),"passkeys":[{"id":k.get("id"),"name":k.get("name"),"created":k.get("created")} for k in rec.get("passkeys",[])],
                    "kirranas_sso_enabled":bool(sso.get("enabled")),"session_via":(self._session() or {}).get("via",""),"stepup":stepup_status(cfg),
                    "plain":"Trust KirraWatch CA once, use hostname over HTTPS for passkeys. KirraNAS SSO signed headers; local 2FA/passkey fallback."},
                    headers={"Cache-Control":"no-store"})
            if u.path == "/api/notifications":
                return self._send(200, public_notifications(cfg), headers={"Cache-Control":"no-store"})
            if u.path == "/api/os-logs":
                q=parse_qs(u.query)
                return self._send(200, os_logs_list(store, q.get("os",[""])[0], q.get("device",[""])[0],
                    q.get("q",[""])[0], q.get("category",[""])[0],
                    int(q.get("days",["7"])[0] or 7), int(q.get("limit",["200"])[0] or 200)))
            if u.path == "/api/os-logs/weekly":
                return self._send(200, os_weekly_summary(store))
            if u.path == "/api/ticketing":
                return self._send(200, public_ticketing(cfg), headers={"Cache-Control":"no-store"})
            if u.path == "/api/filter-options":
                return self._send(200, filter_options(store), headers={"Cache-Control":"no-store"})
            if u.path == "/api/apps":
                q=parse_qs(u.query)
                return self._send(200, apps_list(store,q.get("device",[""])[0],q.get("os",[""])[0],
                    q.get("status",[""])[0],q.get("q",[""])[0],
                    int(q.get("min_score",["0"])[0] or 0),int(q.get("limit",["500"])[0] or 500)))
            if u.path == "/api/postinstall":
                return self._send(200, postinstall_catalogue(store), headers={"Cache-Control":"no-store"})
            if u.path == "/api/patch-machine":
                cat=postinstall_catalogue(store)
                return self._send(200,{"ok":True,"devices":cat.get("devices",[]),
                    "installed_apps":cat.get("installed_apps",[]),
                    "recent_patch":cat.get("recent_patch",[])},headers={"Cache-Control":"no-store"})
            if u.path == "/api/patch-machine/status":
                return self._send(200,patch_machine_status(store,
                    int(q.get("command_id",["0"])[0] or 0),q.get("device",[""])[0]),
                    headers={"Cache-Control":"no-store"})
            if u.path == "/api/agent-status":
                return self._send(200, agent_status_list(store), headers={"Cache-Control":"no-store"})
            if u.path == "/api/agent-downloads":
                if _agent_downloads is None:
                    return self._send(503, {"error": "agent_downloads module missing"})
                return self._send(200, _agent_downloads.manifest(), headers={"Cache-Control": "no-store"})
            if u.path.startswith("/api/agent-downloads/"):
                name = u.path.rsplit("/", 1)[-1]
                path = _agent_downloads.resolve(name) if _agent_downloads else None
                if path is None:
                    return self._send(404, {"error": "That file is not hosted on this server yet. Downloads are EXE and MSI only."})
                data = path.read_bytes()
                return self._send(200, data, "application/octet-stream", headers={
                    "Content-Disposition": f'attachment; filename="{name}"',
                    "X-Checksum-Sha256": hashlib.sha256(data).hexdigest(), "Cache-Control": "no-store"})
            if u.path == "/api/alerts/suppressions":
                return self._send(200, suppressions_list(store))
            if u.path == "/api/forwarder":
                return self._send(200, public_forwarder(cfg,store), headers={"Cache-Control":"no-store"})
            if u.path == "/api/device-aliases":
                rows=store.query("SELECT ip,alias,updated_by,updated_at FROM device_aliases ORDER BY alias,ip")
                for r in rows: r["label"]=f"{r['alias']} ({r['ip']})"
                return self._send(200,{"ok":True,"aliases":rows,
                    "plain":"Manual device names win over agent hostname and reverse DNS/mDNS. Hostname shows first, IP underneath, everywhere. LAN only — public IPs are never reverse-looked-up."},
                    headers={"Cache-Control":"no-store"})
            if u.path == "/api/config":
                safe={k:cfg.get(k) for k in ("web_port","syslog_port","syslog_udp","syslog_tcp","retention_days","webhook_url","alerts","threat_intel","integrations","netflow_port","netflow_enabled")}
                safe["auth_enabled"]=bool(cfg.get("auth",{}).get("password_hash")); safe["demo"]=demo
                _ing=cfg.get("ingestion",{}) or {}; _tls=cfg.get("tls",{}) or {}; _ag=cfg.get("agent",{}) or {}
                safe["main"]={"https_enabled":bool(_tls.get("enabled",True)),"https_port":_tls.get("https_port",9443),
                  "hostname":_tls.get("hostname","kirrawatch.local"),
                  "sflow_enabled":bool(_ing.get("sflow_enabled",True)),"sflow_port":_ing.get("sflow_port",6343),
                  "snmp_enabled":bool(_ing.get("snmp_trap_enabled",True)),"snmp_port":_ing.get("snmp_trap_port",1162),
                  "api_token_set":bool(_ing.get("api_token") or _ag.get("token")),
                  "agent_token_set":bool(_ag.get("token")),"agent_heartbeat_minutes":_ag.get("heartbeat_minutes",5),
                  "agents_reporting":len(agent_status_list(store))}
                return self._send(200,safe)
            if u.path in ("/report","/report.html"):
                return self._send(200, report_html(store,cfg), "text/html; charset=utf-8")
            if u.path in ("/api/report.pdf","/report.pdf"):
                view=(parse_qs(u.query).get("view",["0"])[0] in ("1","true","inline"))
                disp=("inline" if view else "attachment")+'; filename="kirrawatch-weekly-report.pdf"'
                return self._send(200, report_pdf(store,cfg), "application/pdf",
                    headers={"Content-Disposition":disp})
            if u.path == "/api/report.txt":
                sm=plain_summary(store,cfg); e8=sm["essential_eight"]
                lines=["KirraWatch weekly report (plain English)","",sm["soc"]["weekly"]["plain"],"",
                       e8["title"],e8["overall"],""]
                for c in e8["controls"]:
                    lines += [f"{c['n']}. {c['name']} [{c['status']}] source: {c['source']}",
                              f"   {c['plain']} Evidence: {c['evidence']} Gap: {c['gap']} Action: {c['action']}"]
                aa=agent_actions_weekly(store)
                lines += ["","Agent actions — patches and actions done by agents (7 days)",aa["plain"],
                          "Patches applied per device: "+(", ".join(f"{k}: {v}" for k,v in aa["patched_per_device_labelled"].items()) or "none"),
                          f"Auto-closed verified: {aa['auto_closed_cases']}  Pending: {aa['pending_patch_events']}  Failures/blocked: {aa['failures']}  Reboots waiting: {aa['reboots_waiting_count']}  Consent changes: {aa['consent_changes']}  Agent actions: {aa['total_actions']}"]
                lines += [f"  Action Needed: {x['agent_label']} reboot waiting {x['age_human']}, Case #{x.get('case_id') or '-'}" for x in aa["pending_actions"]]
                lines += ["", "Devices seen (hostname / IP address)"]
                lines += [f"  Hostname: {a.get('hostname') or a['name'] or 'Unknown'}  IP address: {a.get('ip_address') or a['ip']}  {a['c']} events, {a['blocked'] or 0} blocked, last seen {a['last_seen']}" for a in sm["soc"]["assets"]["items"][:10]]
                lines += [f"  {r['ts']} Hostname: {r.get('hostname') or r['device'] or 'Unknown'}  IP address: {r.get('ip_address') or r.get('device_ip') or '-'} {r['action']}/{r['status']}: {r['headline']}" for r in aa["recent"]]
                lines += ["","Indicative guide from logs only — not a formal audit, not a maturity-level claim."]
                return self._send(200,"\n".join(lines),"text/plain; charset=utf-8")
            if u.path == "/api/export.csv":
                rows=decorate_hosts(store,store.query("SELECT ts,vendor,source,device,action,severity,category,mitre,src_ip,dst_ip,dst_port,service,country,bytes,packets,message FROM events ORDER BY id DESC LIMIT 5000"))
                fields=["ts","hostname","ip_address","src_ip","src_host","dst_hostname","dst_ip_address","dst_ip","vendor","source","device","action","severity","category","mitre","dst_port","service","country","bytes","packets","message"]
                out=io.StringIO(); w=csv.DictWriter(out,fieldnames=fields,extrasaction="ignore"); w.writeheader(); w.writerows(rows)
                return self._send(200,out.getvalue(),"text/csv")
            return self._send(404, {"error": "not found"})

        def _guard(self):
            if self.headers.get("X-KirraWatch") == "1":
                return True
            ref = self.headers.get("Referer", "")
            host = self.headers.get("Host", "")
            return bool(host) and urlparse(ref).netloc == host
        def do_POST(self):
            u = urlparse(self.path)
            if u.path in ("/setup","/setup/skip","/login"):
                length=int(self.headers.get("Content-Length") or 0)
                form={k:v[0] for k,v in parse_qs(
                    self.rfile.read(length).decode(errors="replace")).items()}
                if u.path=="/setup/skip":
                    if setup_state(cfg)["needs_setup"]:
                        cfg["setup_done"]=True
                        if cfg_path: save_config(cfg,cfg_path)
                    return self._redirect("/")
                if u.path=="/setup":
                    if demo or not setup_state(cfg)["needs_setup"]:
                        return self._send(409, auth_page(
                            "Setup is already done — please sign in."),
                            "text/html; charset=utf-8")
                    r=create_own_admin(cfg,cfg_path,form.get("username",""),
                                       form.get("password",""),form.get("confirm",""))
                    if not r["ok"]:
                        return self._send(400, auth_page("Setup wizard",r["error"],
                                          setup=True),"text/html; charset=utf-8")
                    return self._redirect("/",self._new_session(r["username"],"setup"))
                rec=cfg.get("admin") or {}
                lock_key=self.client_address[0]+"|"+username_key(canonical_username(cfg,form.get("username","")))
                fails=[t for t in LOGIN_FAILS.get(lock_key,[]) if time.time()-t<900]
                LOGIN_FAILS[lock_key]=fails
                if len(fails)>=5:
                    return self._send(429, auth_page("Sign in with your KirraWatch account.","Too many failed logins - wait 15 minutes.",cfg=cfg),"text/html; charset=utf-8")
                if usernames_match(form.get("username"),rec.get("username")) and _check_pw(form.get("password",""),rec):
                    ok,consumed=check_second_factor(rec,form.get("totp",""))
                    if ok:
                        LOGIN_FAILS.pop(lock_key,None)
                        if consumed and cfg_path: save_config(cfg,cfg_path)
                        return self._redirect("/",self._new_session(rec["username"],"password+2fa" if rec.get("totp_enabled") else "password"))
                    fails.append(time.time())
                    return self._send(401, auth_page("Sign in with your KirraWatch account.","2FA code missing or wrong - enter 6-digit authenticator code or recovery code.",cfg=cfg),"text/html; charset=utf-8")
                fails.append(time.time())
                return self._send(401, auth_page("Sign in with your KirraWatch account.","Login failed - check username/password.",cfg=cfg),"text/html; charset=utf-8")
            if u.path.startswith("/api/security/"):
                if not self._guard(): return self._send(403,{"error":"cross-site POST blocked"})
                try:
                    length=int(self.headers.get("Content-Length") or 0)
                    body=json.loads(self.rfile.read(length) or b"{}")
                except Exception: body={}
                rec=cfg.get("admin") or {}; host=self.headers.get("Host","")
                if u.path=="/api/security/passkey/login/options":
                    if demo or not rec.get("passkeys"): return self._send(404,{"error":"No passkey registered yet. Sign in with password, then Settings > Security > Register passkey."})
                    rp=_rp_id(cfg,host)
                    if not rp: return self._send(400,{"error":_passkey_host_msg(cfg)})
                    return self._send(200,{"challenge":_challenge("login",rec.get("username","")),"rpId":rp,
                        "allowCredentials":[k["id"] for k in rec.get("passkeys",[])]},headers={"Cache-Control":"no-store"})
                if u.path=="/api/security/passkey/login/verify":
                    try: username=passkey_login_verify(cfg,host,self._scheme(),body)
                    except Exception as e: return self._send(401,{"error":str(e)})
                    if cfg_path: save_config(cfg,cfg_path)
                    return self._send(200,{"ok":True,"username":username},headers={"Set-Cookie":self._new_session(username,"passkey"),"Cache-Control":"no-store"})
                if not self._admin_session():
                    return self._send(403,{"error":"Admin only: sign in as KirraWatch admin (or KirraNAS SSO admin) first."})
                actor=(self._session() or {}).get("username","")
                if u.path=="/api/security/passkey/stepup/options":
                    if not rec.get("passkeys"): return self._send(404,{"error":"No passkey registered. Confirm with password + TOTP, or re-enter login credentials if no MFA is set up."})
                    rp=_rp_id(cfg,host)
                    if not rp: return self._send(400,{"error":_passkey_host_msg(cfg)})
                    return self._send(200,{"challenge":_challenge("stepup",rec.get("username","")),"rpId":rp,
                        "allowCredentials":[k["id"] for k in rec.get("passkeys",[])]},headers={"Cache-Control":"no-store"})
                if u.path=="/api/security/passkey/stepup/verify":
                    key=(self.client_address[0],username_key(rec.get("username")))
                    if _stepup_locked(key):
                        return self._send(429,{"error":"Too many failed confirmations — locked for 15 minutes, same as login."})
                    try: username=passkey_login_verify(cfg,host,self._scheme(),body,purpose="stepup")
                    except Exception as e:
                        _stepup_fail(key); audit(store,actor,"patch.stepup.failed","method=passkey")
                        return self._send(401,{"error":str(e)})
                    if actor and not usernames_match(username,actor):
                        _stepup_fail(key); return self._send(403,{"error":"Passkey belongs to a different account."})
                    STEPUP_FAILS.pop(key,None)
                    if cfg_path: save_config(cfg,cfg_path)
                    audit(store,actor,"patch.stepup.ok","method=passkey 5-minute elevation")
                    return self._send(200,{"ok":True,"method":"passkey","elevation_token":issue_stepup(actor,"passkey"),
                        "expires_in":300,"plain":"Confirmed with passkey. Privileged actions unlocked for 5 minutes."},
                        headers={"Cache-Control":"no-store"})
                if u.path=="/api/security/policy":
                    _info=stepup_info(body.get("elevation_token",""),actor)
                    if _info: ok,err,method,warn=True,"",_info.get("method",""),""
                    else: ok,err,method,warn=verify_stepup(cfg,actor,body.get("password",""),body.get("totp",""),
                        typed_username=body.get("username",""),client_ip=self.client_address[0])
                    if not ok:
                        audit(store,actor,"security.policy.stepup_failed",f"method={method}")
                        return self._send(401,{"error":err,"method":method,"warning":warn,"stepup":stepup_status(cfg)})
                    sec=cfg.setdefault("security",{})
                    sec["require_mfa_privileged"]=bool(body.get("require_mfa_privileged"))
                    if cfg_path: save_config(cfg,cfg_path)
                    audit(store,actor,"security.policy.require_mfa_privileged",
                          f"value={sec['require_mfa_privileged']} method={method}")
                    return self._send(200,{"ok":True,"require_mfa_privileged":sec["require_mfa_privileged"],
                        "method":method,"warning":warn,"stepup":stepup_status(cfg),
                        "message":("Require MFA for privileged actions is ON (recommended): always-consent and reboot-now need TOTP/passkey enrolled; one-time patch still uses credential re-entry."
                                   if sec["require_mfa_privileged"] else
                                   "Require MFA for privileged actions is OFF (sample default). Turning it ON is recommended.")})
                if u.path=="/api/security/totp/setup":
                    if not _check_pw(str(body.get("password","")),rec): return self._send(401,{"error":"Admin password did not match."})
                    secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
                    rec["totp_pending"]=secret; cfg["admin"]=rec
                    if cfg_path: save_config(cfg,cfg_path)
                    return self._send(200,{"ok":True,"secret":secret,
                        "otpauth":f"otpauth://totp/KirraWatch:{rec.get('username','admin')}?secret={secret}&issuer=KirraWatch&digits=6&period=30",
                        "plain":"Add secret to authenticator app, then enter its 6-digit code to enable. Keep private."},
                        headers={"Cache-Control":"no-store"})
                if u.path=="/api/security/totp/enable":
                    secret=rec.get("totp_pending") or ""
                    if not secret: return self._send(400,{"error":"Start TOTP setup first."})
                    if not verify_totp(secret,body.get("code","")): return self._send(401,{"error":"Code did not match - check phone time and try the next code."})
                    codes=["-".join(secrets.token_hex(2).upper() for _ in range(3)) for _ in range(8)]
                    rec.update({"totp_secret":secret,"totp_enabled":True,"recovery_code_hashes":[_recovery_hash(c) for c in codes]})
                    rec.pop("totp_pending",None); cfg["admin"]=rec
                    if cfg_path: save_config(cfg,cfg_path)
                    return self._send(200,{"ok":True,"recovery_codes":codes,
                        "plain":"2FA enabled. Save recovery codes offline - each works once. Shown once."},
                        headers={"Cache-Control":"no-store"})
                if u.path=="/api/security/totp/disable":
                    if not _check_pw(str(body.get("password","")),rec): return self._send(401,{"error":"Admin password did not match."})
                    ok,_=check_second_factor(rec,body.get("code",""))
                    if rec.get("totp_enabled") and not ok: return self._send(401,{"error":"Enter a valid 2FA/recovery code to disable."})
                    rec.update({"totp_enabled":False}); rec.pop("totp_secret",None); rec.pop("recovery_code_hashes",None); cfg["admin"]=rec
                    if cfg_path: save_config(cfg,cfg_path)
                    return self._send(200,{"ok":True,"message":"2FA disabled."})
                if u.path=="/api/security/passkey/register/options":
                    if not _check_pw(str(body.get("password","")),rec): return self._send(401,{"error":"Admin password did not match."})
                    rp=_rp_id(cfg,host)
                    if not rp: return self._send(400,{"error":_passkey_host_msg(cfg)})
                    return self._send(200,{"challenge":_challenge("register",rec.get("username","")),"rpId":rp,
                        "user":{"id":_b64u(rec.get("username","admin").encode()),"name":rec.get("username","admin")},
                        "excludeCredentials":[k["id"] for k in rec.get("passkeys",[])]},headers={"Cache-Control":"no-store"})
                if u.path=="/api/security/passkey/register/verify":
                    try: pk=passkey_register_verify(cfg,host,self._scheme(),body,body.get("name","Passkey"))
                    except Exception as e: return self._send(400,{"error":str(e)})
                    if cfg_path: save_config(cfg,cfg_path)
                    return self._send(200,{"ok":True,"passkey":{"id":pk["id"],"name":pk["name"]},"message":"Passkey registered."})
                if u.path=="/api/security/passkey/delete":
                    if not _check_pw(str(body.get("password","")),rec): return self._send(401,{"error":"Admin password did not match."})
                    rec["passkeys"]=[k for k in rec.get("passkeys",[]) if k.get("id")!=body.get("id")]; cfg["admin"]=rec
                    if cfg_path: save_config(cfg,cfg_path)
                    return self._send(200,{"ok":True,"message":"Passkey removed."})
                return self._send(404,{"error":"not found"})
            if u.path in ("/api/ingest","/api/ingest/file","/api/wazuh/webhook","/api/ingest/wazuh","/api/agent/heartbeat","/api/agent/events","/api/agent/os-logs","/api/agent/apps","/api/agent/command-done"):
                kind="universal" if u.path in ("/api/ingest","/api/ingest/file") else "wazuh" if "wazuh" in u.path else "agent"
                if kind=="wazuh" and not (cfg.get("wazuh",{}) or {}).get("receive_enabled",True):
                    return self._send(403, {"error":"Wazuh receiving is turned off in Integrations"})
                ok,warn=_token_ok(cfg,self.headers,kind)
                if not ok: return self._send(401, {"error":"bad or missing X-KirraWatch-Token"})
                length=int(self.headers.get("Content-Length") or 0)
                if length>5_000_000: return self._send(413, {"error":"payload too large"})
                if not _ingest_allowed(cfg,self.client_address[0],length):
                    return self._send(429, {"error":"ingestion rate limit or source not allowed — check ingestion.allowed_sources / rate_limit_per_minute"})
                if u.path == "/api/agent/apps":
                    try: payload=json.loads(self.rfile.read(length) or b"{}")
                    except Exception: payload={}
                    r=ingest_apps(store,payload.get("apps") or payload.get("installed_apps") or [],
                                  payload.get("device") or payload.get("hostname",""),
                                  payload.get("os",""))
                    return self._send(200,{"ok":True,**r})
                if u.path == "/api/agent/os-logs":
                    try: payload=json.loads(self.rfile.read(length) or b"{}")
                    except Exception: payload={}
                    items=payload.get("events") or payload.get("logs") or []
                    r=ingest_os_logs(store, items, payload.get("device") or payload.get("hostname",""),
                                     payload.get("os",""))
                    crit=[e for e in items if isinstance(e,dict) and int(e.get("severity") or 0)>=9]
                    if crit:
                        ticketing_event(store,cfg,"critical",
                            f"Critical OS log on {payload.get('device') or payload.get('hostname','device')}: "
                            + str(crit[0].get("message",""))[:200], {"critical_count":len(crit)},
                            device=str(payload.get("device") or payload.get("hostname","")), severity="critical",
                            dedupe_key="os-critical-"+hashlib.sha256(json.dumps(crit,sort_keys=True,default=str).encode()).hexdigest()[:16])
                    return self._send(200, {"ok":True, **r})
                if u.path == "/api/agent/command-done":
                    try: payload=json.loads(self.rfile.read(length) or b"{}")
                    except Exception: payload={}
                    return self._send(200, complete_agent_command(
                        store,payload.get("command_id") or payload.get("id"),
                        payload.get("device") or payload.get("hostname",""), payload.get("result") or payload))
                raw_body=self.rfile.read(length) if length else b""
                _hb={}
                if u.path == "/api/agent/heartbeat":
                    try: _hb=json.loads(raw_body or b"{}")
                    except Exception: _hb={}
                    if isinstance(_hb,dict):
                        _inv=_hb.get("inventory") or {}
                        record_agent_status(store,_hb.get("hostname") or _inv.get("hostname",""),
                            _inv.get("os",""),_hb.get("agent_version",""),
                            _hb.get("interval_minutes",5))
                detail=ingest_payload_detailed(store,raw_body,kind,
                    sender_ip=self.client_address[0],
                    filename=parse_qs(u.query).get("filename",[""])[0])
                n=detail["received"]
                return self._send(200, {"ok":True,"received":n,"formats":detail["formats"],
                    "categories":detail["categories"],
                    "source":"Universal log receiver" if kind=="universal" else "Wazuh" if kind=="wazuh" else "KirraWatch Agent",
                    "plain":f"{n} event(s) received, normalised and stored. Unknown formats are kept raw and searchable. Check Overview source cards.",
                    **({"warning":warn} if warn else {}),
                    **({"commands":pending_agent_commands(store,_hb.get("hostname","")),
                        "agent_interval_minutes":int(_hb.get("interval_minutes",5) or 5)}
                       if u.path=="/api/agent/heartbeat" and isinstance(_hb,dict) else {})})
            if not self._authed():
                return self._send(401, {"error":"login required"})
            if not (u.path.startswith("/api/wazuh/") or u.path in ("/api/agent/token/show","/api/cases","/api/cases/from-event","/api/cases/checklist","/api/patch/stepup","/api/security/policy","/api/security/passkey/stepup/options","/api/security/passkey/stepup/verify","/api/patch/consent","/api/patch/consent/revoke","/api/patch/run","/api/patch/reboot-consent","/api/patch/reboot-snooze","/api/patch/dry-run","/api/patch/key/revoke","/api/cases/status","/api/cases/update","/api/cases/note","/api/config","/api/notifications/settings","/api/notifications/test","/api/notifications/weekly/send-now","/api/os-logs/import","/api/ticketing/settings","/api/ticketing/test","/api/ticketing/weekly/send-now","/api/apps/status","/api/apps/action","/api/agent/rescan","/api/postinstall/preview","/api/postinstall/push","/api/patch-machine/preview","/api/patch-machine/push","/api/alerts/disposition","/api/alerts/suppressions/remove","/api/forwarder/settings","/api/forwarder/test","/api/device-aliases")):
                return self._send(404, {"error": "not found"})
            if not self._guard():
                return self._send(403, {"error": "cross-site POST blocked"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                body = {}
            if u.path == "/api/agent/token/show":
                if not self._admin_session():
                    return self._send(403, {"error":"Admin only: sign in as the KirraWatch admin first. Demo/no-login mode cannot reveal the agent token."},
                        headers={"Cache-Control":"no-store","Pragma":"no-cache"})
                if not _check_pw(str(body.get("password","")), cfg.get("admin") or {}):
                    return self._send(401, {"error":"Admin password did not match. The existing token was not shown and was not changed."},
                        headers={"Cache-Control":"no-store","Pragma":"no-cache"})
                token=str((cfg.get("agent",{}) or {}).get("token","") or "")
                if not token:
                    return self._send(404, {"error":"No existing agent token is set yet. Generate one only if no agents are installed, or check the server config."},
                        headers={"Cache-Control":"no-store","Pragma":"no-cache"})
                return self._send(200, {"ok":True,"agent_token":token,
                    "message":"Existing agent token revealed to signed-in admin. It was not changed."},
                    headers={"Cache-Control":"no-store","Pragma":"no-cache"})
            if u.path == "/api/patch/stepup":
                if not self._admin_session():
                    return self._send(403, {"error":"Admin only: sign in as the KirraWatch admin first."})
                sess=self._session() or {}; actor=sess.get("username","")
                ok,err,method,warn=verify_stepup(cfg,actor,body.get("password",""),body.get("totp",""),
                    typed_username=body.get("username",""),client_ip=self.client_address[0])
                if not ok:
                    audit(store,actor,"patch.stepup.failed",f"method={method}")
                    return self._send(401,{"error":err,"method":method,"warning":warn,"stepup":stepup_status(cfg)})
                audit(store,actor,"patch.stepup.ok",f"method={method} 5-minute elevation")
                return self._send(200,{"ok":True,"method":method,"warning":warn,"stepup":stepup_status(cfg),
                    "elevation_token":issue_stepup(actor,method),
                    "expires_in":300,"plain":"Confirmed it's you ("+method.replace("_"," ")+"). Privileged actions unlocked for 5 minutes."+(" "+warn if warn else "")},
                    headers={"Cache-Control":"no-store"})
            if u.path in ("/api/patch/consent","/api/patch/consent/revoke","/api/patch/run",
                          "/api/patch/reboot-consent","/api/patch/reboot-snooze","/api/patch/dry-run","/api/patch/key/revoke"):
                if not self._admin_session():
                    return self._send(403, {"error":"Admin only: sign in as the KirraWatch admin first."})
                sess=self._session() or {}; actor=sess.get("username","")
                device=str(body.get("device","")).strip()[:120]
                def _elevated(action_kind="once_patch"):
                    info=stepup_info(body.get("elevation_token",""),actor)
                    if info:
                        block=mfa_policy_block(cfg,info.get("method",""),action_kind)
                        if block: return False,block,info.get("method",""),"",403
                        return True,"",info.get("method",""),"",200
                    ok,err,method,warn=verify_stepup(cfg,actor,body.get("password",""),body.get("totp",""),
                        typed_username=body.get("username",""),client_ip=self.client_address[0])
                    if not ok: return False,err,method,warn,401
                    block=mfa_policy_block(cfg,method,action_kind)
                    if block:
                        audit(store,actor,"patch.mfa_policy.blocked",f"action={action_kind} method={method}")
                        return False,block,method,warn,403
                    audit(store,actor,"patch.stepup.ok",f"method={method} action={action_kind}")
                    return True,"",method,warn,200
                if u.path == "/api/patch/dry-run":
                    if not device: return self._send(400,{"error":"device required"})
                    scope=body.get("scope") if body.get("scope") in ("security","all","apps") else "security"
                    try: _free=float(body["disk_free_gb"]) if body.get("disk_free_gb") not in (None,"") else None
                    except Exception: _free=None
                    dry=patch_dry_run(device,scope,body.get("platform","linux"),_free)
                    dry["agent_label"]=agent_label(store,device,str(body.get("device_ip","")))
                    dry["plain"]=dry["agent_label"]+": "+dry["plain"]
                    return self._send(200,dry)
                if u.path == "/api/patch/consent/revoke":
                    if not device: return self._send(400,{"error":"device required"})
                    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
                    with store.lock:
                        store.db.execute("UPDATE patch_consents SET revoked_at=? WHERE device_key=?",
                                         (now,device.casefold())); store.db.commit()
                    label=agent_label(store,device,str(body.get("device_ip","")))
                    audit(store,actor,"patch.consent.revoked",f"agent={label}")
                    log_agent_action(store,device,"consent_revoked","completed",f"Patch consent revoked for {label} by {actor}",actor=actor,device_ip=str(body.get("device_ip","")))
                    return self._send(200,{"ok":True,"agent_label":label,"message":f"Patch consent revoked for {label}."})
                if u.path == "/api/patch/key/revoke":
                    ok,err,method,warn,code=_elevated("key_revoke")
                    if not ok: return self._send(code,{"error":err,"method":method,"warning":warn,"stepup":stepup_status(cfg)})
                    if not device: return self._send(400,{"error":"device required"})
                    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
                    with store.lock:
                        store.db.execute("INSERT INTO patch_device_keys(device_key,key_version,revoked,updated) VALUES(?,1,1,?)"
                                         " ON CONFLICT(device_key) DO UPDATE SET revoked=1,key_version=key_version+1,updated=excluded.updated",
                                         (device.casefold(),now)); store.db.commit()
                    label=agent_label(store,device,str(body.get("device_ip","")))
                    audit(store,actor,"patch.key.revoked",f"agent={label}")
                    log_agent_action(store,device,"key_revoked","completed",f"Patch key revoked/rotated for {label} by {actor} — old jobs no longer verify",actor=actor,device_ip=str(body.get("device_ip","")))
                    return self._send(200,{"ok":True,"agent_label":label,"message":f"Patch key revoked/rotated for {label}; old jobs no longer verify."})
                if u.path == "/api/patch/consent":
                    scope=str(body.get("scope",""))
                    if not device or scope not in PATCH_SCOPES:
                        return self._send(400,{"error":"device and scope (once/always_security/always_all/always_apps) required"})
                    ok,err,method,warn,code=_elevated("always_consent" if scope.startswith("always") else "once_patch")
                    if not ok:
                        audit(store,actor,"patch.consent.stepup_failed",f"device={device} scope={scope} method={method}")
                        return self._send(code,{"error":err,"method":method,"warning":warn,"stepup":stepup_status(cfg)})
                    now=datetime.now(timezone.utc)
                    with store.lock:
                        store.db.execute(
                          "INSERT INTO patch_consents(device_key,device,scope,ask_reboot,maintenance_window,granted_by,granted_at,reconfirm_at,revoked_at,once_consumed)"
                          " VALUES(?,?,?,?,?,?,?,?,?,0) ON CONFLICT(device_key) DO UPDATE SET device=excluded.device,scope=excluded.scope,"
                          "ask_reboot=excluded.ask_reboot,maintenance_window=excluded.maintenance_window,granted_by=excluded.granted_by,"
                          "granted_at=excluded.granted_at,reconfirm_at=excluded.reconfirm_at,revoked_at='',once_consumed=0",
                          (device.casefold(),device,scope,1 if body.get("ask_reboot",True) else 0,
                           str(body.get("maintenance_window",""))[:80],actor,
                           now.isoformat(timespec="seconds"),
                           (now+timedelta(days=90)).isoformat(timespec="seconds"),""))
                        store.db.commit()
                    label=agent_label(store,device,str(body.get("device_ip","")))
                    audit(store,actor,"patch.consent.granted",f"agent={label} scope={scope} method={method} ask_reboot={bool(body.get('ask_reboot',True))}")
                    log_agent_action(store,device,"consent_granted","completed",f"Patch consent for {label}: {scope.replace('_',' ')} (approved by {actor}, re-confirm in 90 days)",actor=actor,consent_scope=scope,device_ip=str(body.get("device_ip","")),detail={"agent_label":label,"ask_reboot":bool(body.get("ask_reboot",True)),"maintenance_window":str(body.get("maintenance_window",""))[:80]})
                    return self._send(200,{"ok":True,"agent_label":label,"method":method,"warning":warn,"message":f"Consent saved for {label}: {scope.replace('_',' ')}. Re-confirm in 90 days; revoke anytime."+(" "+warn if warn else "")})
                if u.path == "/api/patch/run":
                    scope=body.get("scope") if body.get("scope") in ("security","all","apps") else "security"
                    if not device: return self._send(400,{"error":"device required"})
                    _crow=patch_consent_row(store,device)
                    ok,err,method,warn,code=_elevated("always_consent" if (_crow and str(_crow.get("scope","")).startswith("always")) else "once_patch")
                    if not ok:
                        audit(store,actor,"patch.run.stepup_failed",f"device={device} scope={scope} method={method}")
                        return self._send(code,{"error":err,"method":method,"warning":warn,"stepup":stepup_status(cfg)})
                    cok,cerr=consent_covers(patch_consent_row(store,device),scope)
                    label=agent_label(store,device,str(body.get("device_ip","")))
                    if not cok:
                        audit(store,actor,"patch.run.no_consent",f"agent={label} scope={scope}: {cerr}")
                        log_agent_action(store,device,"patch","blocked",f"Patch blocked for {label}: {cerr}",actor=actor,device_ip=str(body.get("device_ip","")),detail={"agent_label":label,"scope":scope,"error":cerr})
                        return self._send(403,{"error":cerr,"agent_label":label})
                    try: cid=int(body.get("case_id") or 0) or None
                    except Exception: cid=None
                    try: _free=float(body["disk_free_gb"]) if body.get("disk_free_gb") not in (None,"") else None
                    except Exception: _free=None
                    r=run_patch_sample(store,cfg,device,scope,actor,cid,cfg_path,
                                       ip=str(body.get("device_ip","")),
                                       platform=body.get("platform","linux"),disk_free_gb=_free)
                    r["stepup_method"]=method; r["warning"]=warn
                    _done = bool(r.get("ok"))
                    notify_event(store,cfg,"patch_done" if _done else "patch_failed",
                        f"Patch {'done (sample)' if _done else 'failed/blocked'} — {label}",
                        str(r.get("plain") or r.get("error") or "Patch job finished. See Agent Actions."),
                        {"device":device,"scope":scope,"case_id":r.get("case_id"),"sample":True},
                        dedupe_key=f"patch-{r.get('id') or r.get('job_uid') or device}",
                        case_id=r.get("case_id"),device=device,actor=actor)
                    if _done:
                        ticketing_event(store,cfg,"job_complete",
                            str(r.get("plain") or "Agent job complete. See Agent Actions."),
                            {"device":device,"scope":scope,"case_id":r.get("case_id"),"sample":True},
                            case_id=r.get("case_id"),device=device,actor=actor,
                            dedupe_key=f"ticket-job-{r.get('id') or r.get('job_uid') or device}")
                    if r.get("reboot_required"):
                        notify_event(store,cfg,"action_needed",f"Action Needed — reboot confirmation for {label}",
                            "Patch finished (sample) and a reboot is waiting for your confirmation in Action Needed. Nothing reboots until you confirm.",
                            {"device":device,"case_id":r.get("case_id")},
                            dedupe_key=f"reboot-{r.get('id')}",case_id=r.get("case_id"),device=device,actor=actor)
                    return self._send(200,r)
                if u.path == "/api/patch/reboot-snooze":
                    try: jid=int(body.get("job_id") or body.get("id") or 0)
                    except Exception: jid=0
                    r=snooze_reboot(store,jid,body.get("choice",""),actor)
                    return self._send(200 if r.get("ok") else 400,r)
                if u.path == "/api/patch/reboot-consent":
                    ok,err,method,warn,code=_elevated("reboot")
                    if not ok:
                        audit(store,actor,"patch.reboot.stepup_failed",f"job={body.get('job_id')} method={method}")
                        return self._send(code,{"error":err,"method":method,"warning":warn,"stepup":stepup_status(cfg)})
                    try: jid=int(body.get("job_id") or body.get("id") or 0)
                    except Exception: jid=0
                    r=run_reboot_sample(store,cfg,jid,actor,cfg_path)
                    r["stepup_method"]=method; r["warning"]=warn
                    return self._send(200 if r.get("ok") else 400,r)
            if u.path == "/api/device-aliases":
                payload=body if isinstance(body,dict) else {}
                r=set_device_alias(store,payload.get("ip",""),payload.get("alias",""),
                                   (self._session() or {}).get("user","admin"))
                if r.get("ok"):
                    audit(store,(self._session() or {}).get("user","admin"),"device_alias",
                          f"{r['ip']} alias set to {r['alias'] or '(removed)'}")
                    _STATS_CACHE.update(at=0.0,data=None)
                return self._send(200 if r.get("ok") else 400, r)
            if u.path == "/api/cases/from-event":
                try: eid=int(body.get("event_id",0))
                except Exception: eid=0
                rows=store.query("SELECT * FROM events WHERE id=?",(eid,)) if eid else []
                if not rows: return self._send(404,{"error":"event not found"})
                r=create_case_from_event(store,rows[0],str(body.get("assignee","")))
                if not r.get("duplicate"):
                    notify_event(store,cfg,"case_created",f"Case #{r.get('id')} created",
                        str(r.get("title") or "New case")+" — open KirraWatch > Cases to review.",
                        {"case_id":r.get("id")},dedupe_key=f"case-{r.get('id')}-created",case_id=r.get("id"))
                    ticketing_event(store,cfg,"case_created",str(r.get("title") or "New case"),
                        {"case_id":r.get("id")},case_id=r.get("id"),dedupe_key=f"ticket-case-{r.get('id')}-created")
                return self._send(200,r)
            if u.path == "/api/cases/checklist":
                cid=int(body.get("id",0) or 0)
                try: idx=int(body.get("index",-1))
                except Exception: idx=-1
                rows=store.query("SELECT checklist FROM cases WHERE id=?",(cid,)) if cid else []
                if not rows: return self._send(404,{"error":"case not found"})
                try: items=json.loads(rows[0].get("checklist") or "[]")
                except Exception: items=[]
                if idx<0 or idx>=len(items): return self._send(400,{"error":"checklist item not found"})
                items[idx]["done"]=bool(body.get("done"))
                now=datetime.now(timezone.utc).isoformat(timespec="seconds")
                with store.lock:
                    store.db.execute("UPDATE cases SET checklist=?,updated=? WHERE id=?",(json.dumps(items),now,cid))
                    store.db.execute("INSERT INTO case_notes(case_id,created,kind,text) VALUES(?,?,?,?)",
                      (cid,now,"checklist",("Checklist done: " if items[idx]["done"] else "Checklist reopened: ")+str(items[idx].get("text",""))))
                    store.db.commit()
                return self._send(200,{"ok":True,"checklist":items})
            if u.path == "/api/cases":
                title=str(body.get("title","")).strip()
                if not title: return self._send(400,{"error":"title required"})
                with store.lock:
                    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
                    sev=body.get("severity","medium")
                    if sev not in ("low","medium","high","critical"): sev="medium"
                    cur=store.db.execute("INSERT INTO cases(created,updated,title,severity,status,assignee,notes,event_ref,due,evidence,source,device,category,event_fingerprint,checklist) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (now,now,title,sev,"open",body.get("assignee",""),body.get("notes",""),body.get("event_ref",""),body.get("due",""),body.get("evidence",""),body.get("source",""),body.get("device",""),body.get("category",""),body.get("event_fingerprint",""),json.dumps(body.get("checklist") or [])))
                    cid=cur.lastrowid
                    store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
                      (cid,now,body.get("assignee",""),"created","Case created. "+str(body.get("notes",""))))
                    store.db.commit()
                notify_event(store,cfg,"case_created",f"Case #{cid} created",title+" — open KirraWatch > Cases to review.",
                    {"case_id":cid,"severity":sev},dedupe_key=f"case-{cid}-created",case_id=cid)
                ticketing_event(store,cfg,"case_created",title,{"case_id":cid,"severity":sev},
                    case_id=cid,severity=sev,dedupe_key=f"ticket-case-{cid}-created")
                return self._send(200,{"ok":True,"id":cid})
            if u.path == "/api/cases/status":
                with store.lock:
                    now=datetime.now(timezone.utc).isoformat(timespec="seconds"); cid=int(body.get("id",0))
                    _st=str(body.get("status","open"))
                    store.db.execute("UPDATE cases SET status=?,updated=?,closed_at=?,closed_by=? WHERE id=?",
                      (_st,now,now if _st in HANDLED_CASE_STATUSES else "",
                       str(body.get("actor","")) if _st in HANDLED_CASE_STATUSES else "",cid))
                    store.db.execute("INSERT INTO case_notes(case_id,created,kind,text) VALUES(?,?,?,?)",
                      (cid,now,"status","Status changed to "+str(body.get("status","open"))))
                    store.db.commit()
                if str(body.get("status",""))=="closed":
                    notify_event(store,cfg,"case_closed",f"Case #{cid} closed",
                        "Case closed in KirraWatch. Resolution and evidence stay in the case timeline.",
                        {"case_id":cid},dedupe_key=f"case-{cid}-closed-{now[:10]}",case_id=cid)
                    ticketing_event(store,cfg,"case_closed","Case closed in KirraWatch. Resolution and evidence stay in the case timeline.",
                        {"case_id":cid},case_id=cid,dedupe_key=f"ticket-case-{cid}-closed-{now[:10]}")
                return self._send(200,{"ok":True})
            if u.path == "/api/cases/update":
                cid=int(body.get("id",0)); now=datetime.now(timezone.utc).isoformat(timespec="seconds")
                fields={k:str(body[k]) for k in ("assignee","status","severity","due","evidence","resolution","device","source","category") if k in body}
                if not cid or not fields: return self._send(400,{"error":"id and field required"})
                with store.lock:
                    store.db.execute("UPDATE cases SET "+", ".join(f"{k}=?" for k in fields)+",updated=? WHERE id=?",
                      (*fields.values(),now,cid))
                    store.db.execute("INSERT INTO case_notes(case_id,created,kind,text) VALUES(?,?,?,?)",
                      (cid,now,"update","Updated: "+", ".join(f"{k}={v}" for k,v in fields.items())))
                    store.db.commit()
                return self._send(200,{"ok":True})
            if u.path == "/api/cases/note":
                cid=int(body.get("id",0)); text=str(body.get("text","")).strip()
                if not cid or not text: return self._send(400,{"error":"id and text required"})
                with store.lock:
                    now=datetime.now(timezone.utc).isoformat(timespec="seconds")
                    store.db.execute("INSERT INTO case_notes(case_id,created,author,kind,text) VALUES(?,?,?,?,?)",
                      (cid,now,str(body.get("author","")),"note",text))
                    store.db.execute("UPDATE cases SET updated=? WHERE id=?",(now,cid)); store.db.commit()
                return self._send(200,{"ok":True})

            if u.path in ("/api/notifications/settings","/api/notifications/test","/api/notifications/weekly/send-now"):
                if not self._admin_session():
                    return self._send(403,{"error":"Admin only: sign in as the KirraWatch admin first."},
                        headers={"Cache-Control":"no-store"})
                actor=(self._session() or {}).get("username","")
                if u.path == "/api/notifications/settings":
                    secret_change = bool((body.get("email") or {}).get("password") or (body.get("email") or {}).get("clear_password")
                        or (body.get("telegram") or {}).get("bot_token") or (body.get("telegram") or {}).get("clear_bot_token")
                        or (body.get("webhook") or {}).get("secret") or (body.get("webhook") or {}).get("clear_secret"))
                    method = ""
                    if secret_change:
                        info=stepup_info(body.get("elevation_token",""),actor)
                        if info: method=info.get("method","")
                        else:
                            ok,err,method,warn=verify_stepup(cfg,actor,body.get("password",""),body.get("totp",""),
                                typed_username=body.get("username",""),client_ip=self.client_address[0])
                            if not ok:
                                audit(store,actor,"notifications.secret_change.stepup_failed",f"method={method}")
                                return self._send(401,{"error":"Confirm it's you to change a notification secret: "+err,
                                    "method":method,"warning":warn,"stepup":stepup_status(cfg)},
                                    headers={"Cache-Control":"no-store"})
                    changed,pub = save_notifications(cfg, body, cfg_path)
                    audit(store,actor,"notifications.settings.changed",
                          "changed: "+(", ".join(changed) if changed else "settings (no secret)")+(f" method={method}" if method else ""))
                    return self._send(200,{"ok":True,"changed":changed,"notifications":pub,
                        "message":"Notifications saved."+(" Secret(s) encrypted: "+", ".join(changed)+"." if changed else "")},
                        headers={"Cache-Control":"no-store"})
                if u.path == "/api/notifications/test":
                    channel=str(body.get("channel",""))
                    if channel not in NOTIFY_CHANNELS:
                        return self._send(400,{"error":"channel must be email, telegram or webhook"})
                    if not _channel_ready(cfg,channel):
                        return self._send(400,{"error":f"{channel.title()} is not ready — turn it on and fill every field, save, then test."})
                    ids=notify_event(store,cfg,"test",f"KirraWatch {channel} test",
                        "This is a test from KirraWatch. If you can read this, notifications work. No action needed.",
                        {"test":True,"channel":channel},dedupe_key="test-"+secrets.token_hex(4),
                        actor=actor,channels=[channel],force=True)
                    rows=store.query("SELECT status,last_error FROM notification_queue WHERE id=?",(ids[0],)) if ids else []
                    st=rows[0]["status"] if rows else "not queued"
                    if st=="sent":
                        return self._send(200,{"ok":True,"message":f"{channel.title()} test sent — check your inbox/chat. Logged in Agent Actions."})
                    return self._send(502,{"ok":False,"error":(rows[0]["last_error"] if rows else "Test was not queued."),
                        "message":"Test will retry automatically; see Agent Actions for detail."})
                ids=send_weekly_report(store,cfg,actor=actor,
                    force_channels=[k for k in NOTIFY_CHANNELS if _channel_ready(cfg,k)])
                if not ids:
                    return self._send(400,{"error":"No notification channel is ready — set up email, Telegram or webhook first."})
                return self._send(200,{"ok":True,"queued":ids,
                    "message":f"Weekly report queued/sent on {len(ids)} channel(s) with PDF where supported. See Agent Actions."})
            if u.path == "/api/os-logs/import":
                os_kind=_os_norm(body.get("os","other")); device=str(body.get("device",""))[:160]
                if isinstance(body.get("events"), list):
                    r=ingest_os_logs(store, body["events"], device, os_kind, source="OS Logs import")
                else:
                    items=parse_mobile_import(str(body.get("text",""))[:2000000], os_kind, device)
                    r=ingest_os_logs(store, items, device, os_kind,
                        source="OS Logs import ("+OS_LABELS[os_kind]+")", limit=2000)
                audit(store,(self._session() or {}).get("username",""),"os_logs.import",
                      f"os={os_kind} device={device} stored={r['stored']}")
                return self._send(200, {"ok":True, **r,
                    "honest": ("Live agent capture" if os_kind in ("windows","linux","macos")
                               else "Import/health only — mobile sandbox does not stream full system logs live")})
            if u.path in ("/api/ticketing/settings","/api/ticketing/test","/api/ticketing/weekly/send-now"):
                if not self._admin_session():
                    return self._send(403,{"error":"Admin only: sign in as the KirraWatch admin first."},
                        headers={"Cache-Control":"no-store"})
                actor=(self._session() or {}).get("username","")
                if u.path == "/api/ticketing/settings":
                    pub=save_ticketing(cfg, body, cfg_path)
                    audit(store,actor,"ticketing.settings.changed","recipients="+str(len(pub["recipients"])))
                    return self._send(200,{"ok":True,"ticketing":pub,"message":"Ticketing saved."},
                        headers={"Cache-Control":"no-store"})
                if u.path == "/api/ticketing/test":
                    if not ticketing_cfg(cfg).get("enabled"):
                        return self._send(400,{"error":"Turn ticketing on and save first, then test."})
                    ids=ticketing_event(store,cfg,"job_complete",
                        "Test from KirraWatch — if your ticketing system received this, ticketing works. No action needed.",
                        {"test":True},device="demo-device",actor=actor,
                        dedupe_key="ticket-test-"+secrets.token_hex(4),force=True)
                    if not ids:
                        return self._send(400,{"error":"No ticketing channel ready — email needs Notifications SMTP on + recipients; webhook needs a URL."})
                    rows=store.query("SELECT status,last_error FROM notification_queue WHERE id=?",(ids[0],))
                    st=rows[0]["status"] if rows else "not queued"
                    if st=="sent":
                        return self._send(200,{"ok":True,"message":"Ticketing test sent — check your ticketing system. Logged in Agent Actions."})
                    return self._send(502,{"ok":False,"error":(rows[0]["last_error"] if rows else "not queued"),
                        "message":"Test will retry automatically; see Agent Actions."})
                ids=send_ticketing_weekly(store,cfg,actor=actor,force=True)
                if not ids:
                    return self._send(400,{"error":"Ticketing not ready — turn it on, add recipients/webhook, save, then send."})
                return self._send(200,{"ok":True,"queued":ids,
                    "message":f"Weekly OS logs queued/sent on {len(ids)} ticketing channel(s). See Agent Actions."})
            if u.path in ("/api/apps/status","/api/apps/action","/api/agent/rescan","/api/postinstall/preview","/api/postinstall/push","/api/patch-machine/preview","/api/patch-machine/push","/api/alerts/disposition",
                          "/api/alerts/suppressions/remove",
                          "/api/forwarder/settings","/api/forwarder/test"):
                actor=(self._session() or {}).get("username","") or str(body.get("actor",""))
                if u.path == "/api/postinstall/preview":
                    return self._send(200, postinstall_preview(body.get("form") or body))
                if u.path == "/api/patch-machine/preview":
                    r=patch_machine_preview(body.get("form") or body)
                    return self._send(200 if r.get("ok") else 400,r)
                if u.path in ("/api/postinstall/push","/api/patch-machine/push"):
                    if not self._admin_session():
                        return self._send(403,{"error":"Admin only: sign in as the KirraWatch admin first."})
                    if not body.get("confirm"):
                        return self._send(400,{"error":"Preview first, then tick confirm to send this command to the agent."})
                    info=stepup_info(body.get("elevation_token",""),actor)
                    if not info:
                        ok,err,method,warn=verify_stepup(cfg,actor,body.get("password",""),
                            body.get("totp",""),typed_username=body.get("username",""),
                            client_ip=self.client_address[0])
                        if not ok:
                            audit(store,actor,"postinstall.stepup_failed",f"method={method}")
                            return self._send(401,{"error":"Confirm it's you to push Post-Install: "+err,
                                "method":method,"warning":warn,"stepup":stepup_status(cfg)},
                                headers={"Cache-Control":"no-store"})
                        audit(store,actor,"postinstall.stepup_ok",f"method={method}")
                    if u.path == "/api/patch-machine/push":
                        r=queue_patch_machine(store,body.get("device",""),body.get("form") or {},actor)
                    else:
                        r=queue_postinstall(store,body.get("device",""),body.get("form") or {},actor)
                    return self._send(200 if r.get("ok") else 400,r)
                if u.path == "/api/agent/rescan":
                    r=request_rescan(store,body.get("device",""),actor,
                                     str(body.get("kind","both")))
                    return self._send(200 if r.get("ok") else 400,r)
                if u.path == "/api/apps/status":
                    r=app_status_action(store,body.get("id"),str(body.get("status","")),actor,
                                        str(body.get("note","")))
                    return self._send(200 if r.get("ok") else 400,r)
                if u.path == "/api/apps/action":
                    if not self._admin_session():
                        return self._send(403,{"error":"Admin only: sign in as the KirraWatch admin first."})
                    kind=str(body.get("action","")).strip().lower()
                    if kind in APP_STEPUP_KINDS:
                        if not body.get("confirm"):
                            return self._send(400,{"error":"Confirm this exact app action first (tick/confirm in the Action menu)."})
                        info=stepup_info(body.get("elevation_token",""),actor)
                        if not info:
                            ok,err,method,warn=verify_stepup(cfg,actor,body.get("password",""),
                                body.get("totp",""),typed_username=body.get("username",""),
                                client_ip=self.client_address[0])
                            if not ok:
                                audit(store,actor,"apps.action.stepup_failed",f"kind={kind} method={method}")
                                return self._send(401,{"error":"Confirm it's you for app "+kind+": "+err,
                                    "method":method,"warning":warn,"stepup":stepup_status(cfg)},
                                    headers={"Cache-Control":"no-store"})
                            audit(store,actor,"apps.action.stepup_ok",f"kind={kind} method={method}")
                    r=app_action(store,cfg,body.get("id"),kind,actor,
                                 consent=str(body.get("consent","")),cfg_path=cfg_path)
                    return self._send(200 if r.get("ok") else 400,r)
                if u.path == "/api/alerts/disposition":
                    r=alert_disposition(store,cfg,str(body.get("action","")),actor,
                        case_id=body.get("case_id") or body.get("id"),
                        event_id=body.get("event_id"),rule=str(body.get("rule","")),
                        device=str(body.get("device","")),category=str(body.get("category","")),
                        scope=str(body.get("scope","")),
                        expiry_days=int(body.get("expiry_days") or 30),
                        reason=str(body.get("reason","")))
                    return self._send(200 if r.get("ok") else 400,r)
                if u.path == "/api/alerts/suppressions/remove":
                    r=suppression_remove(store,body.get("id"),actor)
                    return self._send(200 if r.get("ok") else 404,r)
                if not self._admin_session():
                    return self._send(403,{"error":"Admin only: sign in as the KirraWatch admin first."},
                        headers={"Cache-Control":"no-store"})
                if u.path == "/api/forwarder/settings":
                    secret_change=any(isinstance(d,dict) and (d.get("secret") or d.get("clear_secret"))
                                      for d in body.get("destinations") or [])
                    if secret_change:
                        info=stepup_info(body.get("elevation_token",""),actor)
                        if not info:
                            ok,err,method,warn=verify_stepup(cfg,actor,body.get("password",""),
                                body.get("totp",""),typed_username=body.get("username",""),
                                client_ip=self.client_address[0])
                            if not ok:
                                audit(store,actor,"forwarder.secret_change.stepup_failed",f"method={method}")
                                return self._send(401,{"error":"Confirm it's you to change a forwarder secret: "+err,
                                    "method":method,"warning":warn,"stepup":stepup_status(cfg)},
                                    headers={"Cache-Control":"no-store"})
                    pub=save_forwarder(cfg,body,cfg_path)
                    audit(store,actor,"forwarder.settings.changed",
                          f"enabled={pub['enabled']} destinations={len(pub['destinations'])}")
                    log_agent_action(store,"","log_forwarder_settings","completed",
                        f"Log Forwarder settings saved by {actor}: {len(pub['destinations'])} destination(s), "
                        f"{'on' if pub['enabled'] else 'off'}. Receive once, fan-out to many SIEM/SOC.",
                        actor=actor,sample=False,detail={"destinations":[d.get("name") for d in pub["destinations"]]})
                    return self._send(200,{"ok":True,"forwarder":pub,
                        "message":"Log Forwarder saved. Send a test to each destination."},
                        headers={"Cache-Control":"no-store"})
                r=forwarder_test(store,cfg,str(body.get("destination_id") or body.get("id") or ""),actor)
                return self._send(200 if r.get("ok") else 502,r)
            if u.path == "/api/config":
                for k in ("retention_days","webhook_url"):
                    if k in body: cfg[k]=body[k]
                if "alerts" in body: cfg["alerts"]={**cfg.get("alerts",{}),**body["alerts"]}
                if "threat_intel" in body:
                    cfg["threat_intel"]={**cfg.get("threat_intel",{}),**body["threat_intel"]}; set_intel(cfg)
                if "integrations" in body: cfg["integrations"]=body["integrations"]
                saved=save_config(cfg,cfg_path) if cfg_path else False
                return self._send(200,{"ok":True,"saved":saved,"message":"Settings saved."})
            w = cfg.setdefault("wazuh", dict(DEFAULT_CONFIG["wazuh"]))
            if u.path == "/api/wazuh/install":
                if body.get("manager_host"):
                    w["manager_host"] = str(body["manager_host"]).strip()
                try:
                    result = install_wazuh(cfg, run_docker=not demo)
                    saved = save_config(cfg, cfg_path) if cfg_path else False
                except Exception as e:
                    return self._send(500, {"error": f"install failed: {e}"})
                return self._send(200, {"ok": True, "docker": result["docker"], "saved": saved,
                    "message": f"Wazuh configured. Docker: {result['docker']}. {result['warning']}"})
            if u.path == "/api/wazuh/settings":
                if body.get("generate_agent_token") or body.get("agent_token"):
                    if not self._admin_session():
                        return self._send(403, {"error":"Admin only: sign in as the KirraWatch admin before changing the agent token."})
                    if not _check_pw(str(body.get("password","")), cfg.get("admin") or {}):
                        return self._send(401, {"error":"Admin password did not match. The agent token was not changed."})
                if "manager_host" in body:
                    w["manager_host"] = str(body["manager_host"]).strip()
                if "forward_enabled" in body:
                    w["forward_enabled"] = bool(body["forward_enabled"])
                if body.get("forward_host"):
                    w["forward_host"] = str(body["forward_host"]).strip()
                if body.get("forward_port"):
                    w["forward_port"] = int(body["forward_port"])
                if "receive_enabled" in body:
                    w["receive_enabled"] = bool(body["receive_enabled"])
                if body.get("webhook_token"):
                    w["webhook_token"] = str(body["webhook_token"]).strip()
                if body.get("generate_webhook_token"):
                    w["webhook_token"] = secrets.token_urlsafe(24)
                if body.get("agent_token"):
                    cfg.setdefault("agent",{})["token"] = str(body["agent_token"]).strip()
                if body.get("generate_agent_token"):
                    cfg.setdefault("agent",{})["token"] = secrets.token_urlsafe(24)
                try:
                    saved = save_config(cfg, cfg_path) if cfg_path else False
                except Exception as e:
                    return self._send(500, {"error": f"could not save config (read-only?): {e}"})
                resp={"ok": True, "saved": saved, "message": "Wazuh settings saved."}
                if body.get("generate_webhook_token"): resp["webhook_token"]=w.get("webhook_token","")
                if body.get("generate_agent_token"): resp["agent_token"]=(cfg.get("agent",{}) or {}).get("token","")
                return self._send(200, resp)
            if u.path == "/api/wazuh/receiver-test":
                sample={"rule":{"level":7,"description":"KirraWatch Wazuh receiver test alert","groups":["syscheck"]},
                        "agent":{"id":"000","name":"wazuh-manager","ip":"127.0.0.1"},
                        "syscheck":{"path":"/etc/hosts","event":"modified"},
                        "full_log":"KirraWatch receiver test — safe to ignore"}
                n=ingest_payload(store,json.dumps(sample).encode(),"wazuh")
                return self._send(200,{"ok":True,"received":n,
                    "message":"Test Wazuh alert stored. Overview should now show a Wazuh source card (device wazuh-manager)."})
            if u.path == "/api/wazuh/test":
                ev = {"vendor": "kirrawatch", "action": "info", "src_ip": "192.0.2.10",
                      "dst_ip": "192.0.2.50", "src_port": 12345, "dst_port": 443,
                      "protocol": "TCP", "country": "", "threat": "",
                      "message": "KirraWatch Wazuh forwarding test", "raw": ""}
                try:
                    if demo:
                        return self._send(200, {"ok": True, "message": "Demo: would send " + format_syslog_cef(ev)})
                    fwd = FORWARDER or WazuhForwarder(cfg)
                    msg = fwd.send_one(ev)
                    return self._send(200, {"ok": True, "message": f"Test event sent to {w.get('forward_host')}:{w.get('forward_port')} - {msg}"})
                except Exception as e:
                    return self._send(500, {"error": f"test send failed: {e}"})
            return self._send(404, {"error": "not found"})
    return H

def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    if path and os.path.exists(path):
        with open(path) as f:
            user = json.load(f)
        cfg.update({k: v for k, v in user.items() if k not in ("alerts", "wazuh", "agent", "auth", "threat_intel", "integrations", "notifications", "ingestion", "log_forwarder")})
        cfg["alerts"] = {**DEFAULT_CONFIG["alerts"], **user.get("alerts", {})}
        cfg["wazuh"] = {**DEFAULT_CONFIG["wazuh"], **user.get("wazuh", {})}
        cfg["agent"] = {**DEFAULT_CONFIG["agent"], **user.get("agent", {})}
        cfg["auth"] = {**DEFAULT_CONFIG["auth"], **user.get("auth", {})}
        cfg["threat_intel"] = {**DEFAULT_CONFIG["threat_intel"], **user.get("threat_intel", {})}
        cfg["integrations"] = {**DEFAULT_CONFIG["integrations"], **user.get("integrations", {})}
        cfg["tls"] = {**DEFAULT_CONFIG["tls"], **user.get("tls", {})}
        cfg["security"] = {**DEFAULT_CONFIG["security"], **user.get("security", {})}
        cfg["kirranas_sso"] = {**DEFAULT_CONFIG["kirranas_sso"], **user.get("kirranas_sso", {})}
        cfg["notifications"] = _deep_merge(DEFAULT_CONFIG["notifications"], user.get("notifications") or {})
        cfg["ingestion"] = {**DEFAULT_CONFIG["ingestion"], **(user.get("ingestion") or {})}
        cfg["log_forwarder"] = _deep_merge(DEFAULT_CONFIG["log_forwarder"], user.get("log_forwarder") or {})
        if user.get("admin"): cfg["admin"] = user["admin"]
        if user.get("setup_done"): cfg["setup_done"] = True
    return cfg

def main():
    ap = argparse.ArgumentParser(description="KirraWatch SIEM dashboard")
    ap.add_argument("--config", default=os.path.join(BASE, "config.json"))
    ap.add_argument("--demo", action="store_true", help="seed sample universal log events")
    ap.add_argument("--port", type=int)
    ap.add_argument("--syslog-port", type=int)
    ap.add_argument("--hash-password", help="print pbkdf2 hash for config auth.password_hash and exit")
    args = ap.parse_args()
    if args.hash_password:
        print(hash_password(args.hash_password)); return
    cfg = load_config(args.config); set_intel(cfg)
    if args.port:
        cfg["web_port"] = args.port
    if args.syslog_port:
        cfg["syslog_port"] = args.syslog_port
    db_path = cfg["db_path"]
    if not os.path.isabs(db_path):
        db_path = os.path.join(BASE, db_path)
    if args.demo and os.path.exists(db_path):
        os.remove(db_path)
    store = Store(db_path)
    if args.demo:
        seed_demo(store)
        print("demo events seeded")
    store.prune(cfg.get("retention_days", 30))
    cfg["_ingest_guard"]=IngestGuard(cfg)
    if cfg.get("syslog_udp", True):
        threading.Thread(target=syslog_udp, args=(store, cfg["syslog_port"], cfg), daemon=True).start()
    if cfg.get("syslog_tcp", True):
        threading.Thread(target=syslog_tcp, args=(store, cfg["syslog_port"], cfg), daemon=True).start()
    if cfg.get("netflow_enabled", True) and not args.demo:
        threading.Thread(target=netflow_udp, args=(store, cfg.get("netflow_port",2055),
                         cfg.get("netflow_flush_seconds",15), cfg), daemon=True).start()
    _ing=cfg.get("ingestion",{}) or {}
    if _ing.get("sflow_enabled",True) and not args.demo:
        threading.Thread(target=sflow_udp, args=(store,int(_ing.get("sflow_port",6343)),cfg), daemon=True).start()
    if _ing.get("snmp_trap_enabled",True) and not args.demo:
        threading.Thread(target=snmp_trap_udp, args=(store,int(_ing.get("snmp_trap_port",1162)),cfg), daemon=True).start()
    def housekeeping():
        seen = set()
        while True:
            time.sleep(300)
            store.prune(cfg.get("retention_days", 30))
            alerts = compute_alerts(store, cfg)
            fresh = [a for a in alerts if a["detail"] not in seen]
            seen.update(a["detail"] for a in alerts)
            fire_webhook(cfg.get("webhook_url", ""), fresh)
            for a in fresh:
                if a.get("severity") in ("critical","high"):
                    notify_event(store,cfg,"critical_alert","KirraWatch critical alert: "+str(a.get("rule","")),
                        str(a.get("detail",""))+" Open KirraWatch > Overview > Investigate.",
                        {"alert":a},dedupe_key="alert-"+hashlib.sha256(str(a.get("detail","")).encode()).hexdigest()[:16])
                    ticketing_event(store,cfg,"critical",str(a.get("detail","")),
                        {"alert":a},severity="critical",
                        dedupe_key="ticket-alert-"+hashlib.sha256(str(a.get("detail","")).encode()).hexdigest()[:16])
            try: maybe_send_weekly(store,cfg,args.config)
            except Exception as e: print("weekly notify failed:",e,file=sys.stderr)
            try: maybe_send_ticketing_weekly(store,cfg,args.config)
            except Exception as e: print("weekly ticketing failed:",e,file=sys.stderr)
            try: process_notification_queue(store,cfg)
            except Exception as e: print("notification queue failed:",e,file=sys.stderr)
            try: process_forward_queue(store,cfg)
            except Exception as e: print("log forwarder queue failed:",e,file=sys.stderr)
    threading.Thread(target=housekeeping, daemon=True).start()
    global FORWARDER
    if not args.demo:
        FORWARDER = LogForwarder(store, cfg)
        if cfg.get("wazuh", {}).get("forward_enabled"):
            print(f"Wazuh forwarding on -> {cfg['wazuh'].get('forward_host')}:{cfg['wazuh'].get('forward_port')} (syslog/CEF)")
    handler=make_handler(store, cfg, cfg_path=args.config, demo=args.demo)
    tls=cfg.get("tls") or {}
    if tls.get("enabled",True) and not args.demo:
        try:
            info=ensure_tls(cfg,args.config)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version=ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(info["cert"],info["key"])
            https=ThreadingHTTPServer(("0.0.0.0",info["https_port"]),handler)
            https.socket=ctx.wrap_socket(https.socket,server_side=True)
            threading.Thread(target=https.serve_forever,daemon=True).start()
            print(f"KirraWatch HTTPS https://{info['hostname']}:{info['https_port']}/ CA /kirrawatch-ca.crt SHA256 {info['ca_fingerprint_sha256']}")
        except Exception as e: print(f"WARNING: HTTPS failed ({e}); HTTP only")
    print(f"KirraWatch http://0.0.0.0:{cfg['web_port']}/ (browsers redirect HTTPS; agent ingest stays) syslog :{cfg['syslog_port']} netflow/ipfix :{cfg.get('netflow_port',2055)} sflow :{(cfg.get('ingestion') or {}).get('sflow_port',6343)} snmp-trap :{(cfg.get('ingestion') or {}).get('snmp_trap_port',1162)} — LAN only, never port-forward")
    ThreadingHTTPServer(("0.0.0.0", cfg["web_port"]),handler).serve_forever()

if __name__ == "__main__":
    main()
