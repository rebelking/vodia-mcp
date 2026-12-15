import { Resolver } from 'node:dns/promises';
import tls from 'node:tls';
import { isIP } from 'node:net';

export function normalizeHost(value) {
  const host=String(value||'').trim().toLowerCase().replace(/\.$/,'');
  if(host.length>253 || !host.includes('.') || isIP(host) || !host.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))) throw new Error('Enter a tenant hostname only, without https://, a port or a path.');
  return host;
}
export function publicIpv4(ip) {
  if(isIP(ip)!==4) return false;
  const [a,b,c]=ip.split('.').map(Number);
  return !(a===0 || a===10 || a===127 || a>=224 || (a===100 && b>=64 && b<=127) ||
    (a===169 && b===254) || (a===172 && b>=16 && b<=31) ||
    (a===192 && (b===168 || b===0 || (b===88 && c===99))) ||
    (a===198 && (b===18 || b===19 || (b===51 && c===100))) || (a===203 && b===0 && c===113));
}
export function assertOwnedInstance(instance, customerId, productCode) {
  const tags=new Map((instance?.Tags||[]).map(t=>[t.Key,t.Value]));
  if(tags.get('VodiaMspCustomerId')!==customerId || tags.get('ManagedBy')!=='VodiaMCP') throw new Error('PBX_CUSTOMER_MISMATCH: this instance is not tagged for the selected customer.');
  if(!(instance.ProductCodes||[]).some(c=>c.ProductCodeId===productCode)) throw new Error('PBX_PRODUCT_MISMATCH: Marketplace product was not verified.');
  if(instance.State?.Name!=='running') throw new Error('PBX_NOT_RUNNING: start the selected PBX before checking DNS.');
  if(!publicIpv4(instance.PublicIpAddress||'')) throw new Error('PBX_PUBLIC_IP_REQUIRED: selected PBX has no supported public IPv4.');
}
export async function resolvePublic(host, server) {
  const resolver=new Resolver({timeout:3000,tries:1});
  resolver.setServers([server]);
  const timer=setTimeout(()=>resolver.cancel(),4500);
  try{return {server,addresses:await resolver.resolve4(host)};}
  catch(e){return {server,addresses:[],error:String(e.code||'DNS_FAILED')};}
  finally{clearTimeout(timer);}
}
export function checkTls(host, ip, port) {
  return new Promise(resolve=>{
    let socket,done=false;
    const finish=result=>{if(done)return;done=true;clearTimeout(timer);socket?.destroy();resolve({port,...result});};
    const timer=setTimeout(()=>finish({ok:false,error:'TLS_TIMEOUT'}),6000);
    try {
      // Dial only the verified EC2 public IP. SNI and hostname verification use
      // the selected tenant hostname; no DNS rebinding or redirects are followed.
      socket=tls.connect({host:ip,port,servername:host,rejectUnauthorized:true,minVersion:'TLSv1.2',
        checkServerIdentity:(_name,cert)=>tls.checkServerIdentity(host,cert)},()=>{
        const cert=socket.getPeerCertificate();
        finish({ok:socket.authorized,subjectAltName:cert.subjectaltname||null,
          validTo:cert.valid_to||null,fingerprint256:cert.fingerprint256||null,
          protocol:socket.getProtocol()});
      });
      socket.on('error',e=>finish({ok:false,error:String(e.code||'TLS_FAILED')}));
    } catch(e){finish({ok:false,error:String(e.code||'TLS_FAILED')});}
  });
}
export async function inspectReadiness({hostname,expectedIp},deps={}) {
  const host=normalizeHost(hostname);
  if(!publicIpv4(expectedIp)) throw new Error('Unsupported public IPv4.');
  const resolve=deps.resolvePublic||resolvePublic,probe=deps.checkTls||checkTls;
  const dns=await Promise.all(['1.1.1.1','8.8.8.8'].map(server=>resolve(host,server)));
  const dnsVerified=dns.every(r=>!r.error && r.addresses.length>0 && r.addresses.every(ip=>ip===expectedIp));
  const certificates=dnsVerified?await Promise.all([443,5061].map(port=>probe(host,expectedIp,port))):[];
  const blockers=[];
  if(!dnsVerified) blockers.push('Public DNS must resolve only to the selected EC2 public IPv4 on both resolvers.');
  for(const c of certificates)if(!c.ok)blockers.push(`TLS ${c.port} did not pass hostname/trust validation: ${c.error||'NOT_AUTHORIZED'}`);
  return {hostname:host,expectedIp,dns,dnsVerified,certificates,blockers,
    dnsProviderRequested:'customer-managed',dnsProviderOwnershipVerified:false,
    networkReady:dnsVerified && certificates.length===2 && certificates.every(c=>c.ok),
    microsoftTenantVerified:false,pbxApiConnected:false,teamsConfigured:false,
    checkedAt:new Date().toISOString(),changesMade:false};
}
export function registerPostdeployReadiness(server,ctx,readInstance) {
  const {z,toolOutputSchema,scopedSuccess,failure}=ctx;
  server.registerTool('vodia_check_postdeploy_readiness',{
    title:'Check deployed PBX DNS and Teams certificates',
    description:'Read-only: verify customer-owned EC2 instance, public tenant DNS and HTTPS/SIP TLS certificates. Does not create DNS, authenticate PBX APIs or configure Microsoft Teams.',
    inputSchema:{customerId:z.string().uuid(),region:z.string().regex(/^[a-z]{2}(?:-[a-z]+)+-\d$/),
      instanceId:z.string().regex(/^i-(?:[a-f0-9]{8}|[a-f0-9]{17})$/),hostname:z.string().min(3).max(253)},
    outputSchema:toolOutputSchema,annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:true}
  },async(input,extra)=>{
    try {
      const instance=await readInstance(input,extra);
      const result=await inspectReadiness({hostname:input.hostname,expectedIp:instance.PublicIpAddress});
      return scopedSuccess({...result,customerId:input.customerId,region:input.region,instanceId:instance.InstanceId},
        {operation:'VODIA_POSTDEPLOY_READINESS',readOnly:true},result.networkReady?
          'DNS and certificate checks passed. Customer Microsoft sign-in and tenant checks are next.':'DNS or certificate checks need attention.');
    }catch(e){return failure(e,'Vodia post-deployment readiness');}
  });
}
