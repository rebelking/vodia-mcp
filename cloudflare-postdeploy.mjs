import { keepPlans } from './approvals.js';
import { randomUUID } from 'node:crypto';
import { normalizeHost, publicIpv4 } from './postdeploy-readiness.mjs';
export function createDnsWorkflow({authorize,readInstance,cloudflare,now=Date.now}) {
  const plans=keepPlans(new Map()),locks=new Set();
  async function context(input,extra) {
    const actor=await authorize(input,extra);
    if(!actor)throw new Error('Authenticated MSP administrator required.');
    const instance=await readInstance(input,extra);
    if(!publicIpv4(instance.PublicIpAddress))throw new Error('Public instance IPv4 required.');
    const status=await cloudflare.getCloudflareIntegrationStatus();
    if(!status.configured || !status.zoneId)throw new Error('Connect Cloudflare in the Control Center first.');
    return {actor,instance,status};
  }
  async function conflict(name) {
    const result=await cloudflare.listSavedCloudflareDnsRecords({name});
    if(!Array.isArray(result.records))throw new Error('Cloudflare record lookup failed.');
    if(result.records.some(r=>String(r.name).toLowerCase().replace(/\.$/,'')===name))throw new Error('Hostname already has DNS records. Choose a new test hostname; existing records are not overwritten.');
  }
  return {
    async plan(input,extra) {
      const c=await context(input,extra),hostname=normalizeHost(input.hostname),zone=normalizeHost(c.status.domain);
      if(!hostname.endsWith('.'+zone))throw new Error('Choose a subdomain inside the connected Cloudflare zone: '+zone);
      await conflict(hostname);
      for(const [id,p] of plans)if(p.expires<=now())plans.delete(id);
      if(plans.size>=200)throw new Error('Too many pending plans. Wait five minutes.');
      const plan={customerId:input.customerId,region:input.region,instanceId:input.instanceId,hostname,
        expectedIp:c.instance.PublicIpAddress,zone,zoneId:c.status.zoneId,actor:c.actor,expires:now()+900000,planId:randomUUID()};
      plan.confirmation=`CREATE DNS ${hostname} ${plan.expectedIp}`;
      plans.set(plan.planId,plan);
      const {actor,expires,...view}=plan;
      return {...view,expiresAt:new Date(expires).toISOString(),type:'A',proxied:false,ttl:1,changesMade:false};
    },
    async apply(input,extra) {
      const p=plans.get(input.planId);
      if(!p || p.expires<=now())throw new Error('DNS plan expired or already used. Preview again.');
      if(['customerId','region','instanceId'].some(k=>input[k]!==p[k]))throw new Error('DNS plan does not match selected PBX.');
      const c=await context(input,extra);
      if(c.actor!==p.actor)throw new Error('DNS plan belongs to a different administrator.');
      if(input.confirmation!==p.confirmation)throw new Error('DNS confirmation does not match.');
      if(c.instance.PublicIpAddress!==p.expectedIp || c.status.zoneId!==p.zoneId || normalizeHost(c.status.domain)!==p.zone)throw new Error('Instance IP or Cloudflare zone changed. Preview again.');
      const key=p.zoneId+':'+p.hostname;
      if(locks.has(key))throw new Error('DNS creation already in progress.');
      locks.add(key);
      try {
        // Consume before any asynchronous write path so repeated clicks cannot replay it.
        if(plans.get(input.planId)!==p)throw new Error('DNS plan already used.');
        plans.delete(input.planId);
        await conflict(p.hostname);
        const result=await cloudflare.createSavedCloudflareARecord({name:p.hostname,ipv4:p.expectedIp,ttl:1,proxied:false,
          comment:'Vodia MCP proof of concept '+p.customerId+' '+p.instanceId});
        if(result?.verified!==true || result.record?.name!==p.hostname || result.record?.content!==p.expectedIp || result.record?.proxied!==false || result.record?.type!=='A')throw new Error('DNS write returned an unverified result. Inspect Cloudflare before retrying; a record may exist.');
        return {customerId:p.customerId,region:p.region,instanceId:p.instanceId,hostname:p.hostname,expectedIp:p.expectedIp,
          record:result.record,changesMade:true,verified:true,pbxApiConnected:false,tenantCreated:false,teamsConfigured:false};
      }finally{locks.delete(key);}
    }
  };
}
export function registerCloudflarePostdeploy(server,ctx,deps) {
  const {z,toolOutputSchema,scopedSuccess,scopedAudit,failure}=ctx,flow=createDnsWorkflow(deps);
  const scope={customerId:z.string().uuid(),region:z.string().regex(/^[a-z]{2}(?:-[a-z]+)+-\d$/),instanceId:z.string().regex(/^i-(?:[a-f0-9]{8}|[a-f0-9]{17})$/)};
  for(const operation of ['plan','apply'])server.registerTool('vodia_'+operation+'_postdeploy_dns',{
    title:operation==='plan'?'Preview Cloudflare test DNS':'Create Cloudflare test DNS',
    description:'MSP administrator only. Uses the saved shared Cloudflare test zone and the selected customer-owned EC2 public IP. Creates DNS only; no PBX tenant or Teams changes.',
    inputSchema:{...scope,...(operation==='plan'?{hostname:z.string().min(3).max(253)}:{planId:z.string().uuid(),confirmation:z.string().min(1).max(400)})},
    outputSchema:toolOutputSchema,annotations:{readOnlyHint:operation==='plan',destructiveHint:false,openWorldHint:true}
  },async(input,extra)=>{try{
    const result=await flow[operation](input,extra);
    scopedAudit('vodia_'+operation+'_postdeploy_dns',{customerId:input.customerId,instanceId:input.instanceId,hostname:result.hostname,changesMade:result.changesMade});
    return scopedSuccess(result,{operation:'CLOUDFLARE_POSTDEPLOY_'+operation.toUpperCase()},operation==='plan'?'Review the DNS record, then create it.':'DNS record created and read-back verified. Configure the tenant on this PBX before certificate checks.');
  }catch(e){return failure(e,'Cloudflare post-deployment DNS');}});
}
