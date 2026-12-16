import { approved, keepPlans } from './approvals.js';
import { randomUUID, createHash } from 'node:crypto';
import { EC2Client, DescribeImagesCommand, DescribeSubnetsCommand, DescribeSecurityGroupsCommand, DescribeKeyPairsCommand, DescribeInstancesCommand, RunInstancesCommand } from '@aws-sdk/client-ec2';

const OWNER = '099720109477';
const INSTALLER = 'https://cdn.vodia.net/builds/install-linux.sh';
const plans = keepPlans(new Map());
const locks = new Set();
const idPattern = /^(?:i-[a-f0-9]{8}|i-[a-f0-9]{17})$/;

export function validateNetwork({subnet, group, keyName}) {
  if (subnet?.State !== 'available' || !subnet?.VpcId || !subnet?.SubnetId) throw new Error('Selected subnet is unavailable.');
  if (group?.VpcId !== subnet.VpcId || !group?.GroupId) throw new Error('Security group and subnet must be in the same VPC.');
  const permissions = group.IpPermissions || [];
  for (const port of [22,80,443]) {
    if (!permissions.some(p => (p.IpProtocol === 'tcp' || p.IpProtocol === '-1') && (p.IpProtocol === '-1' || (p.FromPort <= port && p.ToPort >= port)) && (p.IpRanges || []).some(r => r.CidrIp))) {
      throw new Error(`Selected security group must allow TCP ${port} from an IPv4 CIDR. Review its source range before approval.`);
    }
  }
  if (!keyName) throw new Error('Select an SSH key pair for recovery access.');
}

export function selectUbuntuImage(images) {
  const eligible = (images || []).filter(i => i.OwnerId === OWNER && i.State === 'available' && i.Architecture === 'x86_64' && i.VirtualizationType === 'hvm' &&
    /^ubuntu\/images\/hvm-ssd(?:-gp3)?\/ubuntu-noble-24\.04-amd64-server-/.test(i.Name || '') && !(i.ProductCodes || []).length);
  eligible.sort((a,b) => String(b.CreationDate || '').localeCompare(String(a.CreationDate || '')));
  if (!eligible.length) throw new Error('No verified Canonical Ubuntu 24.04 LTS AMI was found in this region.');
  return eligible[0];
}

async function officialInstallerHash(fetcher) {
  const response = await fetcher(INSTALLER, {signal:AbortSignal.timeout(10000)});
  if (!response.ok || new URL(response.url).protocol !== 'https:' || new URL(response.url).hostname !== 'cdn.vodia.net') throw new Error('Official Vodia installer download failed.');
  const bytes = Buffer.from(await response.arrayBuffer());
  if (!bytes.length || bytes.length > 1024*1024) throw new Error('Unexpected Vodia installer size.');
  return createHash('sha256').update(bytes).digest('hex');
}

export function userData(hash) {
  if (!/^[a-f0-9]{64}$/.test(hash)) throw new Error('Invalid installer digest.');
  return `#!/bin/bash\nset -Eeuo pipefail\numask 077\nexec >>/var/log/vodia-install.log 2>&1\necho "Starting official Vodia installer $(date -u)"\ncurl -fsSL --retry 3 '${INSTALLER}' -o /root/install-vodia.sh\necho '${hash}  /root/install-vodia.sh' | sha256sum -c -\nbash /root/install-vodia.sh\necho "Installer finished $(date -u)"\n`;
}

export function createUbuntuPocWorkflow({connection, clientFor, identityFor, audit, fetcher = fetch, now = Date.now}) {
  async function context(input,extra) {
    const c = connection({customerId:input.customerId},extra,['MSP_ADMIN','CUSTOMER_ADMIN']);
    if (!c.customerId || !c.access?.identity?.subject) throw new Error('Authenticated customer administrator and saved AWS deployment connection required.');
    const identity = await identityFor(c.roleArn,c.externalId);
    if (!/^\d{12}$/.test(identity.account || '') || !String(identity.arn || '').includes(':assumed-role/VodiaMCPDeploymentRole/')) throw new Error('AWS deployment role identity could not be verified.');
    return {...c, actor:c.access.identity.subject, account:identity.account, client:clientFor(c.roleArn,c.externalId,input.region)};
  }
  async function lookup(client, input) {
    const [s,g,k] = await Promise.all([
      client.send(new DescribeSubnetsCommand({SubnetIds:[input.subnetId]})),
      client.send(new DescribeSecurityGroupsCommand({GroupIds:[input.securityGroupId]})),
      client.send(new DescribeKeyPairsCommand({KeyNames:[input.keyName]}))
    ]);
    const subnet=s.Subnets?.[0],group=g.SecurityGroups?.[0];
    validateNetwork({subnet,group,keyName:k.KeyPairs?.[0]?.KeyName});
    return {subnet,group};
  }
  async function duplicate(client,p) {
    const result=await client.send(new DescribeInstancesCommand({Filters:[
      {Name:'tag:ManagedBy',Values:['VodiaMCP']},
      {Name:'tag:VodiaMspCustomerId',Values:[p.customerId]},
      {Name:'tag:Name',Values:[p.name]},
      {Name:'instance-state-name',Values:['pending','running','stopping','stopped']}
    ]}));
    if ((result.Reservations||[]).some(r=>(r.Instances||[]).length)) throw new Error('A managed instance with this customer and name already exists.');
  }
  function params(p) {
    const tags=[{Key:'Name',Value:p.name},{Key:'ManagedBy',Value:'VodiaMCP'},
      {Key:'VodiaMspCustomerId',Value:p.customerId},{Key:'VodiaDeploymentMode',Value:'ManualInstallPOC'},
      {Key:'VodiaDeploymentId',Value:p.deploymentId}];
    return {ImageId:p.imageId,InstanceType:'t3.medium',MinCount:1,MaxCount:1,KeyName:p.keyName,
      NetworkInterfaces:[{DeviceIndex:0,SubnetId:p.subnetId,Groups:[p.securityGroupId],AssociatePublicIpAddress:true,DeleteOnTermination:true}],
      MetadataOptions:{HttpTokens:'required',HttpEndpoint:'enabled'},
      BlockDeviceMappings:[{DeviceName:p.rootDevice,Ebs:{VolumeSize:30,VolumeType:'gp3',Encrypted:true,DeleteOnTermination:true}}],
      TagSpecifications:[{ResourceType:'instance',Tags:tags},{ResourceType:'volume',Tags:tags}],
      UserData:Buffer.from(userData(p.installerSha256)).toString('base64')};
  }
  return {
    async plan(input,extra) {
      for(const [id,p] of plans) if(p.expires <= now()) plans.delete(id);
      if(plans.size >= 100) throw new Error('Too many pending plans. Wait for plans to expire.');
      const c=await context(input,extra);
      await lookup(c.client,input);
      await duplicate(c.client,input);
      const images=await c.client.send(new DescribeImagesCommand({Owners:[OWNER],Filters:[
        {Name:'name',Values:['ubuntu/images/hvm-ssd*/ubuntu-noble-24.04-amd64-server-*']},
        {Name:'architecture',Values:['x86_64']},{Name:'state',Values:['available']}
      ]}));
      const image=selectUbuntuImage(images.Images);
      const p={...input,actor:c.actor,account:c.account,planId:randomUUID(),deploymentId:'vdp_'+randomUUID().replaceAll('-',''),
        imageId:image.ImageId,imageName:image.Name,rootDevice:image.RootDeviceName || '/dev/sda1',
        installerSha256:await officialInstallerHash(fetcher),expires:now()+15*60*1000};
      p.confirmation=`APPROVE UBUNTU PBX ${p.name} IN ${p.region}`;
      try { await c.client.send(new RunInstancesCommand({...params(p),DryRun:true})); }
      catch(e) { if(e.name!=='DryRunOperation' && !/DryRunOperation/.test(String(e.message))) throw e; }
      plans.set(p.planId,p);
      return {planId:p.planId,confirmation:p.confirmation,expiresAt:new Date(p.expires).toISOString(),
        account:p.account,region:p.region,name:p.name,subnetId:p.subnetId,securityGroupId:p.securityGroupId,
        keyName:p.keyName,imageId:p.imageId,imageName:p.imageName,instanceType:'t3.medium',storageGiB:30,
        installerSha256:p.installerSha256,dryRunVerified:true,marketplaceSubscriptionRequired:false,changesMade:false};
    },
    async apply(input,extra) {
      const p=plans.get(input.planId);
      if(!p || p.expires <= now()) throw new Error('Ubuntu plan expired or already used. Create a new plan.');
      if(p.customerId!==input.customerId || p.region!==input.region || p.confirmation!==input.confirmation) throw new Error('Customer, region, or approval does not match the plan.');
      const c=await context(p,extra);
      if(c.actor!==p.actor || c.account!==p.account) throw new Error('Administrator or AWS account changed. Create a new plan.');
      const key=p.account+':'+p.region+':'+p.customerId+':'+p.name;
      if(locks.has(key)) throw new Error('Deployment already in progress.');
      locks.add(key);
      try {
        await lookup(c.client,p);
        await duplicate(c.client,p);
        const images=await c.client.send(new DescribeImagesCommand({ImageIds:[p.imageId]}));
        if(selectUbuntuImage(images.Images).ImageId!==p.imageId) throw new Error('Ubuntu AMI changed. Create a new plan.');
        if(await officialInstallerHash(fetcher)!==p.installerSha256) throw new Error('Official installer changed. Create a new plan.');
        await c.client.send(new RunInstancesCommand({...params(p),DryRun:true})).catch(e=>{if(e.name!=='DryRunOperation' && !/DryRunOperation/.test(String(e.message))) throw e;});
        // Consume before the first write. ClientToken makes a retried AWS request idempotent.
        plans.delete(p.planId);
        const result=await approved(c.client).send(new RunInstancesCommand({...params(p),ClientToken:'vodia-ubuntu-'+p.planId.replaceAll('-','')}));
        const instanceId=result.Instances?.[0]?.InstanceId;
        if(!idPattern.test(instanceId||'')) throw new Error('AWS launch returned no verified instance ID. Inspect EC2 before any retry.');
        audit('aws_ubuntu_poc_apply',{customerId:p.customerId,region:p.region,instanceId,account:p.account});
        return {instanceId,region:p.region,customerId:p.customerId,account:p.account,deploymentId:p.deploymentId,
          installation:'User data started; check /var/log/vodia-install.log on the instance for completion and initial credentials.',
          sshUser:'ubuntu',keyName:p.keyName,changesMade:true};
      }finally{locks.delete(key);}
    }
  };
}

export function registerUbuntuPocTools(server,ctx,deps) {
  const {z,toolOutputSchema,scopedSuccess,scopedAudit,failure}=ctx;
  const flow=createUbuntuPocWorkflow({...deps,audit:scopedAudit});
  const scope={customerId:z.string().uuid(),region:z.string().regex(/^[a-z]{2}(?:-[a-z]+)+-\d$/)};
  server.registerTool('aws_ubuntu_poc_plan',{title:'Plan Ubuntu Vodia installation',description:'Customer AWS deployment role; Canonical Ubuntu 24.04 AMI and official Vodia installer. EC2 DryRun; no Marketplace agreement required.',inputSchema:{...scope,name:z.string().regex(/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/),subnetId:z.string().regex(/^subnet-[a-f0-9]+$/),securityGroupId:z.string().regex(/^sg-[a-f0-9]+$/),keyName:z.string().min(1).max(255)},outputSchema:toolOutputSchema,annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:true}},async(input,extra)=>{try{return scopedSuccess(await flow.plan(input,extra),{operation:'AWS_UBUNTU_POC_PLAN',readOnly:true},'Review the EC2 plan and enter the exact approval to launch.');}catch(e){return failure(e,'Ubuntu PBX plan');}});
  server.registerTool('aws_ubuntu_poc_apply',{title:'Launch Ubuntu Vodia installation',description:'Launch the reviewed customer EC2 plan with exact approval. EC2 charges apply; Vodia license is separate.',inputSchema:{...scope,planId:z.string().uuid(),confirmation:z.string().min(1)},outputSchema:toolOutputSchema,annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:true}},async(input,extra)=>{try{return scopedSuccess(await flow.apply(input,extra),{operation:'AWS_UBUNTU_POC_APPLY',readOnly:false},'Ubuntu EC2 instance launched; Vodia installation runs in cloud-init.');}catch(e){return failure(e,'Ubuntu PBX launch');}});
}
