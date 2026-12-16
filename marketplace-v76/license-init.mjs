import { approved } from "../approvals.js";
// VODIA_LICENSE_MANAGER_INIT_HELPER_V79_R4
// Narrow one-time bootstrap for the AWS License Manager core service-linked role.
// Uses the customer credentials supplied by Vodia MCP. It does not purchase Marketplace
// products, launch EC2, modify agreements, or infer PBX deployment capacity.

const SERVICE_NAME = "license-manager.amazonaws.com";
const ROLE_NAME = "AWSServiceRoleForAWSLicenseManagerRole";

function normalizeAwsError(error) {
  return {
    name:String(error?.name || error?.code || "AWS_ERROR"),
    message:String(error?.message || error),
    requestId:error?.$metadata?.requestId || null,
    httpStatusCode:error?.$metadata?.httpStatusCode || null
  };
}

function alreadyExists(error) {
  const e=normalizeAwsError(error);
  return e.name==="EntityAlreadyExists" ||
    e.name==="EntityAlreadyExistsException" ||
    /already exists|has been taken/i.test(e.message);
}

export async function initializeLicenseManagerServiceRole({credentials, sdk}) {
  sdk ||= await import("@aws-sdk/client-iam");
  const client=new sdk.IAMClient({region:"us-east-1",credentials});
  try {
    const out=await approved(client).send(new sdk.CreateServiceLinkedRoleCommand({
      AWSServiceName:SERVICE_NAME,
      Description:"AWS License Manager core service-linked role initialized by Vodia MCP."
    }));
    return {
      ok:true,
      created:true,
      alreadyExisted:false,
      serviceName:SERVICE_NAME,
      roleName:out?.Role?.RoleName || ROLE_NAME,
      roleArn:out?.Role?.Arn || null
    };
  } catch(error) {
    if (alreadyExists(error)) {
      return {
        ok:true,
        created:false,
        alreadyExisted:true,
        serviceName:SERVICE_NAME,
        roleName:ROLE_NAME,
        roleArn:null
      };
    }
    const e=normalizeAwsError(error);
    const err=new Error(e.message);
    err.name=e.name;
    err.requestId=e.requestId;
    err.httpStatusCode=e.httpStatusCode;
    throw err;
  }
}
