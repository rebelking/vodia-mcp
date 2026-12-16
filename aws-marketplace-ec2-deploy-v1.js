import { approved, keepPlans } from "./approvals.js";
import { registerUbuntuPocTools } from "./ubuntu-poc-deploy.mjs";
import { registerCloudflarePostdeploy } from "./cloudflare-postdeploy.mjs";
import * as postdeployCloudflare from "./cloudflare-integration.js";
import { registerPostdeployReadiness, assertOwnedInstance } from "./postdeploy-readiness.mjs";
// VODIA_MARKETPLACE_BACKEND_V76
import { purchaseError, readLicenseEvidence } from "./marketplace-v76/license-read.mjs";
import { initializeLicenseManagerServiceRole } from "./marketplace-v76/license-init.mjs";
// VODIA_LICENSE_MANAGER_INIT_BACKEND_V79_R4
import { buildQuantityAmendment, selectAmendmentAgreement } from "./marketplace-v77/amend.mjs";
// VODIA_MARKETPLACE_AMEND_V77
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import { loadAwsConnectionProfile, resolveAwsConnection, sanitizeAwsConnectionProfile, saveAwsConnectionProfile } from "./aws-connection-profile-v1.js";
import { requireCustomerAccess, recordCommercialAudit } from "./msp-authz-v1.js";
import { resolveScopedAwsConnection } from "./msp-customer-connections-v1.js";
import { fromTemporaryCredentials } from "@aws-sdk/credential-providers";
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import {
  EC2Client,
  DescribeRegionsCommand,
  DescribeVpcsCommand,
  DescribeSubnetsCommand,
  DescribeSecurityGroupsCommand,
  DescribeKeyPairsCommand,
  DescribeInstanceTypesCommand,
  DescribeImagesCommand,
  DescribeInstancesCommand,
  DescribeInstanceStatusCommand,
  DescribeInstanceAttributeCommand,
  TerminateInstancesCommand,
  RunInstancesCommand,
  CreateSecurityGroupCommand,
  AuthorizeSecurityGroupIngressCommand,
  DeleteSecurityGroupCommand
} from "@aws-sdk/client-ec2";
import {
  MarketplaceDiscoveryClient,
  SearchListingsCommand,
  ListPurchaseOptionsCommand,
  GetOfferCommand,
  GetOfferTermsCommand,
  ListFulfillmentOptionsCommand
} from "@aws-sdk/client-marketplace-discovery";
import {
  MarketplaceAgreementClient,
  SearchAgreementsCommand,
  GetAgreementTermsCommand,
  CreateAgreementRequestCommand,
  AcceptAgreementRequestCommand
} from "@aws-sdk/client-marketplace-agreement";

const VODIA_MARKETPLACE_DEPLOYMENT_LEDGER = process.env.VODIA_MCP_MARKETPLACE_DEPLOYMENT_LEDGER || "/var/lib/vodia-mcp/aws-marketplace-deployments.json";
const AWS_DEPLOY_PLAN_TTL_MS = Number(process.env.VODIA_MCP_AWS_DEPLOY_PLAN_TTL_MS || 15 * 60 * 1000);
const AWS_DISCOVERY_REGION = process.env.VODIA_MCP_AWS_MARKETPLACE_DISCOVERY_REGION || "us-east-1";
const AWS_CONNECT_UI_URI = "ui://vodia/aws-connect/mcp-app.html";
const AWS_CONNECT_UI_HTML = process.env.VODIA_MCP_AWS_CONNECT_UI_HTML || "/opt/vodia-mcp/ui/aws-connect-app.html";
const REQUIRE_MSP_CUSTOMER_CONTEXT = String(process.env.VODIA_MSP_REQUIRE_CUSTOMER_CONTEXT || "").toLowerCase() === "true";
const deploymentPlans = keepPlans(new Map());
const deploymentLocks = new Set();
const terminationPlans = keepPlans(new Map());
const VODIA_TERMINATION_PLAN_TTL_MS = Number(process.env.VODIA_MCP_AWS_TERMINATION_PLAN_TTL_MS || 10 * 60 * 1000);
const marketplacePurchaseQuotes = keepPlans(new Map());
const AWS_MARKETPLACE_QUOTE_TTL_MS = Number(process.env.VODIA_MCP_AWS_MARKETPLACE_QUOTE_TTL_MS || 15 * 60 * 1000);

function resolveToolConnection({ customerId, roleArn, externalId }, extra, allowedRoles = ["MSP_ADMIN","CUSTOMER_ADMIN","OPERATOR","READ_ONLY"]) {
  if (customerId) {
    const access = requireCustomerAccess(extra, customerId, allowedRoles);
    const scoped = resolveScopedAwsConnection(customerId);
    return { ...scoped, customerId, access };
  }
  if (REQUIRE_MSP_CUSTOMER_CONTEXT) {
    throw new Error("CUSTOMER_CONTEXT_REQUIRED: select an MSP customer before using AWS tools.");
  }
  return { ...resolveAwsConnection(roleArn, externalId), customerId: null, access: null };
}

function customerCredentials(roleArn, externalId) {
  const connection = resolveAwsConnection(roleArn, externalId);
  if (!/^arn:aws:iam::\d{12}:role\/(?:[^/]+\/)*VodiaMCPDeploymentRole$/.test(connection.roleArn)) {
    throw new Error("INVALID_CUSTOMER_ROLE: roleArn must target a role named VodiaMCPDeploymentRole.");
  }
  return fromTemporaryCredentials({
    params: {
      RoleArn: connection.roleArn,
      ExternalId: connection.externalId,
      RoleSessionName: "vodia-mcp-deploy"
    }
  });
}

async function getCustomerIdentity(roleArn, externalId) {
  const credentials = customerCredentials(roleArn, externalId);
  const client = new STSClient({ region: AWS_DISCOVERY_REGION, credentials });
  const out = await client.send(new GetCallerIdentityCommand({}));
  return {
    account: out.Account || null,
    arn: out.Arn || null,
    userId: out.UserId || null
  };
}

function discoveryClient(roleArn, externalId) {
  return new MarketplaceDiscoveryClient({
    region: AWS_DISCOVERY_REGION,
    credentials: customerCredentials(roleArn, externalId)
  });
}

function agreementClient(roleArn, externalId) {
  return new MarketplaceAgreementClient({
    region: AWS_DISCOVERY_REGION,
    credentials: customerCredentials(roleArn, externalId)
  });
}

function ec2Client(roleArn, externalId, region) {
  return new EC2Client({
    region,
    credentials: customerCredentials(roleArn, externalId)
  });
}

async function searchVodiaListings(roleArn, externalId) {
  const client = discoveryClient(roleArn, externalId);
  const out = await client.send(new SearchListingsCommand({
    searchText: "Vodia",
    maxResults: 25,
    sortBy: "RELEVANCE",
    sortOrder: "DESCENDING"
  }));
  return out.listingSummaries || [];
}

async function getMarketplaceOffer(roleArn, externalId, productId, offerId) {
  const client = discoveryClient(roleArn, externalId);
  const options = await client.send(new ListPurchaseOptionsCommand({
    filters: [{ filterType: "PRODUCT_ID", filterValues: [productId] }],
    maxResults: 25
  }));

  let selectedOfferId = String(offerId || "").trim() || null;
  if (!selectedOfferId) {
    for (const option of options.purchaseOptions || []) {
      for (const entity of option.associatedEntities || []) {
        if (entity?.offer?.offerId) {
          selectedOfferId = entity.offer.offerId;
          break;
        }
      }
      if (selectedOfferId) break;
    }
  }

  if (!selectedOfferId) {
    return { productId, purchaseOptions: options.purchaseOptions || [], offer: null, terms: [] };
  }

  const [offer, terms, fulfillment] = await Promise.all([
    client.send(new GetOfferCommand({ offerId: selectedOfferId })),
    client.send(new GetOfferTermsCommand({ offerId: selectedOfferId, maxResults: 25 })),
    client.send(new ListFulfillmentOptionsCommand({ productId, maxResults: 50 }))
  ]);

  return {
    productId,
    selectedOfferId,
    purchaseOptions: options.purchaseOptions || [],
    offer,
    terms: terms.offerTerms || [],
    fulfillmentOptions: fulfillment.fulfillmentOptions || []
  };
}


function offerTermEntries(terms) {
  return (terms || []).map(wrapper => {
    const entry = Object.entries(wrapper || {})[0] || [];
    const [kind, value] = entry;
    return { kind, value: value || {} };
  }).filter(x => x.kind && x.value?.id);
}

function normalizeVodiaMarketplaceOffer(result) {
  const offer = result.offer || {};
  const entries = offerTermEntries(result.terms);
  const pricing = entries.find(x => x.kind === "configurableUpfrontPricingTerm")?.value || null;
  const support = entries.find(x => x.kind === "supportTerm")?.value || null;
  const legal = entries.find(x => x.kind === "legalTerm")?.value || null;
  const renewal = entries.find(x => x.kind === "renewalTerm")?.value || null;

  const plans = [];
  for (const rc of pricing?.rateCards || []) {
    for (const item of rc.rateCard || []) {
      plans.push({
        dimensionKey: item.dimensionKey,
        displayName: item.displayName || item.dimensionKey,
        description: item.description || null,
        unit: item.unit || null,
        price: item.price || null,
        currencyCode: pricing.currencyCode || null,
        selector: rc.selector || null,
        constraints: rc.constraints || null
      });
    }
  }

  const fulfillment = (result.fulfillmentOptions || []).map(x => {
    const ami = x?.amazonMachineImageFulfillmentOption;
    if (!ami) return null;
    return {
      type: ami.fulfillmentOptionType || null,
      displayName: ami.fulfillmentOptionDisplayName || ami.fulfillmentOptionName || null,
      version: ami.fulfillmentOptionVersion || null,
      operatingSystems: ami.operatingSystems || [],
      recommendedInstanceType: ami.recommendation?.instanceType || null,
      releaseNotes: ami.releaseNotes || null,
      usageInstructions: ami.usageInstructions || null
    };
  }).filter(Boolean);

  const availableOffers = [];
  const seenOffers = new Set();
  for (const option of result.purchaseOptions || []) {
    for (const entity of option.associatedEntities || []) {
      const candidate = entity?.offer;
      if (!candidate?.offerId || seenOffers.has(candidate.offerId)) continue;
      seenOffers.add(candidate.offerId);
      availableOffers.push({
        offerId: candidate.offerId,
        offerName: candidate.offerName || option.purchaseOptionName || candidate.offerId,
        purchaseOptionName: option.purchaseOptionName || null,
        purchaseOptionType: option.purchaseOptionType || null,
        seller: candidate.sellerOfRecord || option.sellerOfRecord || null,
        badges: option.badges || [],
        availableFromTime: option.availableFromTime || null,
        expirationTime: option.expirationTime || null
      });
    }
  }

  return {
    productId: result.productId,
    offerId: result.selectedOfferId || offer.offerId || null,
    agreementProposalId: offer.agreementProposalId || null,
    seller: offer.sellerOfRecord || null,
    pricingModel: offer.pricingModel || null,
    badges: offer.badges || [],
    availableOffers,
    plans,
    autoRenewAvailable: Boolean(renewal || (offer.badges || []).some(b => b?.badgeType === "AUTO_RENEW")),
    refundPolicy: support?.refundPolicy || null,
    legalDocuments: (legal?.documents || []).map(d => ({ type: d.type || null, url: d.url || null })),
    fulfillment
  };
}

function buildRequestedVodiaTerms(terms, { dimensionKey, quantity, selectorValue, autoRenew }) {
  const entries = offerTermEntries(terms);
  const pricingEntry = entries.find(x => x.kind === "configurableUpfrontPricingTerm");
  if (!pricingEntry) throw new Error("UNSUPPORTED_OFFER: configurable upfront pricing term was not found.");

  let selectedRateCard = null;
  let selectedDimension = null;
  for (const rc of pricingEntry.value.rateCards || []) {
    const selector = rc?.selector?.value;
    if (selectorValue && selector !== selectorValue) continue;
    const match = (rc.rateCard || []).find(d => d.dimensionKey === dimensionKey);
    if (match) {
      selectedRateCard = rc;
      selectedDimension = match;
      break;
    }
  }
  if (!selectedDimension || !selectedRateCard) {
    throw new Error(`INVALID_PLAN: dimension ${dimensionKey} is not available for selector ${selectorValue || "default"}.`);
  }

  const requested = [];
  for (const { kind, value } of entries) {
    if (kind === "configurableUpfrontPricingTerm") {
      requested.push({
        id: value.id,
        configuration: {
          configurableUpfrontPricingTermConfiguration: {
            selectorValue: selectedRateCard.selector?.value,
            dimensions: [{ dimensionKey, dimensionValue: quantity }]
          }
        }
      });
    } else if (kind === "renewalTerm") {
      requested.push({
        id: value.id,
        configuration: { renewalTermConfiguration: { enableAutoRenew: Boolean(autoRenew) } }
      });
    } else if (kind === "variablePaymentTerm") {
      throw new Error("UNSUPPORTED_OFFER: variable payment terms require an explicit approval strategy.");
    } else {
      requested.push({ id: value.id });
    }
  }

  return {
    requestedTerms: requested,
    selectedPlan: {
      dimensionKey,
      displayName: selectedDimension.displayName || dimensionKey,
      description: selectedDimension.description || null,
      unit: selectedDimension.unit || null,
      unitPrice: selectedDimension.price || null,
      currencyCode: pricingEntry.value.currencyCode || null,
      quantity,
      selectorValue: selectedRateCard.selector?.value || null,
      autoRenew: Boolean(autoRenew)
    }
  };
}

function cleanExpiredMarketplaceQuotes() {
  const now = Date.now();
  for (const [id, quote] of marketplacePurchaseQuotes.entries()) {
    if (quote.expiresAt <= now) marketplacePurchaseQuotes.delete(id);
  }
}

async function getAllAgreementTerms(client, agreementId) {
  const acceptedTerms = [];
  let nextToken;
  const seen = new Set();
  do {
    const out = await client.send(new GetAgreementTermsCommand({
      agreementId,
      ...(nextToken ? { nextToken } : {})
    }));
    acceptedTerms.push(...(out.acceptedTerms || []));
    nextToken = out.nextToken;
    if (nextToken && seen.has(nextToken)) throw new Error("Repeated agreement-term pagination token");
    seen.add(nextToken);
  } while (nextToken);
  return acceptedTerms;
}

async function prepareVodiaMarketplacePurchase(roleArn, externalId, input, customerContext = null) {
  const connection = { roleArn, externalId };
  const result = await getMarketplaceOffer(connection.roleArn, connection.externalId, input.productId, input.offerId);
  const view = normalizeVodiaMarketplaceOffer(result);
  const built = buildRequestedVodiaTerms(result.terms, input);
  const client = agreementClient(connection.roleArn, connection.externalId);
  const subscription = await checkSubscription(connection.roleArn, connection.externalId, input.productId);
  const sourceAgreement = selectAmendmentAgreement(subscription.agreements, input.sourceAgreementId || null);

  let intent = "NEW";
  let sourceAgreementId = null;
  let requestedTerms = built.requestedTerms;
  let quantityChange = {
    dimensionKey: built.selectedPlan.dimensionKey,
    additionalQuantity: built.selectedPlan.quantity,
    oldQuantity: 0,
    newQuantity: built.selectedPlan.quantity,
    selectorValue: built.selectedPlan.selectorValue,
    resultingDimensions: [{
      dimensionKey: built.selectedPlan.dimensionKey,
      dimensionValue: built.selectedPlan.quantity
    }]
  };
  let agreementRequest;

  if (sourceAgreement) {
    intent = "AMEND";
    sourceAgreementId = sourceAgreement.agreementId;
    const acceptedTerms = await getAllAgreementTerms(client, sourceAgreementId);
    const amendment = buildQuantityAmendment({
      acceptedTerms,
      dimensionKey: input.dimensionKey,
      additionalQuantity: input.quantity,
      selectorValue: input.selectorValue || null
    });
    requestedTerms = amendment.requestedTerms;
    quantityChange = amendment.quantityChange;
    agreementRequest = {
      clientToken: randomUUID(),
      intent,
      sourceAgreementIdentifier: sourceAgreementId,
      requestedTerms,
      taxConfiguration: { taxEstimation: "ENABLED" }
    };
  } else {
    if (!view.agreementProposalId) throw new Error("OFFER_PROPOSAL_ID_MISSING: Marketplace offer did not return an agreementProposalId.");
    agreementRequest = {
      clientToken: randomUUID(),
      intent,
      agreementProposalIdentifier: view.agreementProposalId,
      requestedTerms,
      taxConfiguration: { taxEstimation: "ENABLED" }
    };
  }

  let quote;
  try {
    quote = await approved(client).send(new CreateAgreementRequestCommand(agreementRequest));
  } catch (error) {
    throw purchaseError(error, intent === "AMEND" ? "CreateAgreementRequest AMEND" : "CreateAgreementRequest NEW");
  }
  if (!quote.agreementRequestId) throw new Error("QUOTE_UNVERIFIED: AWS returned no agreementRequestId.");

  cleanExpiredMarketplaceQuotes();
  const expiresAt = Date.now() + AWS_MARKETPLACE_QUOTE_TTL_MS;
  const charge = quote.chargeSummary || {};
  const amount = charge.newAgreementValueAfterTax || charge.newAgreementValue || built.selectedPlan.unitPrice || "AWS-calculated";
  const currency = charge.currencyCode || built.selectedPlan.currencyCode || "USD";
  const confirmation = intent === "AMEND"
    ? `AMEND VODIA ${built.selectedPlan.displayName} ADD ${quantityChange.additionalQuantity} FROM ${quantityChange.oldQuantity} TO ${quantityChange.newQuantity} FOR ${currency} ${amount}`
    : `ACCEPT VODIA ${built.selectedPlan.displayName} FOR ${currency} ${amount}`;

  marketplacePurchaseQuotes.set(quote.agreementRequestId, {
    agreementRequestId: quote.agreementRequestId,
    roleArn: connection.roleArn,
    externalId: connection.externalId,
    productId: input.productId,
    offerId: view.offerId,
    customerId: customerContext?.customerId || null,
    preparedBy: customerContext?.subject || null,
    intent,
    sourceAgreementId,
    selectedPlan: built.selectedPlan,
    quantityChange,
    confirmation,
    createdAt: Date.now(),
    expiresAt
  });

  return {
    agreementRequestId: quote.agreementRequestId,
    expiresAt: new Date(expiresAt).toISOString(),
    confirmation,
    intent,
    sourceAgreementId,
    product: view,
    selectedPlan: built.selectedPlan,
    quantityChange,
    chargeSummary: charge,
    changesMade: false
  };
}

async function acceptVodiaMarketplacePurchase(agreementRequestId, confirmation, extra) {
  cleanExpiredMarketplaceQuotes();
  const pending = marketplacePurchaseQuotes.get(agreementRequestId);
  if (!pending) throw new Error("QUOTE_NOT_FOUND_OR_EXPIRED: create a new Marketplace purchase quote.");
  if (confirmation !== pending.confirmation) {
    throw new Error(`CONFIRMATION_MISMATCH: exact confirmation required: ${pending.confirmation}`);
  }
  let commercialAccess = null;
  if (pending.customerId) {
    commercialAccess = requireCustomerAccess(extra, pending.customerId, ["MSP_ADMIN","CUSTOMER_ADMIN"]);
  } else if (REQUIRE_MSP_CUSTOMER_CONTEXT) {
    throw new Error("CUSTOMER_CONTEXT_REQUIRED: quote is not bound to an MSP customer.");
  }

  const client = agreementClient(pending.roleArn, pending.externalId);
  const out = await approved(client).send(new AcceptAgreementRequestCommand({ agreementRequestId }));
  if (!out.agreementId) throw new Error("AGREEMENT_ACCEPT_UNVERIFIED: AWS returned no agreementId.");

  marketplacePurchaseQuotes.delete(agreementRequestId);
  let audit = null;
  let auditError = null;
  if (pending.customerId) {
    try {
      audit = recordCommercialAudit(extra, {
        customerId: pending.customerId,
        action: pending.intent === "AMEND" ? "AWS_MARKETPLACE_ACCEPT_AMENDMENT" : "AWS_MARKETPLACE_ACCEPT_AGREEMENT",
        resource: out.agreementId,
        details: {
          productId: pending.productId,
          offerId: pending.offerId,
          plan: pending.selectedPlan?.displayName || pending.selectedPlan?.dimensionKey || null,
          agreementRequestId,
          intent: pending.intent || "NEW",
          sourceAgreementId: pending.sourceAgreementId || null,
          quantityChange: pending.quantityChange || null
        }
      });
    } catch (error) {
      // Never report the AWS purchase itself as failed merely because local audit persistence failed.
      auditError = String(error?.message || error);
    }
  }
  let subscriptionActive = false;
  try {
    const subscription = await checkSubscription(pending.roleArn, pending.externalId, pending.productId);
    subscriptionActive = Boolean(subscription.active);
  } catch {
    // Agreement acceptance succeeded. Subscription propagation can be checked separately.
  }
  return {
    agreementId: out.agreementId,
    productId: pending.productId,
    offerId: pending.offerId,
    customerId: pending.customerId || null,
    acceptedBy: commercialAccess?.identity?.subject || null,
    selectedPlan: pending.selectedPlan,
    intent: pending.intent || "NEW",
    sourceAgreementId: pending.sourceAgreementId || null,
    quantityChange: pending.quantityChange || null,
    subscriptionActive,
    audit,
    auditError,
    changesMade: true
  };
}

async function checkSubscription(roleArn, externalId, productId) {
  const client = agreementClient(roleArn, externalId);
  const agreements = [];
  let nextToken;
  const seen = new Set();
  do {
  const out = await client.send(new SearchAgreementsCommand({
    nextToken,
    catalog: "AWSMarketplace",
    maxResults: 50,
    filters: [
      { name: "PartyType", values: ["Acceptor"] },
      { name: "AgreementType", values: ["PurchaseAgreement"] },
      { name: "ResourceIdentifier", values: [productId] },
      { name: "Status", values: ["ACTIVE"] }
    ]
  }));
  agreements.push(...(out.agreementViewSummaries || []));
  nextToken = out.nextToken;
  if (nextToken && seen.has(nextToken)) throw new Error("Repeated agreement pagination token");
  seen.add(nextToken);
  } while (nextToken);
  return {
    productId,
    active: agreements.length > 0,
    agreements
  };
}

async function describeNetwork(roleArn, externalId, region) {
  const client = ec2Client(roleArn, externalId, region);
  const [vpcs, subnets, groups, keys] = await Promise.all([
    client.send(new DescribeVpcsCommand({})),
    client.send(new DescribeSubnetsCommand({})),
    client.send(new DescribeSecurityGroupsCommand({})),
    client.send(new DescribeKeyPairsCommand({}))
  ]);
  const preferredInstanceTypes = [
    "t3.micro",
    "t3.small",
    "t3.medium",
    "t3.large",
    "c7i-flex.large",
    "m7i-flex.large"
  ];
  const freePlanEligible = new Set(["t3.micro", "t3.small", "c7i-flex.large", "m7i-flex.large"]);
  let instanceTypes = [];
  let instanceTypesWarning = null;
  try {
    const types = await client.send(new DescribeInstanceTypesCommand({
      Filters: [{ Name: "instance-type", Values: preferredInstanceTypes }]
    }));
    const order = new Map(preferredInstanceTypes.map((name, index) => [name, index]));
    instanceTypes = (types.InstanceTypes || [])
      .filter(t => (t.ProcessorInfo?.SupportedArchitectures || []).includes("x86_64"))
      .map(t => ({
        instanceType: t.InstanceType,
        vcpus: t.VCpuInfo?.DefaultVCpus || null,
        memoryMiB: t.MemoryInfo?.SizeInMiB || null,
        currentGeneration: Boolean(t.CurrentGeneration),
        freePlanEligible: freePlanEligible.has(t.InstanceType),
        recommended: t.InstanceType === "t3.medium"
      }))
      .sort((a, b) => (order.get(a.instanceType) ?? 999) - (order.get(b.instanceType) ?? 999));
  } catch (error) {
    instanceTypesWarning = `Instance-type discovery failed: ${error?.message || String(error)}`;
  }
  return {
    region,
    instanceTypes,
    instanceTypesWarning,
    vpcs: (vpcs.Vpcs || []).map(v => ({
      vpcId: v.VpcId,
      cidrBlock: v.CidrBlock,
      isDefault: v.IsDefault,
      state: v.State,
      tags: v.Tags || []
    })),
    subnets: (subnets.Subnets || []).map(s => ({
      subnetId: s.SubnetId,
      vpcId: s.VpcId,
      availabilityZone: s.AvailabilityZone,
      cidrBlock: s.CidrBlock,
      mapPublicIpOnLaunch: s.MapPublicIpOnLaunch,
      availableIpAddressCount: s.AvailableIpAddressCount,
      state: s.State,
      tags: s.Tags || []
    })),
    securityGroups: (groups.SecurityGroups || []).map(g => ({
      groupId: g.GroupId,
      groupName: g.GroupName,
      vpcId: g.VpcId,
      description: g.Description
    })),
    keyPairs: (keys.KeyPairs || []).map(k => ({
      keyName: k.KeyName,
      keyPairId: k.KeyPairId,
      keyFingerprint: k.KeyFingerprint
    }))
  };
}

const VODIA_EXACT_MARKETPLACE_AMI_V71 = true;

function expectedVodiaMarketplaceAmiName(productId) {
  const id=String(productId || "").trim();
  if (!id) throw new Error("MARKETPLACE_PRODUCT_ID_REQUIRED: Vodia Marketplace product ID is required.");
  return "Vodia-marketplace-"+id;
}
function marketplaceCodesForImage(image) {
  return (image?.ProductCodes || []).filter(p => p?.ProductCodeType === "marketplace" && p?.ProductCodeId);
}
function verifyExactVodiaMarketplaceImage(image, input) {
  if (!image?.ImageId) throw new Error("MARKETPLACE_AMI_UNVERIFIED: EC2 returned no image ID.");
  const expectedName=expectedVodiaMarketplaceAmiName(input.productId);
  if (image.Name !== expectedName) throw new Error("MARKETPLACE_AMI_NAME_MISMATCH: expected "+expectedName+", got "+(image.Name || "unnamed")+".");
  const codes=marketplaceCodesForImage(image);
  if (!codes.length) throw new Error("NOT_MARKETPLACE_AMI: "+image.ImageId+" has no Marketplace product code.");
  if (input.productCode && !codes.some(p => p.ProductCodeId === input.productCode)) throw new Error("PRODUCT_CODE_MISMATCH: "+image.ImageId+" is not associated with "+input.productCode+".");
  if (image.Architecture !== "x86_64") throw new Error("MARKETPLACE_AMI_ARCHITECTURE_MISMATCH: expected x86_64.");
  if (image.State !== "available") throw new Error("MARKETPLACE_AMI_NOT_AVAILABLE: "+image.ImageId+" is not available.");
  return image;
}
async function resolveMarketplaceAmi(client, input) {
  const expectedName=expectedVodiaMarketplaceAmiName(input.productId);
  const code=String(input.productCode || process.env.VODIA_AWS_MARKETPLACE_PRODUCT_CODE || "").trim();
  if (!code) throw new Error("MARKETPLACE_PRODUCT_CODE_REQUIRED: configure VODIA_AWS_MARKETPLACE_PRODUCT_CODE.");
  if (input.amiId) {
    const out=await client.send(new DescribeImagesCommand({ ImageIds:[input.amiId] }));
    const image=(out.Images || [])[0];
    if (!image) throw new Error("AMI_NOT_FOUND: "+input.amiId);
    return verifyExactVodiaMarketplaceImage(image,{productId:input.productId,productCode:code});
  }
  const out=await client.send(new DescribeImagesCommand({
    Owners:["aws-marketplace"],
    Filters:[
      { Name:"name", Values:[expectedName] },
      { Name:"product-code", Values:[code] },
      { Name:"state", Values:["available"] },
      { Name:"architecture", Values:["x86_64"] },
      { Name:"virtualization-type", Values:["hvm"] },
      { Name:"root-device-type", Values:["ebs"] }
    ]
  }));
  const images=[...(out.Images || [])].filter(x=>x?.Name===expectedName).sort((a,b)=>String(b.CreationDate||"").localeCompare(String(a.CreationDate||"")));
  if (!images.length) throw new Error("EXACT_VODIA_MARKETPLACE_AMI_NOT_FOUND: "+expectedName+" with product code "+code+" was not visible in the selected region.");
  return verifyExactVodiaMarketplaceImage(images[0],{productId:input.productId,productCode:code});
}
async function readVodiaMarketplaceAmiInstructions(roleArn, externalId, productId) {
  try {
    const client=discoveryClient(roleArn,externalId);
    const options=[];
    const seen=new Set();
    let nextToken;
    do {
      const out=await client.send(new ListFulfillmentOptionsCommand({productId,maxResults:50,...(nextToken?{nextToken}:{})}));
      options.push(...(out.fulfillmentOptions||[]).map(row=>row?.amazonMachineImageFulfillmentOption).filter(Boolean));
      nextToken=out.nextToken;
      if(nextToken && seen.has(nextToken)) throw new Error("Repeated Marketplace pagination token");
      if(nextToken) seen.add(nextToken);
      if(seen.size>100) throw new Error("Marketplace fulfillment pagination limit reached");
    } while(nextToken);
    if (!options.length) return { available:false, reason:"No AMI fulfillment option returned by AWS Marketplace." };
    const option=options[0];
    return {
      available:true,
      firewallOptions:options.map(o=>({id:o.fulfillmentOptionId,version:o.fulfillmentOptionVersion,
        architecture:o.architecture,amiAlias:o.amiAlias,securityGroups:o.recommendation?.securityGroups})),
      fulfillmentOptionId:option.fulfillmentOptionId || null,
      fulfillmentOptionName:option.fulfillmentOptionName || null,
      fulfillmentOptionDisplayName:option.fulfillmentOptionDisplayName || null,
      fulfillmentOptionVersion:option.fulfillmentOptionVersion || null,
      usageInstructions:option.usageInstructions || null,
      releaseNotes:option.releaseNotes || null,
      recommendedInstanceType:option.recommendation?.instanceType || null,
      operatingSystems:option.operatingSystems || []
    };
  } catch (error) {
    return { available:false, reason:String(error?.message || error) };
  }
}
function imageDeploymentMetadata(image, productId, accessInfo=null) {
  return {
    verified:true,
    expectedName:expectedVodiaMarketplaceAmiName(productId),
    imageId:image?.ImageId || null,
    imageName:image?.Name || null,
    creationDate:image?.CreationDate || null,
    architecture:image?.Architecture || null,
    virtualizationType:image?.VirtualizationType || null,
    rootDeviceType:image?.RootDeviceType || null,
    rootDeviceName:image?.RootDeviceName || null,
    bootMode:image?.BootMode || null,
    enaSupport:Boolean(image?.EnaSupport),
    productCodes:marketplaceCodesForImage(image),
    sshUsername:process.env.VODIA_AWS_MARKETPLACE_SSH_USER || "root",
    usageInstructions:accessInfo?.usageInstructions || null,
    fulfillmentOptionVersion:accessInfo?.fulfillmentOptionVersion || null,
    recommendedInstanceType:accessInfo?.recommendedInstanceType || null,
    operatingSystems:accessInfo?.operatingSystems || []
  };
}

function addVodiaDeploymentIdentityTagV86(params,deploymentId) {
  const id=String(deploymentId||"").trim();
  if(!id) throw new Error("VODIA_DEPLOYMENT_ID_REQUIRED: deployment plan has no permanent Vodia deployment ID.");
  for(const spec of params?.TagSpecifications || []) {
    if(!Array.isArray(spec.Tags)) spec.Tags=[];
    const existing=spec.Tags.find(tag=>tag?.Key==="VodiaDeploymentId");
    if(existing) existing.Value=id.slice(0,255);
    else spec.Tags.push({Key:"VodiaDeploymentId",Value:id.slice(0,255)});
  }
  return params;
}

function buildRunInstancesParams(input, image) {
  const tags = [
    { Key: "Name", Value: input.name },
    { Key: "ManagedBy", Value: "VodiaMCP" },
    { Key: "VodiaMarketplaceProductId", Value: input.productId }
  ];
  if (input.agreementId) {
    tags.push({ Key: "VodiaMarketplaceAgreementId", Value: String(input.agreementId).slice(0, 255) });
  }
  if (input.customerId) {
    tags.push({ Key: "VodiaMspCustomerId", Value: String(input.customerId).slice(0, 255) });
  }
  if (input.deploymentId) {
    tags.push({ Key: "VodiaDeploymentId", Value: String(input.deploymentId).slice(0, 255) });
  }
  if (input.deploymentMethod) {
    tags.push({ Key: "VodiaDeploymentMethod", Value: String(input.deploymentMethod).slice(0, 255) });
  }
  const params = {
    ImageId: image.ImageId,
    InstanceType: input.instanceType,
    MinCount: 1,
    MaxCount: 1,
    TagSpecifications: [
      { ResourceType: "instance", Tags: tags },
      { ResourceType: "volume", Tags: tags }
    ]
  };

  if (input.iamInstanceProfileName) params.IamInstanceProfile = { Name: input.iamInstanceProfileName };
  if (input.keyName) params.KeyName = input.keyName;

  const securityGroupIds = input.securityGroupIds || [];
  if (input.associatePublicIp) {
    params.NetworkInterfaces = [{
      DeviceIndex: 0,
      SubnetId: input.subnetId,
      Groups: securityGroupIds,
      AssociatePublicIpAddress: true,
      DeleteOnTermination: true
    }];
  } else {
    params.SubnetId = input.subnetId;
    params.SecurityGroupIds = securityGroupIds;
  }

  if (input.storageGiB) {
    params.BlockDeviceMappings = [{
      DeviceName: image.RootDeviceName || "/dev/sda1",
      Ebs: {
        VolumeSize: input.storageGiB,
        VolumeType: "gp3",
        DeleteOnTermination: true
      }
    }];
  }
  return params;
}

// MARKETPLACE_FIREWALL_ACCESS_FIX3
function marketplaceRecommendedRules(rows) {
  if(!Array.isArray(rows) || !rows.length) throw new Error("MARKETPLACE_FIREWALL_UNAVAILABLE: AWS returned no security-group recommendations. Check the listing and Marketplace Discovery SDK support; no instance launched.");
  const groups=new Map();
  for(const row of rows){
    const protocol=({"6":"tcp","17":"udp","1":"icmp"})[row.protocol] || row.protocol;
    const from=row.fromPort,to=row.toPort;
    if(!["tcp","udp","icmp"].includes(protocol) || !Number.isInteger(from) || !Number.isInteger(to) ||
       (protocol==="icmp" ? (from < -1 || from>255 || to < -1 || to>255) : (from<0 || to>65535 || from>to)) ||
       !Array.isArray(row.cidrIpAddresses) || !row.cidrIpAddresses.length)
      throw new Error("MARKETPLACE_FIREWALL_INVALID: unsupported or malformed published rule; no instance launched.");
    const key=[protocol,from,to].join(":");
    if(!groups.has(key)) groups.set(key,{IpProtocol:protocol,FromPort:from,ToPort:to,IpRanges:[]});
    const rule=groups.get(key);
    for(const cidr of row.cidrIpAddresses){
      const match=typeof cidr==="string" && cidr.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
      if(!match || match.slice(1,5).some(x=>Number(x)>255) || Number(match[5])>32)
        throw new Error("MARKETPLACE_FIREWALL_INVALID: expected a published IPv4 CIDR.");
      const bits=Number(match[5]),n=match.slice(1,5).reduce((v,x)=>(v*256+Number(x))>>>0,0);
      const mask=bits===0?0:(0xffffffff << (32-bits))>>>0;
      if(((n&mask)>>>0)!==n) throw new Error("MARKETPLACE_FIREWALL_INVALID: CIDR must be a network address.");
      const normalized=match.slice(1,5).map(Number).join(".")+"/"+bits;
      if(!rule.IpRanges.some(r=>r.CidrIp===normalized)) rule.IpRanges.push({CidrIp:normalized,Description:"AWS Marketplace published recommendation"});
    }
  }
  return [...groups.values()];
}
function firewallMatches(actual, expected) {
  const canonical=rules=>{
    const entries=[];
    for(const rule of rules){
      if((rule.UserIdGroupPairs||[]).length || (rule.Ipv6Ranges||[]).length || (rule.PrefixListIds||[]).length || !(rule.IpRanges||[]).length) return null;
      for(const ip of rule.IpRanges) entries.push([rule.IpProtocol,rule.FromPort,rule.ToPort,ip.CidrIp].join(":"));
    }
    return [...new Set(entries)].sort();
  };
  const a=canonical(actual),b=canonical(expected);
  return !!a && !!b && a.length===b.length && a.every((v,i)=>v===b[i]);
}
function validateFirewallInput(input, access, image) {
  if(input.firewallMode!=="VODIA_DEDICATED") return null;
  if(!access?.available) throw new Error("MARKETPLACE_FIREWALL_UNAVAILABLE: "+(access?.reason||"Marketplace recommendations unavailable"));
  let options=(access.firewallOptions||[]).filter(o=>!o.architecture || o.architecture===image?.Architecture);
  const exact=options.filter(o=>o.amiAlias===image?.ImageId);
  if(exact.length) options=exact;
  if(!options.length) throw new Error("MARKETPLACE_FIREWALL_UNAVAILABLE: no compatible AMI fulfillment option.");
  // When the API does not identify the regional AMI, use rules only if every
  // compatible fulfillment option agrees. Never guess a version by array order.
  const rules=marketplaceRecommendedRules(options[0].securityGroups);
  for(const option of options.slice(1)){
    if(!firewallMatches(rules,marketplaceRecommendedRules(option.securityGroups)))
      throw new Error("MARKETPLACE_FIREWALL_AMBIGUOUS: compatible AMI versions publish different firewalls; identify the regional AMI fulfillment option before launch.");
  }
  for(const port of [22,80,443]){
    if(!rules.some(r=>r.IpProtocol==="tcp" && r.FromPort<=port && r.ToPort>=port))
      throw new Error("MARKETPLACE_FIREWALL_REQUIRED_PORT_MISSING: published recommendations omit TCP "+port+"; update the listing before automatic deployment. No ports were guessed.");
  }
  return {mode:"VODIA_DEDICATED",preset:"MARKETPLACE_RECOMMENDED",subnetId:input.subnetId,vpcId:null,rules,
    source:{service:"AWS Marketplace Discovery",productId:input.productId,
      selection:exact.length?"regional AMI ID":"all compatible fulfillment options agree",
      fulfillmentOptions:options.map(o=>({id:o.id,version:o.version||null})),fetchedAt:new Date().toISOString()}};
}

async function createDedicatedFirewall(client, plan) {
  const fw = plan.firewall;
  // Recheck the customer subnet/VPC at apply time; never trust a browser-supplied VPC ID.
  const subnets = await client.send(new DescribeSubnetsCommand({ SubnetIds:[fw.subnetId] }));
  const subnet = (subnets.Subnets || [])[0];
  if (!subnet || subnet.VpcId !== fw.vpcId || subnet.State !== "available")
    throw new Error("VODIA_FIREWALL_SUBNET_CHANGED: recreate the deployment plan.");
  const groupName = `vodia-pbx-${plan.planId}`;
  const prior = await client.send(new DescribeSecurityGroupsCommand({Filters:[
    {Name:"group-name",Values:[groupName]},{Name:"vpc-id",Values:[fw.vpcId]}
  ]}));
  const existing = (prior.SecurityGroups || [])[0];
  if (existing) {
    if (existing.Tags?.some(t=>t.Key==="VodiaMcpDeploymentPlanId" && t.Value===plan.planId) &&
        firewallMatches(existing.IpPermissions||[],fw.rules)) return existing.GroupId;
    throw new Error(`VODIA_FIREWALL_REVIEW_EXISTING: check security group ${existing.GroupId} before retrying.`);
  }
  const tags = [{Key:"Name",Value:groupName},{Key:"ManagedBy",Value:"VodiaMCP"},
    {Key:"VodiaMarketplaceProductId",Value:plan.productId},
    {Key:"VodiaMcpDeploymentPlanId",Value:plan.planId}];
  if (plan.customerId) tags.push({Key:"VodiaMspCustomerId",Value:plan.customerId});
  const out = await approved(client).send(new CreateSecurityGroupCommand({
    GroupName:groupName, Description:`Vodia PBX firewall for ${plan.name}`.slice(0,255),
    VpcId:fw.vpcId, TagSpecifications:[{ResourceType:"security-group",Tags:tags}]
  }));
  const groupId = out.GroupId;
  if (!/^sg-[a-f0-9]{8,17}$/.test(groupId || ""))
    throw new Error("VODIA_FIREWALL_CREATE_UNVERIFIED: check AWS security groups before retrying.");
  try {
    await approved(client).send(new AuthorizeSecurityGroupIngressCommand({GroupId:groupId,IpPermissions:fw.rules}));
    let group;
    for (let attempt=0;attempt<6;attempt++) {
      try {
        const found = await client.send(new DescribeSecurityGroupsCommand({GroupIds:[groupId]}));
        group = (found.SecurityGroups || [])[0];
        if (group) break;
      } catch (error) { if (attempt===5) throw error; }
      await new Promise(resolve=>setTimeout(resolve,400));
    }
    if (group?.VpcId !== fw.vpcId ||
        !group.Tags?.some(t=>t.Key==="VodiaMcpDeploymentPlanId" && t.Value===plan.planId) ||
        !firewallMatches(group.IpPermissions||[],fw.rules))
      throw new Error("VODIA_FIREWALL_RULES_UNVERIFIED: group created but expected rules not confirmed.");
    return groupId;
  } catch (error) {
    // No RunInstances request was made yet: this exact newly created group is safe to remove.
    try { await approved(client).send(new DeleteSecurityGroupCommand({GroupId:groupId})); }
    catch (cleanup) { throw new Error(`VODIA_FIREWALL_CLEANUP_NEEDED: group ${groupId}; ${String(error?.message||error)}; cleanup: ${String(cleanup?.message||cleanup)}`); }
    throw error;
  }
}

const VODIA_EC2_LAUNCH_VERIFY_V68 = true;
const VODIA_MARKETPLACE_MONITOR_V69 = true;
const EC2_INSTANCE_ID_PATTERN = /^(?:i-[0-9a-f]{8}|i-[0-9a-f]{17})$/;

const waitForEc2Visibility = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// VODIA_INSTANCE_ACCESS_INVENTORY_V3: scoped, read-only instance lookup.
const VODIA_INSTANCE_ACCESS_INVENTORY_V3 = true;

function instanceAccessTagMapV3(instance) {
  const tags={};
  for(const tag of instance?.Tags || []) if(tag?.Key) tags[tag.Key]=tag.Value || "";
  return tags;
}

async function listCustomerVodiaInstancesV3(roleArn, externalId, customerId, productId, requestedRegion) {
  const credentials=customerCredentials(roleArn,externalId);
  let regions;
  if(requestedRegion) {
    regions=[requestedRegion];
  } else {
    const discovery=new EC2Client({region:AWS_DISCOVERY_REGION,credentials});
    const found=await discovery.send(new DescribeRegionsCommand({AllRegions:false}));
    regions=(found.Regions || []).map(r=>r.RegionName).filter(Boolean).sort();
  }
  if(!regions.length) throw new Error("EC2_REGIONS_UNAVAILABLE: no enabled AWS regions were found.");
  const scan=async region=>{
    const ec2=new EC2Client({region,credentials});
    const instances=[];
    let token;
    do {
      const out=await ec2.send(new DescribeInstancesCommand({
        Filters:[
          {Name:"tag:ManagedBy",Values:["VodiaMCP"]},
          {Name:"tag:VodiaMspCustomerId",Values:[customerId]},
          {Name:"tag:VodiaMarketplaceProductId",Values:[productId]}
        ],
        NextToken:token
      }));
      for(const reservation of out.Reservations || []){
        for(const instance of reservation.Instances || []){
          const tags=instanceAccessTagMapV3(instance);
          if(tags.ManagedBy!=="VodiaMCP" ||
             tags.VodiaMspCustomerId!==customerId ||
             tags.VodiaMarketplaceProductId!==productId ||
             instance?.State?.Name==="terminated") continue;
          instances.push({
            instanceId:instance.InstanceId || null,
            name:tags.Name || null,
            state:instance?.State?.Name || "unknown",
            region,
            publicIpAddress:instance.PublicIpAddress || null,
            publicDnsName:instance.PublicDnsName || null,
            managedByVodia:true,
            vodiaMarketplaceProductId:productId,
            vodiaMspCustomerId:customerId
          });
        }
      }
      token=out.NextToken;
    } while(token);
    return instances;
  };
  const outcomes=await Promise.allSettled(regions.map(scan));
  const instances=[];
  const regionErrors=[];
  outcomes.forEach((out,index)=>{
    if(out.status==="fulfilled") instances.push(...out.value);
    else regionErrors.push({region:regions[index],error:String(out.reason?.message || out.reason)});
  });
  if(regionErrors.length===regions.length){
    throw new Error("EC2_INVENTORY_UNAVAILABLE: all region scans failed; check deployment role EC2 read permissions.");
  }
  instances.sort((a,b)=>String(a.name||a.instanceId||"").localeCompare(String(b.name||b.instanceId||"")));
  return {instances,regionsScanned:regions.length,regionErrors};
}

function requiredInstanceTag(instance, key) {
  return (instance?.Tags || []).find(t => t?.Key === key)?.Value || null;
}

async function verifyLaunchedInstance(client, instanceId, expected) {
  if (!EC2_INSTANCE_ID_PATTERN.test(String(instanceId || ""))) {
    throw new Error("EC2_INSTANCE_ID_INVALID: AWS returned an invalid instance ID; deployment result was not accepted.");
  }

  let lastError=null;
  for (let attempt=0;attempt<8;attempt++) {
    if (attempt>0) await waitForEc2Visibility(1000);
    try {
      const out=await client.send(new DescribeInstancesCommand({ InstanceIds: [instanceId] }));
      const instance=(out.Reservations || []).flatMap(r => r.Instances || [])[0];
      if (!instance) throw new Error("EC2_LAUNCH_NOT_VISIBLE: DescribeInstances returned no instance.");
      if (instance.InstanceId !== instanceId) {
        throw new Error("EC2_INSTANCE_ID_MISMATCH: RunInstances and DescribeInstances returned different IDs.");
      }
      const managedBy=requiredInstanceTag(instance,"ManagedBy");
      const name=requiredInstanceTag(instance,"Name");
      const productId=requiredInstanceTag(instance,"VodiaMarketplaceProductId");
      const agreementId=requiredInstanceTag(instance,"VodiaMarketplaceAgreementId");
      const customerId=requiredInstanceTag(instance,"VodiaMspCustomerId");
      const deploymentId=requiredInstanceTag(instance,"VodiaDeploymentId");
      if (managedBy !== "VodiaMCP") throw new Error("EC2_TAG_VERIFICATION_FAILED: ManagedBy tag mismatch.");
      if (name !== expected.name) throw new Error("EC2_TAG_VERIFICATION_FAILED: PBX Name tag mismatch.");
      if (productId !== expected.productId) throw new Error("EC2_TAG_VERIFICATION_FAILED: Marketplace product tag mismatch.");
      if (expected.agreementId && agreementId !== expected.agreementId) {
        throw new Error("EC2_TAG_VERIFICATION_FAILED: Marketplace agreement tag mismatch.");
      }
      if (expected.customerId && customerId !== expected.customerId) {
        throw new Error("EC2_TAG_VERIFICATION_FAILED: MSP customer tag mismatch.");
      }
      if (expected.deploymentId && deploymentId !== expected.deploymentId) {
        throw new Error("EC2_TAG_VERIFICATION_FAILED: Vodia deployment ID tag mismatch.");
      }
      return instance;
    } catch (error) {
      lastError=error;
      const message=String(error?.message || error);
      const retryable=String(error?.name || error?.Code || error?.code || "")==="InvalidInstanceID.NotFound" || /InvalidInstanceID\.NotFound|not visible|returned no instance/i.test(message);
      if (!retryable) throw error;
    }
  }
  throw new Error("EC2_LAUNCH_VERIFICATION_TIMEOUT: instance "+instanceId+" was launched. Check inventory before retrying. AWS visibility: "+String(lastError?.message||lastError||"unknown"));
}

async function dryRunLaunch(client, params) {
  try {
    await client.send(new RunInstancesCommand({ ...params, DryRun: true }));
  } catch (error) {
    const code = String(error?.name || error?.Code || "");
    const message = String(error?.message || error);
    if (code === "DryRunOperation" || /DryRunOperation/i.test(message)) return { ok: true };
    throw error;
  }
  return { ok: true };
}

function isInsufficientEc2CapacityErrorV87(error) {
  const code=String(error?.name || error?.Code || error?.code || "");
  const message=String(error?.message || error || "");
  return /InsufficientInstanceCapacity/i.test(code)
    || /InsufficientInstanceCapacity/i.test(message)
    || /do not have sufficient.{0,80}capacity/i.test(message)
    || /insufficient.{0,40}capacity/i.test(message);
}

function runParamsForSubnetV87(baseParams,subnetId) {
  const params={...baseParams};
  if(Array.isArray(baseParams?.NetworkInterfaces) && baseParams.NetworkInterfaces.length){
    params.NetworkInterfaces=baseParams.NetworkInterfaces.map((nic,index)=>
      index===0 ? {...nic,SubnetId:subnetId} : {...nic}
    );
    delete params.SubnetId;
  } else {
    params.SubnetId=subnetId;
    if(Array.isArray(baseParams?.SecurityGroupIds)){
      params.SecurityGroupIds=[...baseParams.SecurityGroupIds];
    }
  }
  return params;
}

function cleanExpiredPlans() {
  const now = Date.now();
  for (const [id, plan] of deploymentPlans.entries()) {
    if (plan.expiresAt <= now) deploymentPlans.delete(id);
  }
}

function deploymentLockKey(plan) {
  return [
    plan.customerId || plan.roleArn,
    plan.productId,
    plan.agreementId || "no-agreement"
  ].join("|");
}

async function findExistingManagedInstance(client, name, productId, customerId=null) {
  const out = await client.send(new DescribeInstancesCommand({
    Filters: [
      { Name: "tag:ManagedBy", Values: ["VodiaMCP"] },
      { Name: "tag:Name", Values: [name] },
      { Name: "tag:VodiaMarketplaceProductId", Values: [productId] },
      { Name: "instance-state-name", Values: ["pending","running","stopping","stopped"] }
    ]
  }));
  let instances = (out.Reservations || []).flatMap(r => r.Instances || []);
  if (customerId) {
    const exact=[];
    const legacy=[];
    for (const instance of instances) {
      const owner=(instance.Tags || []).find(t => t?.Key === "VodiaMspCustomerId")?.Value || null;
      if (owner === customerId) exact.push(instance);
      else if (!owner) legacy.push(instance);
    }
    instances=[...exact,...legacy];
  }
  instances.sort((a,b) => new Date(b.LaunchTime || 0) - new Date(a.LaunchTime || 0));
  return instances[0] || null;
}

function duplicateDeploymentError(instance, region, name) {
  const id = instance?.InstanceId || "unknown";
  const state = instance?.State?.Name || "unknown";
  return new Error(
    `DUPLICATE_DEPLOYMENT_BLOCKED: VodiaMCP already has PBX "${name}" in ${region} (${id}, state=${state}). Use the existing instance, rename the new PBX, or explicitly remove the old deployment first.`
  );
}


function instanceTagValue(instance, key) {
  return (instance?.Tags || []).find(t => t?.Key === key)?.Value || null;
}

const VODIA_AWS_INVENTORY_V71 = true;
const VODIA_AWS_PRODUCT_INVENTORY_V72 = true;
const VODIA_SHARED_MARKETPLACE_AGREEMENT_V78 = true;
const VODIA_PRODUCT_DEPLOYMENT_ID_V86 = true;
const VODIA_CAPACITY_FAILOVER_V87 = true;
const VODIA_ONE_CLICK_SHARED_ACTIVE_AGREEMENT_V81 = true;
const VODIA_ACTIVE_INVENTORY_STATES = ["pending","running","stopping","stopped","shutting-down"];

function configuredMarketplaceProductCode(){
  return String(process.env.VODIA_AWS_MARKETPLACE_PRODUCT_CODE||"").trim();
}

function instanceMarketplaceProductCodes(instance){
  return (instance?.ProductCodes||[]).map(row=>row?.ProductCodeId).filter(Boolean);
}

function instanceHasConfiguredVodiaProductCode(instance){
  const code=configuredMarketplaceProductCode();
  return Boolean(code&&instanceMarketplaceProductCodes(instance).includes(code));
}

async function describeInstancesPaginated(client,filters){
  const instances=[];
  let nextToken;
  do{
    const out=await client.send(new DescribeInstancesCommand({Filters:filters,MaxResults:1000,NextToken:nextToken}));
    instances.push(...(out.Reservations||[]).flatMap(reservation=>reservation.Instances||[]));
    nextToken=out.NextToken;
  }while(nextToken);
  return instances;
}

function normalizeInventoryInstance(instance, region, duplicateCount=1) {
  const agreementId=instanceTagValue(instance,"VodiaMarketplaceAgreementId");
  const productCodes=instanceMarketplaceProductCodes(instance);
  const marketplaceProductCodeVerified=instanceHasConfiguredVodiaProductCode(instance);
  return {
    instanceId:instance.InstanceId || null,
    pbxName:instanceTagValue(instance,"Name") || "Vodia PBX",
    region,
    availabilityZone:instance.Placement?.AvailabilityZone || null,
    instanceState:instance.State?.Name || null,
    instanceType:instance.InstanceType || null,
    imageId:instance.ImageId || null,
    launchTime:instance.LaunchTime ? new Date(instance.LaunchTime).toISOString() : null,
    publicIpAddress:instance.PublicIpAddress || null,
    publicDnsName:instance.PublicDnsName || null,
    privateIpAddress:instance.PrivateIpAddress || null,
    privateDnsName:instance.PrivateDnsName || null,
    vpcId:instance.VpcId || null,
    subnetId:instance.SubnetId || null,
    securityGroupIds:(instance.SecurityGroups || []).map(group=>group.GroupId).filter(Boolean),
    managedBy:instanceTagValue(instance,"ManagedBy"),
    customerId:instanceTagValue(instance,"VodiaMspCustomerId"),
    productId:instanceTagValue(instance,"VodiaMarketplaceProductId"),
    productCodes,
    marketplaceProductCodeVerified,
    agreementId,
    duplicateAgreement:Boolean(agreementId && duplicateCount>1),
    duplicateCount:agreementId ? duplicateCount : 0,
    source:marketplaceProductCodeVerified?"ec2-marketplace-product-code":"ec2-vodia-tags"
  };
}

async function scanVodiaManagedInventory(roleArn, externalId, customerId, productId) {
  const discovery=ec2Client(roleArn,externalId,AWS_DISCOVERY_REGION);
  const regionsOut=await discovery.send(new DescribeRegionsCommand({AllRegions:false}));
  const regions=(regionsOut.Regions || []).map(row=>row.RegionName).filter(Boolean);
  const ledger=loadMarketplaceDeploymentLedger();
  const allowedLegacyIds=new Set(ledger.deployments.filter(row=>
    row?.instanceId && (!customerId || row.customerId===customerId)
  ).map(row=>row.instanceId));
  const checks=await Promise.allSettled(regions.map(async region=>{
    const client=ec2Client(roleArn,externalId,region);
    const stateFilter={Name:"instance-state-name",Values:VODIA_ACTIVE_INVENTORY_STATES};
    const productCode=configuredMarketplaceProductCode();
    const queries=[];
    if(productCode){
      queries.push(describeInstancesPaginated(client,[
        {Name:"product-code",Values:[productCode]},stateFilter
      ]));
    }
    const tagFilters=[{Name:"tag:ManagedBy",Values:["VodiaMCP"]},stateFilter];
    if(productId) tagFilters.push({Name:"tag:VodiaMarketplaceProductId",Values:[productId]});
    queries.push(describeInstancesPaginated(client,tagFilters));
    const sets=await Promise.all(queries);
    const unique=new Map();
    for(const instance of sets.flat()) if(instance?.InstanceId) unique.set(instance.InstanceId,instance);
    return [...unique.values()].map(instance=>({region,instance}));
  }));
  const regionErrors=[];
  const raw=[];
  checks.forEach((check,index)=>{
    if(check.status==="fulfilled") raw.push(...check.value);
    else regionErrors.push({region:regions[index],error:String(check.reason?.message||check.reason)});
  });
  const owned=raw.filter(({instance})=>{
    if(instanceHasConfiguredVodiaProductCode(instance)) return true;
    const taggedCustomer=instanceTagValue(instance,"VodiaMspCustomerId");
    if(!customerId) return true;
    return taggedCustomer===customerId || (!taggedCustomer && allowedLegacyIds.has(instance.InstanceId));
  });
  const agreementCounts=new Map();
  for(const {instance} of owned){
    const agreementId=instanceTagValue(instance,"VodiaMarketplaceAgreementId");
    if(agreementId) agreementCounts.set(agreementId,(agreementCounts.get(agreementId)||0)+1);
  }
  const priority={running:0,pending:1,stopping:2,"shutting-down":3,stopped:4};
  const instances=owned.map(({instance,region})=>{
    const agreementId=instanceTagValue(instance,"VodiaMarketplaceAgreementId");
    return normalizeInventoryInstance(instance,region,agreementCounts.get(agreementId)||1);
  }).sort((a,b)=>{
    const stateDiff=(priority[a.instanceState]??9)-(priority[b.instanceState]??9);
    return stateDiff || new Date(b.launchTime||0)-new Date(a.launchTime||0);
  });
  const duplicateAgreementIds=[...agreementCounts.entries()].filter(([,count])=>count>1).map(([id])=>id);
  return {
    instances,
    activeInstanceCount:instances.length,
    runningInstanceCount:instances.filter(row=>row.instanceState==="running").length,
    stoppedInstanceCount:instances.filter(row=>row.instanceState==="stopped").length,
    duplicateAgreementIds,
    duplicateInstanceCount:instances.filter(row=>row.duplicateAgreement).length,
    marketplaceProductCode:configuredMarketplaceProductCode()||null,
    regionsScanned:regions.length,
    regionErrors,
    checkedAt:new Date().toISOString()
  };
}

function agreementInventoryMatches(inventory, agreementId) {
  return (inventory?.instances || []).filter(row=>row.agreementId===agreementId);
}

function agreementInUseError(agreementId, matches) {
  const targets=matches.map(row=>`${row.instanceId} (${row.region}, ${row.instanceState})`).join(", ");
  return new Error(`MARKETPLACE_AGREEMENT_ALREADY_IN_USE: agreement ${agreementId} is attached to ${matches.length} active EC2 instance(s): ${targets}. Existing allocation is preserved. Review license capacity and Vodia licensing rules or select a separately available agreement; do not terminate a working PBX just to unlock deployment.`);
}

function loadMarketplaceDeploymentLedger() {
  try {
    const parsed = JSON.parse(readFileSync(VODIA_MARKETPLACE_DEPLOYMENT_LEDGER, "utf8"));
    if (!parsed || typeof parsed !== "object") return { version: 1, deployments: [] };
    if (!Array.isArray(parsed.deployments)) parsed.deployments = [];
    return { version: 1, deployments: parsed.deployments };
  } catch (error) {
    if (error?.code === "ENOENT") return { version: 1, deployments: [] };
    throw new Error("MARKETPLACE_DEPLOYMENT_LEDGER_READ_FAILED: " + (error?.message || String(error)));
  }
}

function saveMarketplaceDeploymentLedger(ledger) {
  mkdirSync(dirname(VODIA_MARKETPLACE_DEPLOYMENT_LEDGER), { recursive: true, mode: 0o700 });
  const tmp = VODIA_MARKETPLACE_DEPLOYMENT_LEDGER + ".tmp";
  writeFileSync(tmp, JSON.stringify({ version: 1, deployments: ledger.deployments || [] }, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, VODIA_MARKETPLACE_DEPLOYMENT_LEDGER);
}

function upsertMarketplaceDeployment(record) {
  const ledger = loadMarketplaceDeploymentLedger();
  const now = new Date().toISOString();
  const key = record.instanceId
    ? (row => row.instanceId === record.instanceId)
    : (row => row.customerId === record.customerId && row.productId === record.productId && row.agreementId === record.agreementId);
  const index = ledger.deployments.findIndex(key);
  if (index >= 0) {
    ledger.deployments[index] = { ...ledger.deployments[index], ...record, updatedAt: now };
  } else {
    ledger.deployments.push({ ...record, createdAt: record.createdAt || now, updatedAt: now });
  }
  saveMarketplaceDeploymentLedger(ledger);
  return index >= 0 ? ledger.deployments[index] : ledger.deployments[ledger.deployments.length - 1];
}

function marketplaceUsageStatusForState(state) {
  const value = String(state || "").toLowerCase();
  if (["pending","running","stopping","shutting-down"].includes(value)) return "IN_USE";
  if (value === "stopped") return "INSTANCE_STOPPED";
  if (value === "terminated") return "INSTANCE_TERMINATED";
  return "RECONCILIATION_NEEDED";
}

function marketplaceUsageView(record, source) {
  if (!record) return { status: "AVAILABLE", source: source || "none" };
  if (record.agreementReleasedAt && String(record.instanceState || "").toLowerCase() === "terminated") {
    return {
      status: "AVAILABLE",
      source: "released-after-termination",
      releasedAt: record.agreementReleasedAt,
      previousDeployment: {
        pbxName: record.name || null,
        instanceId: record.instanceId || null,
        region: record.region || null,
        terminatedAt: record.agreementReleasedAt
      }
    };
  }
  return {
    status: marketplaceUsageStatusForState(record.instanceState),
    source: source || record.source || "ledger",
    pbxName: record.name || null,
    instanceId: record.instanceId || null,
    region: record.region || null,
    instanceState: record.instanceState || null,
    launchTime: record.launchTime || null,
    publicIpAddress: record.publicIpAddress || null,
    publicDnsName: record.publicDnsName || null,
    agreementId: record.agreementId || null
  };
}

async function refreshLedgerDeploymentStatus(roleArn, externalId, record) {
  if (!record?.region || !record?.instanceId) return marketplaceUsageView(record, "ledger");
  try {
    const client = ec2Client(roleArn, externalId, record.region);
    const out = await client.send(new DescribeInstancesCommand({ InstanceIds: [record.instanceId] }));
    const instance = out.Reservations?.[0]?.Instances?.[0];
    if (!instance) {
      const releasedAt = record.releaseAgreementOnTermination ? (record.agreementReleasedAt || new Date().toISOString()) : record.agreementReleasedAt;
      const updated = upsertMarketplaceDeployment({ ...record, instanceState: "terminated", agreementReleasedAt: releasedAt || null, source: "ledger-reconciled" });
      return marketplaceUsageView(updated, "ledger-reconciled");
    }
    const updated = upsertMarketplaceDeployment({
      ...record,
      name: instanceTagValue(instance, "Name") || record.name || null,
      instanceState: instance.State?.Name || record.instanceState || null,
      agreementReleasedAt: (record.releaseAgreementOnTermination && instance.State?.Name === "terminated")
        ? (record.agreementReleasedAt || new Date().toISOString())
        : (record.agreementReleasedAt || null),
      publicIpAddress: instance.PublicIpAddress || null,
      publicDnsName: instance.PublicDnsName || null,
      launchTime: instance.LaunchTime ? new Date(instance.LaunchTime).toISOString() : record.launchTime || null,
      source: "ledger-reconciled"
    });
    return marketplaceUsageView(updated, "ledger-reconciled");
  } catch (error) {
    const msg = String(error?.message || error);
    if (/InvalidInstanceID\.NotFound|does not exist/i.test(msg)) {
      const releasedAt = record.releaseAgreementOnTermination ? (record.agreementReleasedAt || new Date().toISOString()) : record.agreementReleasedAt;
      const updated = upsertMarketplaceDeployment({ ...record, instanceState: "terminated", agreementReleasedAt: releasedAt || null, source: "ledger-reconciled" });
      return marketplaceUsageView(updated, "ledger-reconciled");
    }
    return { ...marketplaceUsageView(record, "ledger"), status: "RECONCILIATION_NEEDED", reconciliationError: msg };
  }
}

async function discoverAgreementDeployment(roleArn, externalId, customerId, productId, agreementId) {
  const discovery = ec2Client(roleArn, externalId, AWS_DISCOVERY_REGION);
  const regionsOut = await discovery.send(new DescribeRegionsCommand({ AllRegions: false }));
  const regions = (regionsOut.Regions || []).map(r => r.RegionName).filter(Boolean);

  const checks = await Promise.allSettled(regions.map(async region => {
    const client = ec2Client(roleArn, externalId, region);
    const out = await client.send(new DescribeInstancesCommand({
      Filters: [
        { Name: "tag:ManagedBy", Values: ["VodiaMCP"] },
        { Name: "tag:VodiaMarketplaceProductId", Values: [productId] },
        { Name: "tag:VodiaMarketplaceAgreementId", Values: [agreementId] }
      ]
    }));
    const instances = (out.Reservations || []).flatMap(r => r.Instances || []);
    instances.sort((a,b) => new Date(b.LaunchTime || 0) - new Date(a.LaunchTime || 0));
    return { region, instance: instances[0] || null };
  }));

  const matches = checks
    .filter(x => x.status === "fulfilled" && x.value?.instance)
    .map(x => x.value)
    .sort((a,b) => new Date(b.instance.LaunchTime || 0) - new Date(a.instance.LaunchTime || 0));

  if (!matches.length) return null;
  const { region, instance } = matches[0];
  return upsertMarketplaceDeployment({
    customerId: customerId || null,
    productId,
    agreementId,
    instanceId: instance.InstanceId,
    name: instanceTagValue(instance, "Name") || null,
    region,
    instanceState: instance.State?.Name || null,
    publicIpAddress: instance.PublicIpAddress || null,
    publicDnsName: instance.PublicDnsName || null,
    launchTime: instance.LaunchTime ? new Date(instance.LaunchTime).toISOString() : null,
    source: "ec2-reconciled"
  });
}

async function reconcileMarketplaceAgreementUsage(roleArn, externalId, customerId, productId, agreementId) {
  const ledger = loadMarketplaceDeploymentLedger();
  const rows = ledger.deployments
    .filter(row =>
      row?.agreementId === agreementId &&
      row?.productId === productId &&
      (!customerId || !row.customerId || row.customerId === customerId)
    )
    .sort((a,b) => new Date(b.launchTime || b.createdAt || 0) - new Date(a.launchTime || a.createdAt || 0));

  if (rows[0]) return refreshLedgerDeploymentStatus(roleArn, externalId, rows[0]);

  const discovered = await discoverAgreementDeployment(roleArn, externalId, customerId, productId, agreementId);
  return discovered ? marketplaceUsageView(discovered, "ec2-reconciled") : { status: "AVAILABLE", source: "ec2-scan" };
}

async function enrichMarketplaceSubscriptionUsage(roleArn, externalId, customerId, productId, subscription) {
  const inventory=await scanVodiaManagedInventory(roleArn,externalId,customerId,productId);
  const agreements = [];
  for (const agreement of subscription.agreements || []) {
    const agreementId = agreement?.agreementId;
    let deploymentUsage = { status: "RECONCILIATION_NEEDED", source: "invalid-agreement" };
    if (agreementId) {
      const matches=agreementInventoryMatches(inventory,agreementId);
      if(matches.length){
        const primary=matches[0];
        deploymentUsage={
          status:primary.instanceState==="stopped"?"INSTANCE_STOPPED":"IN_USE",
          source:"ec2-cross-region-inventory",
          pbxName:primary.pbxName,
          instanceId:primary.instanceId,
          region:primary.region,
          instanceState:primary.instanceState,
          launchTime:primary.launchTime,
          publicIpAddress:primary.publicIpAddress,
          publicDnsName:primary.publicDnsName,
          agreementId,
          instanceCount:matches.length,
          duplicateAgreement:matches.length>1,
          instances:matches
        };
      }else{
        deploymentUsage = await reconcileMarketplaceAgreementUsage(roleArn, externalId, customerId, productId, agreementId);
      }
    }
    agreements.push({ ...agreement, deploymentUsage });
  }
  // An incomplete inventory must never advertise an unassigned agreement as available.
  if ((inventory.regionErrors || []).length || !inventory.regionsScanned) {
    for (const agreement of agreements) {
      if (agreement.deploymentUsage?.status === "AVAILABLE") {
        agreement.deploymentUsage = {...agreement.deploymentUsage, status:"RECONCILIATION_NEEDED"};
      }
    }
  }
  const licenseEvidence = await readLicenseEvidence({
    credentials:customerCredentials(roleArn, externalId), productId,
    productCode:configuredMarketplaceProductCode(), region:AWS_DISCOVERY_REGION
  });
  const availableAgreementCount = agreements.filter(a => a.deploymentUsage?.status === "AVAILABLE").length;
  const inUseAgreementCount = agreements.length - availableAgreementCount;
  return { ...subscription, agreements, availableAgreementCount, inUseAgreementCount, inventory, licenseEvidence };
}


const VODIA_TERMINATE_RELEASE_V70 = true;

function cleanExpiredTerminationPlans() {
  const now=Date.now();
  for (const [id,plan] of terminationPlans.entries()) {
    if (plan.expiresAt <= now) terminationPlans.delete(id);
  }
}

function terminationLedgerRecord(instanceId, customerId) {
  const ledger=loadMarketplaceDeploymentLedger();
  return ledger.deployments.find(row =>
    row?.instanceId === instanceId &&
    (!customerId || !row.customerId || row.customerId === customerId)
  ) || null;
}

function validateTerminationTarget(instance, ledgerRecord, customerId) {
  if (!instance?.InstanceId) throw new Error("INSTANCE_NOT_FOUND: deployment instance is unavailable.");
  const managedBy=requiredInstanceTag(instance,"ManagedBy");
  const taggedCustomer=requiredInstanceTag(instance,"VodiaMspCustomerId");
  const productId=requiredInstanceTag(instance,"VodiaMarketplaceProductId") || ledgerRecord?.productId || null;
  const agreementId=requiredInstanceTag(instance,"VodiaMarketplaceAgreementId") || ledgerRecord?.agreementId || null;
  const marketplaceProductCodeVerified=instanceHasConfiguredVodiaProductCode(instance);
  if (managedBy !== "VodiaMCP" && !marketplaceProductCodeVerified) {
    throw new Error("TERMINATION_NOT_VODIA_MANAGED: instance is neither ManagedBy=VodiaMCP nor verified against the configured Vodia Marketplace product code.");
  }
  if (!marketplaceProductCodeVerified && (!productId || !agreementId)) {
    throw new Error("TERMINATION_MARKETPLACE_BINDING_MISSING: product/agreement binding was not verified.");
  }
  if (!marketplaceProductCodeVerified && customerId && taggedCustomer && taggedCustomer !== customerId) {
    throw new Error("DEPLOYMENT_CUSTOMER_MISMATCH: instance belongs to another MSP customer.");
  }
  if (!marketplaceProductCodeVerified && customerId && !taggedCustomer && !ledgerRecord) {
    throw new Error("DEPLOYMENT_NOT_IN_CUSTOMER_LEDGER: legacy instance is not assigned to the selected customer.");
  }
  return {
    name: requiredInstanceTag(instance,"Name") || ledgerRecord?.name || "Vodia-PBX",
    productId,
    agreementId,
    marketplaceProductCode:configuredMarketplaceProductCode()||null,
    marketplaceProductCodeVerified,
    customerId: customerId || ledgerRecord?.customerId || taggedCustomer || null
  };
}

function terminationVolumeImpact(instance) {
  return (instance?.BlockDeviceMappings || []).map(mapping => ({
    deviceName: mapping.DeviceName || null,
    volumeId: mapping.Ebs?.VolumeId || null,
    deleteOnTermination: Boolean(mapping.Ebs?.DeleteOnTermination),
    status: mapping.Ebs?.Status || null
  }));
}

async function verifyTerminatePermission(client, instanceId) {
  try {
    await client.send(new TerminateInstancesCommand({ InstanceIds:[instanceId], DryRun:true }));
    throw new Error("TERMINATION_DRY_RUN_UNEXPECTED_SUCCESS: AWS did not return DryRunOperation.");
  } catch (error) {
    const code=String(error?.name || error?.Code || error?.code || "");
    const message=String(error?.message || error);
    if (code === "DryRunOperation" || /DryRunOperation/i.test(message)) return true;
    if (code === "UnauthorizedOperation" || /not authorized|UnauthorizedOperation/i.test(message)) {
      throw new Error("TERMINATE_PERMISSION_REQUIRED: VodiaMCPDeploymentRole needs ec2:TerminateInstances. Update the customer CloudFormation stack or role policy, then retry.");
    }
    throw error;
  }
}

export function registerAwsMarketplaceDeployTools(server, ctx) {
  // VODIA_UBUNTU_POC_CARD_V1
  registerUbuntuPocTools(server,ctx,{
    connection:resolveToolConnection,
    clientFor:ec2Client,
    identityFor:getCustomerIdentity
  });
  const { z, toolOutputSchema, scopedAudit, scopedSuccess, failure } = ctx;
  // VODIA_CLOUDFLARE_TEST2
  registerCloudflarePostdeploy(server,ctx,{
    cloudflare:postdeployCloudflare,
    authorize:async(input,extra)=>{
      const c=resolveToolConnection({customerId:input.customerId},extra,["MSP_ADMIN"]);
      return c.access?.identity?.subject;
    },
    readInstance:async(input,extra)=>{
      const c=resolveToolConnection({customerId:input.customerId},extra,["MSP_ADMIN"]);
      const out=await ec2Client(c.roleArn,c.externalId,input.region).send(new DescribeInstancesCommand({InstanceIds:[input.instanceId]}));
      const instance=(out.Reservations||[]).flatMap(r=>r.Instances||[]).find(i=>i.InstanceId===input.instanceId);
      assertOwnedInstance(instance,input.customerId,configuredMarketplaceProductCode());
      return instance;
    }
  });
  // VODIA_POSTDEPLOY_TEAMS_TEST1
  registerPostdeployReadiness(server,ctx,async(input,extra)=>{
    const c=resolveToolConnection({customerId:input.customerId},extra);
    const client=ec2Client(c.roleArn,c.externalId,input.region);
    const out=await client.send(new DescribeInstancesCommand({InstanceIds:[input.instanceId]}));
    const instance=(out.Reservations||[]).flatMap(r=>r.Instances||[]).find(i=>i.InstanceId===input.instanceId);
    if(!instance) throw new Error("PBX_INSTANCE_NOT_FOUND");
    assertOwnedInstance(instance,input.customerId,configuredMarketplaceProductCode());
    return instance;
  });


  // v0.14.9.18 AWS connection onboarding MCP App.
  server.registerResource(
    "Vodia AWS connection",
    AWS_CONNECT_UI_URI,
    { mimeType: "text/html;profile=mcp-app" },
    async () => {
      const { readFile } = await import("node:fs/promises");
      const html = await readFile(AWS_CONNECT_UI_HTML, "utf8");
      return { contents: [{ uri: AWS_CONNECT_UI_URI, mimeType: "text/html;profile=mcp-app", text: html }] };
    }
  );

  server.registerTool(
    "aws_connect_customer_account",
    {
      title: "Connect AWS account",
      description: "Opens the Vodia AWS connection UI. Customers enter the VodiaMCPDeploymentRole ARN and External ID once, test STS AssumeRole, and save the connection for future AWS deployment sessions.",
      inputSchema: {},
      outputSchema: toolOutputSchema,
      _meta: { ui: { resourceUri: AWS_CONNECT_UI_URI }, "ui/resourceUri": AWS_CONNECT_UI_URI },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async () => {
      try {
        const profile = sanitizeAwsConnectionProfile(loadAwsConnectionProfile());
        return scopedSuccess(
          { profile, changesMade: false },
          { operation: "AWS_CONNECTION_UI", readOnly: true },
          profile?.configured ? "AWS connection profile loaded." : "AWS connection setup is ready."
        );
      } catch (error) {
        return failure(error, "AWS connection profile load");
      }
    }
  );

  server.registerTool(
    "aws_get_customer_connection_profile",
    {
      title: "Get saved AWS connection",
      description: "Returns the saved AWS customer connection metadata without returning the External ID. Read-only.",
      inputSchema: {},
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async () => {
      try {
        const profile = sanitizeAwsConnectionProfile(loadAwsConnectionProfile());
        return scopedSuccess({ profile, changesMade: false }, { operation: "AWS_CONNECTION_PROFILE_GET", readOnly: true }, profile?.configured ? "Saved AWS connection found." : "No saved AWS connection is configured.");
      } catch (error) {
        return failure(error, "AWS connection profile read");
      }
    }
  );

  server.registerTool(
    "aws_save_customer_connection_profile",
    {
      title: "Test and save AWS connection",
      description: "Tests STS AssumeRole with the supplied VodiaMCPDeploymentRole ARN and External ID. Only after the STS check succeeds, saves an encrypted connection profile for reuse by future AWS tools.",
      inputSchema: {
        roleArn: z.string().min(20),
        externalId: z.string().min(8)
      },
      outputSchema: toolOutputSchema,
      _meta: { ui: { resourceUri: AWS_CONNECT_UI_URI, visibility: ["app"] }, "ui/resourceUri": AWS_CONNECT_UI_URI },
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true }
    },
    async ({ roleArn, externalId }) => {
      scopedAudit("aws_save_customer_connection_profile", { roleArn });
      try {
        const identity = await getCustomerIdentity(roleArn, externalId);
        const profile = saveAwsConnectionProfile({
          roleArn,
          externalId,
          account: identity.account,
          assumedRoleArn: identity.arn
        });
        return scopedSuccess({ profile, identity, changesMade: true }, { operation: "AWS_CONNECTION_PROFILE_SAVE", readOnly: false }, "AWS connection tested successfully and saved.");
      } catch (error) {
        return failure(error, "AWS connection test/save");
      }
    }
  );

  server.registerTool(
    "aws_check_customer_connection",
    {
      title: "Check customer AWS connection",
      description: "Assumes the customer's VodiaMCPDeploymentRole and returns the temporary STS caller identity. If roleArn/externalId are omitted, uses the saved AWS connection profile. Makes no infrastructure changes.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional()
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId }, extra) => {
      scopedAudit("aws_check_customer_connection", { customerId: customerId || null, roleArn });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const identity = await getCustomerIdentity(c.roleArn, c.externalId);
        return scopedSuccess({ identity, changesMade: false }, { operation: "AWS_STS_CUSTOMER_CHECK", readOnly: true }, "Customer AWS role assumed successfully.");
      } catch (error) {
        return failure(error, "AWS customer connection check");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_search_vodia",
    {
      title: "Search Vodia in AWS Marketplace",
      description: "Searches AWS Marketplace Discovery in the customer's account for Vodia listings. Uses the saved AWS connection when roleArn/externalId are omitted. Read-only.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional()
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId }, extra) => {
      scopedAudit("aws_marketplace_search_vodia", { customerId: customerId || null, roleArn });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const listings = await searchVodiaListings(c.roleArn, c.externalId);
        return scopedSuccess({ listings, discoveryRegion: AWS_DISCOVERY_REGION, changesMade: false }, { operation: "AWS_MARKETPLACE_SEARCH_VODIA", readOnly: true }, `Found ${listings.length} Marketplace listing(s) matching Vodia.`);
      } catch (error) {
        return failure(error, "AWS Marketplace Vodia search");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_get_offer",
    {
      title: "Get AWS Marketplace Vodia offer",
      description: "Reads available purchase options, offer terms, and fulfillment options for a Marketplace product. Does not subscribe or accept terms.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        productId: z.string().min(3),
        offerId: z.string().optional()
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId, productId, offerId }, extra) => {
      scopedAudit("aws_marketplace_get_offer", { customerId: customerId || null, roleArn, productId, offerId: offerId || null });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const result = await getMarketplaceOffer(c.roleArn, c.externalId, productId, offerId);
        return scopedSuccess({ ...result, changesMade: false }, { operation: "AWS_MARKETPLACE_GET_OFFER", readOnly: true }, "Marketplace purchase options and terms loaded; nothing was accepted.");
      } catch (error) {
        return failure(error, "AWS Marketplace offer discovery");
      }
    }
  );


  server.registerTool(
    "aws_marketplace_present_vodia_offer",
    {
      title: "Present Vodia AWS Marketplace offer",
      description: "Returns a customer-facing summary of the Vodia Marketplace offer: plans, current AWS Marketplace prices, seller, renewal availability, refund policy, legal documents, and AMI details. Read-only and suitable for showing directly in chat before purchase.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        productId: z.string().min(3),
        offerId: z.string().optional()
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId, productId, offerId }, extra) => {
      scopedAudit("aws_marketplace_present_vodia_offer", { customerId: customerId || null, roleArn, productId, offerId: offerId || null });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const raw = await getMarketplaceOffer(c.roleArn, c.externalId, productId, offerId);
        const offer = normalizeVodiaMarketplaceOffer(raw);
        return scopedSuccess({ offer, changesMade: false }, { operation: "AWS_MARKETPLACE_PRESENT_VODIA_OFFER", readOnly: true }, "Vodia Marketplace plans and terms are ready to present to the customer.");
      } catch (error) {
        return failure(error, "AWS Marketplace Vodia offer presentation");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_prepare_vodia_purchase",
    {
      title: "Prepare Vodia Marketplace license quote",
      description: "Creates an AWS Marketplace quote. Uses NEW for the first Vodia agreement and AMEND to add license quantity when an active agreement exists. It never accepts the quote automatically.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        productId: z.string().min(3),
        offerId: z.string().optional(),
        sourceAgreementId: z.string().min(3).optional(),
        dimensionKey: z.string().min(1),
        quantity: z.number().int().min(1).default(1),
        selectorValue: z.string().optional(),
        autoRenew: z.boolean()
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true }
    },
    async (input, extra) => {
      scopedAudit("aws_marketplace_prepare_vodia_purchase", {
        customerId: input.customerId || null,
        roleArn: input.roleArn,
        productId: input.productId,
        offerId: input.offerId || null,
        sourceAgreementId: input.sourceAgreementId || null,
        dimensionKey: input.dimensionKey,
        quantity: input.quantity,
        autoRenew: input.autoRenew
      });
      try {
        const c = resolveToolConnection(input, extra, ["MSP_ADMIN","CUSTOMER_ADMIN"]);
        const result = await prepareVodiaMarketplacePurchase(c.roleArn, c.externalId, input, {
          customerId: c.customerId,
          subject: c.access?.identity?.subject || null
        });
        return scopedSuccess(result, { operation: "AWS_MARKETPLACE_PREPARE_VODIA_PURCHASE", readOnly: false }, "AWS Marketplace quote created. It may be a NEW agreement or an AMENDMENT. Nothing has been accepted; require the exact approval string.");
      } catch (error) {
        return failure(error, "AWS Marketplace Vodia purchase preparation");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_accept_vodia_purchase",
    {
      title: "Accept Vodia Marketplace purchase",
      description: "Financially consequential action. Accepts a previously prepared AWS Marketplace agreement request only when the exact confirmation string from the quote is supplied. This can create a billable Marketplace agreement.",
      inputSchema: {
        agreementRequestId: z.string().min(3),
        confirmation: z.string().min(1)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true }
    },
    async ({ agreementRequestId, confirmation }, extra) => {
      scopedAudit("aws_marketplace_accept_vodia_purchase", { agreementRequestId });
      try {
        const result = await acceptVodiaMarketplacePurchase(agreementRequestId, confirmation, extra);
        return scopedSuccess(result, { operation: "AWS_MARKETPLACE_ACCEPT_VODIA_PURCHASE", readOnly: false }, "Vodia AWS Marketplace quote accepted. A new agreement or amendment may now create charges according to the approved quote.");
      } catch (error) {
        return failure(error, "AWS Marketplace Vodia purchase acceptance");
      }
    }
  );

  server.registerTool(
    "aws_license_manager_initialize",
    {
      title: "Initialize AWS License Manager",
      description: "One-time AWS setup. Creates only the License Manager core service-linked role in the connected customer account, then retries the existing read-only Vodia license evidence check. Requires exact confirmation.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        productId: z.string().min(3),
        confirmation: z.string().min(1)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId, productId, confirmation }, extra) => {
      scopedAudit("aws_license_manager_initialize", { customerId: customerId || null, roleArn, productId });
      try {
        const required="INITIALIZE AWS LICENSE MANAGER";
        if (confirmation!==required) {
          throw new Error("CONFIRMATION_REQUIRED: use exact phrase "+required);
        }
        const c=resolveToolConnection(
          { customerId, roleArn, externalId },
          extra,
          ["MSP_ADMIN","CUSTOMER_ADMIN"]
        );
        const credentials=customerCredentials(c.roleArn,c.externalId);
        const initialization=await initializeLicenseManagerServiceRole({credentials});

        let evidence=null;
        for (let attempt=0; attempt<5; attempt++) {
          if (attempt>0) await new Promise(resolve=>setTimeout(resolve,1000*(attempt+1)));
          evidence=await readLicenseEvidence({
            credentials,
            productId,
            productCode:configuredMarketplaceProductCode(),
            region:AWS_DISCOVERY_REGION
          });
          const missing=(evidence?.errors || []).some(x=>/service role not found/i.test(String(x)));
          if (!missing) break;
        }

        const stillPending=(evidence?.errors || []).some(x=>/service role not found/i.test(String(x)));
        return scopedSuccess({
          initialized:true,
          initialization,
          licenseManagerReady:!stillPending,
          evidence,
          customerId:c.customerId || null,
          changesMade:Boolean(initialization?.created)
        }, {
          operation:"AWS_LICENSE_MANAGER_INITIALIZE",
          readOnly:false
        }, stillPending
          ? "AWS License Manager service-linked role request completed, but AWS is still propagating the role. Retry the subscription check shortly."
          : "AWS License Manager initialized and license evidence check retried.");
      } catch(error) {
        return failure(error,"AWS License Manager initialization");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_check_subscription",
    {
      title: "Check AWS Marketplace subscription",
      description: "Checks for an ACTIVE PurchaseAgreement for the specified Marketplace product in the customer's account. Read-only.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        productId: z.string().min(3)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId, productId }, extra) => {
      scopedAudit("aws_marketplace_check_subscription", { customerId: customerId || null, roleArn, productId });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const result = await checkSubscription(c.roleArn, c.externalId, productId);
        const enriched = await enrichMarketplaceSubscriptionUsage(
          c.roleArn,
          c.externalId,
          c.customerId || null,
          productId,
          result.active ? result : { ...result, agreements: [] }
        );
        const summary = enriched.active
          ? ("Active Marketplace agreement(s) found: " + (enriched.agreements?.length ?? 0) + ". Existing EC2 deployments do not lock an ACTIVE agreement from another Vodia AMI launch.")
          : "No active Marketplace agreement found.";
        return scopedSuccess({ ...enriched, changesMade: false }, { operation: "AWS_MARKETPLACE_CHECK_SUBSCRIPTION", readOnly: true }, summary);
      } catch (error) {
        return failure(error, "AWS Marketplace subscription check");
      }
    }
  );

  server.registerTool(
    "aws_list_customer_ec2_instances",
    {
      title:"List this customer's Vodia PBX instances",
      description:"Read-only. Lists only Vodia-managed Marketplace EC2 instances tagged for the selected customer and product. Uses the connected customer's AWS deployment role.",
      inputSchema:{
        customerId:z.string().uuid(),
        productId:z.string().min(3),
        region:z.string().min(3).optional()
      },
      outputSchema:toolOutputSchema,
      annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:true}
    },
    async (input,extra)=>{
      scopedAudit("aws_list_customer_ec2_instances",{
        customerId:input.customerId,region:input.region||null
      });
      try {
        const c=resolveToolConnection(input,extra,["MSP_ADMIN","CUSTOMER_ADMIN","OPERATOR","READ_ONLY"]);
        if(c.customerId && c.customerId!==input.customerId){
          throw new Error("CUSTOMER_CONTEXT_MISMATCH: selected customer differs from AWS connection.");
        }
        const inventory=await listCustomerVodiaInstancesV3(
          c.roleArn,c.externalId,input.customerId,input.productId,input.region||null
        );
        return scopedSuccess({...inventory,customerId:input.customerId,changesMade:false},
          {operation:"AWS_EC2_LIST_CUSTOMER_VODIA_INSTANCES",readOnly:true},
          "Found "+inventory.instances.length+" matching Vodia PBX instance(s).");
      }catch(error){
        return failure(error,"Vodia PBX instance inventory");
      }
    }
  );

  server.registerTool(
    "aws_list_deployment_regions",
    {
      title: "List AWS deployment regions",
      description: "Lists EC2 regions available to the customer account. Read-only.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional()
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId }, extra) => {
      scopedAudit("aws_list_deployment_regions", { customerId: customerId || null, roleArn });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const client = ec2Client(c.roleArn, c.externalId, AWS_DISCOVERY_REGION);
        const out = await client.send(new DescribeRegionsCommand({ AllRegions: false }));
        const regions = (out.Regions || []).map(r => ({ regionName: r.RegionName, endpoint: r.Endpoint, optInStatus: r.OptInStatus }));
        return scopedSuccess({ regions, changesMade: false }, { operation: "AWS_EC2_LIST_REGIONS", readOnly: true }, `Found ${regions.length} available EC2 region(s).`);
      } catch (error) {
        return failure(error, "AWS EC2 region discovery");
      }
    }
  );

  server.registerTool(
    "aws_discover_deployment_network",
    {
      title: "Discover AWS deployment network",
      description: "Lists VPCs, subnets, security groups, and key pairs in a selected customer region. Read-only.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        region: z.string().min(3)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId, region }, extra) => {
      scopedAudit("aws_discover_deployment_network", { customerId: customerId || null, roleArn, region });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const result = await describeNetwork(c.roleArn, c.externalId, region);
        return scopedSuccess({ ...result, changesMade: false }, { operation: "AWS_EC2_DISCOVER_NETWORK", readOnly: true }, "Customer VPC, subnet, security-group, and key-pair inventory loaded.");
      } catch (error) {
        return failure(error, "AWS deployment network discovery");
      }
    }
  );

const VODIA_DEPLOYMENT_METHOD_V72 = true;

  server.registerTool(
    "aws_marketplace_prepare_vodia_one_click",
    {
      title: "Prepare Vodia Marketplace one-click deployment",
      description: "Read-only. Resolves the exact regional Vodia Marketplace AMI and chooses AWS/Vodia recommended defaults for instance type, default VPC, public subnet, default security group, public IP, and AMI default root storage. Makes no EC2 changes.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        productId: z.string().min(3),
        agreementId: z.string().min(3).optional(),
        region: z.string().min(3)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint:true, destructiveHint:false, openWorldHint:true }
    },
    async (input, extra) => {
      scopedAudit("aws_marketplace_prepare_vodia_one_click", {
        customerId:input.customerId||null,
        productId:input.productId,
        agreementId:input.agreementId||null,
        region:input.region
      });
      try {
        const c=resolveToolConnection(input,extra,["MSP_ADMIN","CUSTOMER_ADMIN","OPERATOR"]);
        const subscription=await checkSubscription(c.roleArn,c.externalId,input.productId);
        if(!subscription.active) throw new Error("SUBSCRIPTION_REQUIRED: no ACTIVE Vodia Marketplace agreement was found.");

        const agreement=input.agreementId
          ? subscription.agreements.find(a=>a?.agreementId===input.agreementId)
          : subscription.agreements[0];
        if(!agreement) throw new Error("AGREEMENT_NOT_ACTIVE: select an active Marketplace agreement.");

        const network=await describeNetwork(c.roleArn,c.externalId,input.region);
        const defaultVpc=(network.vpcs||[]).find(v=>v.isDefault && v.state==="available")
          || (network.vpcs||[]).find(v=>v.state==="available");
        if(!defaultVpc) throw new Error("ONE_CLICK_NO_VPC: no available VPC was found.");

        const vpcSubnets=(network.subnets||[]).filter(x=>x.vpcId===defaultVpc.vpcId && x.state==="available");
        const subnet=vpcSubnets.find(x=>x.mapPublicIpOnLaunch) || vpcSubnets[0];
        if(!subnet) throw new Error("ONE_CLICK_NO_SUBNET: no usable subnet was found in the selected VPC.");

        const groups=(network.securityGroups||[]).filter(x=>x.vpcId===defaultVpc.vpcId);
        const securityGroup=groups.find(x=>x.groupName==="default") || groups[0];
        if(!securityGroup) throw new Error("ONE_CLICK_NO_SECURITY_GROUP: no security group was found in the selected VPC.");

        const client=ec2Client(c.roleArn,c.externalId,input.region);
        const image=await resolveMarketplaceAmi(client,{
          productId:input.productId,
          productCode:configuredMarketplaceProductCode()
        });
        const access=await readVodiaMarketplaceAmiInstructions(c.roleArn,c.externalId,input.productId);
        const marketplaceAmi=imageDeploymentMetadata(image,input.productId,access);

        let instanceType=access?.recommendedInstanceType || null;
        let instanceTypeSource=instanceType ? "AWS Marketplace vendor recommendation" : "Vodia fallback";
        if(!instanceType){
          const discovered=(network.instanceTypes||[]).find(x=>x.recommended)
            || (network.instanceTypes||[]).find(x=>x.instanceType==="t3.medium")
            || (network.instanceTypes||[])[0];
          instanceType=discovered?.instanceType || "t3.medium";
        }

        let instanceTypeVerified=false;
        try{
          const types=await client.send(new DescribeInstanceTypesCommand({ InstanceTypes:[instanceType] }));
          const found=(types.InstanceTypes||[])[0];
          instanceTypeVerified=Boolean(found && (found.ProcessorInfo?.SupportedArchitectures||[]).includes("x86_64"));
        }catch(_e){}
        if(!instanceTypeVerified){
          const fallback=(network.instanceTypes||[]).find(x=>x.recommended)
            || (network.instanceTypes||[]).find(x=>x.instanceType==="t3.medium")
            || (network.instanceTypes||[])[0];
          if(fallback?.instanceType){
            instanceType=fallback.instanceType;
            instanceTypeSource="Region-compatible fallback";
            instanceTypeVerified=true;
          }
        }

        const rootMapping=(image.BlockDeviceMappings||[]).find(m=>m?.Ebs);
        const rootVolumeSizeGiB=rootMapping?.Ebs?.VolumeSize || null;

        return scopedSuccess({
          deploymentMethod:"ONE_CLICK_MARKETPLACE",
          selectedAgreement:{
            agreementId:agreement.agreementId||null,
            status:agreement.status||"ACTIVE"
          },
          region:input.region,
          marketplaceAmi,
          defaults:{
            instanceType,
            instanceTypeSource,
            instanceTypeVerified,
            vpcId:defaultVpc.vpcId,
            subnetId:subnet.subnetId,
            availabilityZone:subnet.availabilityZone||null,
            securityGroupId:securityGroup.groupId,
            securityGroupName:securityGroup.groupName||null,
            keyName:null,
            storageGiB:null,
            rootVolumeSizeGiB,
            storageSource:"Marketplace AMI default",
            associatePublicIp:true,
            iamInstanceProfileName:"VodiaPBXMarketplaceEntitlementRole"
          },
          network,
          changesMade:false
        }, {operation:"AWS_MARKETPLACE_PREPARE_VODIA_ONE_CLICK",readOnly:true},
        "One-click defaults prepared. No EC2 instance was launched.");
      } catch(error){
        return failure(error,"AWS Marketplace Vodia one-click preparation");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_plan_vodia_pbx_deployment",
    {
      title: "Plan Vodia PBX deployment on AWS",
      description: "Creates a short-lived deployment plan only after an ACTIVE AWS Marketplace agreement is verified. Performs EC2 RunInstances DryRun to validate IAM, Marketplace entitlement, AMI, network, instance profile, and launch parameters. Makes no EC2 changes.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        productId: z.string().min(3),
        agreementId: z.string().min(3).optional(),
        productCode: z.string().optional(),
        amiId: z.string().optional(),
        region: z.string().min(3),
        subnetId: z.string().min(3),
        securityGroupIds: z.array(z.string()).min(1),
        firewallMode: z.enum(["EXISTING","VODIA_DEDICATED"]).default("EXISTING"),
        firewallPreset: z.enum(["WEB_ONLY","PBX_VOICE"]).optional(),
        webCidr: z.string().optional(),
        voiceCidr: z.string().optional(),
        instanceType: z.string().min(3),
        iamInstanceProfileName: z.string().min(1).optional(),
        keyName: z.string().optional(),
        storageGiB: z.number().int().min(8).max(16384).optional(),
        associatePublicIp: z.boolean().default(true),
        deploymentMethod: z.enum(["MANAGED_EC2","ONE_CLICK_MARKETPLACE"]).optional().default("MANAGED_EC2"),
        name: z.string().min(1).max(128)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async (input, extra) => {
      const resolvedConnection = resolveToolConnection(input, extra, ["MSP_ADMIN","CUSTOMER_ADMIN","OPERATOR"]);
      input = { ...input, customerId: resolvedConnection.customerId, roleArn: resolvedConnection.roleArn, externalId: resolvedConnection.externalId };
      scopedAudit("aws_marketplace_plan_vodia_pbx_deployment", {
        roleArn: input.roleArn,
        productId: input.productId,
        region: input.region,
        subnetId: input.subnetId,
        instanceType: input.instanceType,
        name: input.name
      });
      try {
        // VODIA_ONE_CLICK_PRODUCT_DEFAULTS_V86
        if (input.deploymentMethod === "ONE_CLICK_MARKETPLACE") {
          input = {
            ...input,
            firewallMode: "VODIA_DEDICATED",
            firewallPreset: "PBX_VOICE"
          };
        }

        cleanExpiredPlans();
        const subscription = await checkSubscription(input.roleArn, input.externalId, input.productId);
        if (!subscription.active) {
          throw new Error("SUBSCRIPTION_REQUIRED: no ACTIVE AWS Marketplace PurchaseAgreement was found. Present the live offer, prepare an AWS quote, obtain explicit customer approval, and accept the quote before planning deployment.");
        }

        const selectedAgreement = input.agreementId
          ? subscription.agreements.find(a => a?.agreementId === input.agreementId)
          : subscription.agreements[0];
        if (!selectedAgreement) {
          throw new Error("AGREEMENT_NOT_ACTIVE: the selected AWS Marketplace agreement is no longer active. Refresh subscriptions and choose an active agreement.");
        }
        input = { ...input, agreementId: selectedAgreement.agreementId };

        const planningInventory=await scanVodiaManagedInventory(
          input.roleArn,input.externalId,input.customerId||null,input.productId
        );
        if ((planningInventory.regionErrors || []).length || !planningInventory.regionsScanned) {
          throw new Error("MARKETPLACE_INVENTORY_INCOMPLETE: refresh after resolving regional AWS read errors. No launch was attempted.");
        }
        const planningMatches=agreementInventoryMatches(planningInventory,selectedAgreement.agreementId);

        const client = ec2Client(input.roleArn, input.externalId, input.region);
        const existing = await findExistingManagedInstance(client, input.name, input.productId, input.customerId || null);
        if (existing) throw duplicateDeploymentError(existing, input.region, input.name);

        const image = await resolveMarketplaceAmi(client, input);
        const marketplaceAmiAccess = await readVodiaMarketplaceAmiInstructions(input.roleArn,input.externalId,input.productId);
        const marketplaceAmi = imageDeploymentMetadata(image,input.productId,marketplaceAmiAccess);
        const firewall = validateFirewallInput(input,marketplaceAmiAccess,image);
        if (firewall) {
          const subnets = await client.send(new DescribeSubnetsCommand({SubnetIds:[input.subnetId]}));
          const subnet = (subnets.Subnets || [])[0];
          if (!subnet || subnet.State !== "available") throw new Error("VODIA_FIREWALL_SUBNET_UNAVAILABLE");
          const groups = await client.send(new DescribeSecurityGroupsCommand({GroupIds:input.securityGroupIds}));
          if (!(groups.SecurityGroups || []).some(g=>g.VpcId===subnet.VpcId))
            throw new Error("VODIA_FIREWALL_VPC_MISMATCH: DryRun group and subnet must share a VPC.");
          firewall.vpcId = subnet.VpcId;
          // This DryRun validates the launch with the existing group only. The
          // dedicated firewall is created and attached after approval.
          try {
            await approved(client).send(new CreateSecurityGroupCommand({
            GroupName:`vodia-pbx-${randomUUID()}`,
              Description:"Vodia firewall permission preflight", VpcId:firewall.vpcId,
              TagSpecifications:[{ResourceType:"security-group",Tags:[{Key:"ManagedBy",Value:"VodiaMCP"}]}],
              DryRun:true
            }));
          } catch (error) {
            if (error?.name !== "DryRunOperation" && !/DryRunOperation/.test(String(error?.message||error))) throw error;
          }
        }
        const params = buildRunInstancesParams(input, image);
        await dryRunLaunch(client, params);

        const deploymentIdV86 = "vdp_" + randomUUID().replace(/-/g,"");
        addVodiaDeploymentIdentityTagV86(params,deploymentIdV86);

        const planId = randomUUID();
        const confirmation = `APPROVE DEPLOY ${input.name} IN ${input.region}`;
        const expiresAt = Date.now() + AWS_DEPLOY_PLAN_TTL_MS;
        deploymentPlans.set(planId, {
          planId,
          deploymentId: deploymentIdV86,
          roleArn: input.roleArn,
          externalId: input.externalId,
          customerId: input.customerId || null,
          productId: input.productId,
          agreementId: selectedAgreement.agreementId,
          agreementSummary: selectedAgreement,
          region: input.region,
          name: input.name,
          deploymentMethod: input.deploymentMethod || "MANAGED_EC2",
          imageId: image.ImageId,
          imageName: image.Name || null,
          productCodes: image.ProductCodes || [],
          marketplaceAmi,
          params,
          firewall,
          confirmation,
          createdAt: Date.now(),
          expiresAt
        });

        return scopedSuccess({
          planId,
          deploymentId: deploymentIdV86,
          expiresAt: new Date(expiresAt).toISOString(),
          confirmation,
          subscriptionVerified: true,
          selectedAgreement: {
            agreementId: selectedAgreement.agreementId || null,
            status: selectedAgreement.status || "ACTIVE",
            startTime: selectedAgreement.startTime || null,
            endTime: selectedAgreement.endTime || null,
            acceptanceTime: selectedAgreement.acceptanceTime || null
          },
          dryRunVerified: true,
          deployment: {
            name: input.name,
            region: input.region,
            deploymentMethod: input.deploymentMethod || "MANAGED_EC2",
            imageId: image.ImageId,
            imageName: image.Name || null,
            marketplaceAmi,
            instanceType: input.instanceType,
            subnetId: input.subnetId,
            securityGroupIds: firewall ? [] : input.securityGroupIds,
            firewall: firewall ? { mode:firewall.mode, preset:firewall.preset, vpcId:firewall.vpcId,
              source:firewall.source, rules:firewall.rules } : null,
            associatePublicIp: input.associatePublicIp,
            storageGiB: input.storageGiB || null,
            iamInstanceProfileName: input.iamInstanceProfileName
          },
          changesMade: false
        }, { operation: "AWS_MARKETPLACE_PLAN_VODIA_PBX_DEPLOYMENT", readOnly: true }, "Deployment plan validated. No instance has been launched. Use the exact confirmation string with the apply tool.");
      } catch (error) {
        return failure(error, "AWS Marketplace Vodia PBX deployment plan");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_apply_vodia_pbx_deployment",
    {
      title: "Deploy Vodia PBX on AWS",
      description: "Approval-gated EC2 launch for a previously validated Vodia Marketplace deployment plan. Requires the exact confirmation string returned by the planner.",
      inputSchema: {
        planId: z.string().uuid(),
        confirmation: z.string().min(1)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true }
    },
    async ({ planId, confirmation }, extra) => {
      scopedAudit("aws_marketplace_apply_vodia_pbx_deployment", { planId });
      try {
        cleanExpiredPlans();
        const plan = deploymentPlans.get(planId);
        if (!plan) throw new Error("PLAN_NOT_FOUND_OR_EXPIRED: create a new deployment plan.");
        if (confirmation !== plan.confirmation) throw new Error(`CONFIRMATION_MISMATCH: exact confirmation required: ${plan.confirmation}`);
        if (plan.customerId) {
          requireCustomerAccess(extra, plan.customerId, ["MSP_ADMIN","CUSTOMER_ADMIN","OPERATOR"]);
        } else if (REQUIRE_MSP_CUSTOMER_CONTEXT) {
          throw new Error("CUSTOMER_CONTEXT_REQUIRED: deployment plan is not bound to an MSP customer.");
        }

        const subscription = await checkSubscription(plan.roleArn, plan.externalId, plan.productId);
        if (!subscription.active) throw new Error("SUBSCRIPTION_NO_LONGER_ACTIVE: deployment aborted.");
        if (plan.agreementId && !subscription.agreements.some(a => a?.agreementId === plan.agreementId)) {
          throw new Error("SELECTED_AGREEMENT_NO_LONGER_ACTIVE: refresh Marketplace subscriptions and create a new deployment plan.");
        }

        const client = ec2Client(plan.roleArn, plan.externalId, plan.region);
        const lockKey = deploymentLockKey(plan);
        if (deploymentLocks.has(lockKey)) {
          throw new Error("DEPLOYMENT_ALREADY_IN_PROGRESS: a launch for this PBX is already being processed.");
        }

        deploymentLocks.add(lockKey);
        try {
          const launchInventory=await scanVodiaManagedInventory(
            plan.roleArn,plan.externalId,plan.customerId||null,plan.productId
          );
        if ((launchInventory.regionErrors || []).length || !launchInventory.regionsScanned) {
          throw new Error("MARKETPLACE_INVENTORY_INCOMPLETE: refresh after resolving regional AWS read errors. No launch was attempted.");
        }
          const launchMatches=agreementInventoryMatches(launchInventory,plan.agreementId);
          const existing = await findExistingManagedInstance(client, plan.name, plan.productId, plan.customerId || null);
          if (existing) throw duplicateDeploymentError(existing, plan.region, plan.name);

          const baseClientToken = "vodia-" + planId.replace(/-/g, "");
          const groupId = plan.firewall ? await createDedicatedFirewall(client,plan) : null;
          const launchParams = { ...plan.params };
          if (groupId) {
            if (launchParams.NetworkInterfaces) launchParams.NetworkInterfaces =
              launchParams.NetworkInterfaces.map(n=>({...n,Groups:[groupId]}));
            else launchParams.SecurityGroupIds = [groupId];
          }
          if (groupId) {
            try { await dryRunLaunch(client,launchParams); }
            catch (error) {
              try { await approved(client).send(new DeleteSecurityGroupCommand({GroupId:groupId})); }
              catch (cleanup) { throw new Error(`VODIA_FIREWALL_CLEANUP_NEEDED: group ${groupId}; ${String(error?.message||error)}; cleanup: ${String(cleanup?.message||cleanup)}`); }
              throw error;
            }
          }

          // V87: one-click capacity failover. A returned
          // InsufficientInstanceCapacity is a definite rejection (no instance
          // was created), so it is safe to retry another subnet/AZ. Reuse the
          // same dedicated Vodia security group, but use a distinct ClientToken
          // because the subnet parameter changes between attempts.
          const primarySubnetId =
            launchParams?.NetworkInterfaces?.[0]?.SubnetId ||
            launchParams?.SubnetId ||
            plan?.params?.NetworkInterfaces?.[0]?.SubnetId ||
            plan?.params?.SubnetId ||
            null;

          let candidateSubnetIds = primarySubnetId ? [primarySubnetId] : [];
          if (plan.deploymentMethod === "ONE_CLICK_MARKETPLACE" && primarySubnetId) {
            const network = await describeNetwork(plan.roleArn,plan.externalId,plan.region);
            const selectedSubnet = (network.subnets || []).find(row=>row.subnetId===primarySubnetId);
            const vpcId = selectedSubnet?.vpcId || plan.firewall?.vpcId || null;
            const primaryAz = selectedSubnet?.availabilityZone || null;
            const seenAz = new Set(primaryAz ? [primaryAz] : []);
            const fallbacks = (network.subnets || [])
              .filter(row=>
                row.subnetId &&
                row.subnetId!==primarySubnetId &&
                (!vpcId || row.vpcId===vpcId) &&
                row.state==="available" &&
                row.mapPublicIpOnLaunch===true
              )
              .sort((a,b)=>{
                const az=String(a.availabilityZone||"").localeCompare(String(b.availabilityZone||""));
                return az || String(a.subnetId||"").localeCompare(String(b.subnetId||""));
              })
              .filter(row=>{
                const az=row.availabilityZone || null;
                if(az && seenAz.has(az)) return false;
                if(az) seenAz.add(az);
                return true;
              })
              .map(row=>row.subnetId);
            candidateSubnetIds=[primarySubnetId,...fallbacks];
          }
          if(!candidateSubnetIds.length){
            throw new Error("EC2_SUBNET_REQUIRED: deployment plan has no subnet to launch into.");
          }

          const capacityAttempts=[];
          let out=null;
          let launchedSubnetId=primarySubnetId;

          for(let attemptIndex=0; attemptIndex<candidateSubnetIds.length; attemptIndex++){
            const subnetId=candidateSubnetIds[attemptIndex];
            const attemptParams=runParamsForSubnetV87(launchParams,subnetId);
            const clientToken=baseClientToken+"-"+String(attemptIndex+1);
            try {
              out=await approved(client).send(new RunInstancesCommand({...attemptParams,ClientToken:clientToken}));
              launchedSubnetId=subnetId;
              capacityAttempts.push({subnetId,status:"LAUNCHED"});
              break;
            } catch(error) {
              if(isInsufficientEc2CapacityErrorV87(error)){
                capacityAttempts.push({
                  subnetId,
                  status:attemptIndex<candidateSubnetIds.length-1 ? "CAPACITY_RETRY" : "CAPACITY_EXHAUSTED",
                  error:String(error?.message || error)
                });
                if(attemptIndex<candidateSubnetIds.length-1) continue;

                // Every submitted request was definitively rejected for
                // capacity, so no EC2 instance exists from these attempts.
                // The dedicated firewall can therefore be cleaned up safely.
                if(groupId){
                  try { await approved(client).send(new DeleteSecurityGroupCommand({GroupId:groupId})); }
                  catch(cleanup){
                    throw new Error(`VODIA_FIREWALL_CLEANUP_NEEDED: all EC2 attempts were rejected for capacity, but firewall ${groupId} could not be removed. cleanup: ${String(cleanup?.message||cleanup)}`);
                  }
                }
                throw new Error(
                  "EC2_INSUFFICIENT_CAPACITY_ALL_AZS: no instance was launched. " +
                  "Capacity was unavailable in all eligible one-click subnets/AZs in " + plan.region +
                  ". Retrying later or choosing another region is safe."
                );
              }

              // Non-capacity RunInstances errors may include transport/time-out
              // failures where AWS could have accepted the request. Preserve
              // the firewall and force reconciliation before retrying.
              if (groupId) throw new Error(
                `VODIA_LAUNCH_CHECK_AWS: request outcome unknown. Check for instance and retained firewall ${groupId} before retrying plan ${planId}. AWS: ${String(error?.message||error)}`
              );
              throw error;
            }
          }

          if(!out){
            throw new Error("EC2_LAUNCH_NO_RESULT: no RunInstances result was returned after one-click capacity attempts.");
          }
          const launchedInstance = (out.Instances || [])[0];
          const launchedInstanceId = String(launchedInstance?.InstanceId || "");
          if (!launchedInstanceId) throw new Error("EC2_LAUNCH_UNVERIFIED: RunInstances returned no instance ID.");

          const instance = await verifyLaunchedInstance(client, launchedInstanceId, {
            name: plan.name,
            productId: plan.productId,
            agreementId: plan.agreementId || null,
            customerId: plan.customerId || null,
            deploymentId: plan.deploymentId || null
          });

          upsertMarketplaceDeployment({
            customerId: plan.customerId || null,
            productId: plan.productId,
            agreementId: plan.agreementId || null,
            deploymentId: plan.deploymentId || null,
            instanceId: instance.InstanceId,
            name: plan.name,
            region: plan.region,
            availabilityZone: instance.Placement?.AvailabilityZone || null,
            subnetId: instance.SubnetId || launchedSubnetId || null,
            instanceState: instance.State?.Name || "pending",
            publicIpAddress: instance.PublicIpAddress || null,
            publicDnsName: instance.PublicDnsName || null,
            launchTime: instance.LaunchTime ? new Date(instance.LaunchTime).toISOString() : new Date().toISOString(),
            source: "mcp-launch-verified"
          });

          deploymentPlans.delete(planId);
          return scopedSuccess({
            deploymentId: plan.deploymentId || null,
            instanceId: instance.InstanceId,
            state: instance.State?.Name || "pending",
            privateIpAddress: instance.PrivateIpAddress || null,
            publicIpAddress: instance.PublicIpAddress || null,
            privateDnsName: instance.PrivateDnsName || null,
            publicDnsName: instance.PublicDnsName || null,
            imageId: plan.imageId,
            imageName: plan.imageName || null,
            marketplaceAmi: plan.marketplaceAmi || null,
            region: plan.region,
            availabilityZone: instance.Placement?.AvailabilityZone || null,
            subnetId: instance.SubnetId || launchedSubnetId || null,
            capacityFailoverUsed: Boolean(primarySubnetId && (instance.SubnetId || launchedSubnetId) !== primarySubnetId),
            capacityAttempts,
            name: plan.name,
            deploymentMethod: plan.deploymentMethod || "MANAGED_EC2",
            agreementId: plan.agreementId || null,
            marketplaceSubscriptionVerifiedBeforeLaunch: true,
            duplicateProtection: true,
            launchVerifiedByDescribeInstances: true,
            instanceIdSource: "DescribeInstances.InstanceId",
            customerTagVerified: Boolean(plan.customerId),
            firewallSecurityGroupId: groupId,
            changesMade: true
          }, { operation: "AWS_MARKETPLACE_APPLY_VODIA_PBX_DEPLOYMENT", readOnly: false }, `Vodia PBX EC2 instance ${instance.InstanceId} launched in ${plan.region}.`);
        } finally {
          deploymentLocks.delete(lockKey);
        }
      } catch (error) {
        return failure(error, "AWS Marketplace Vodia PBX deployment apply");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_plan_terminate_vodia_pbx",
    {
      title: "Plan Vodia PBX termination",
      description: "Read-only, customer-scoped termination preflight. Verifies Vodia ownership, Marketplace binding, termination protection, EBS volume impact, and ec2:TerminateInstances permission using AWS DryRun. Returns an exact approval phrase; it does not terminate anything.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        region: z.string().min(3),
        instanceId: z.string().regex(/^(?:i-[0-9a-f]{8}|i-[0-9a-f]{17})$/)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async (input, extra) => {
      scopedAudit("aws_marketplace_plan_terminate_vodia_pbx", { customerId:input.customerId||null, region:input.region, instanceId:input.instanceId });
      try {
        cleanExpiredTerminationPlans();
        const c=resolveToolConnection(input,extra,["MSP_ADMIN","CUSTOMER_ADMIN"]);
        const client=ec2Client(c.roleArn,c.externalId,input.region);
        const out=await client.send(new DescribeInstancesCommand({ InstanceIds:[input.instanceId] }));
        const instance=out.Reservations?.[0]?.Instances?.[0];
        if (!instance) throw new Error(`INSTANCE_NOT_FOUND: ${input.instanceId}`);
        const ledgerRecord=terminationLedgerRecord(input.instanceId,c.customerId);
        const target=validateTerminationTarget(instance,ledgerRecord,c.customerId);
        const state=String(instance.State?.Name||"unknown").toLowerCase();
        if (state === "terminated") throw new Error("INSTANCE_ALREADY_TERMINATED: refresh the subscription to reconcile its release state.");
        if (["shutting-down"].includes(state)) throw new Error("INSTANCE_TERMINATION_ALREADY_IN_PROGRESS: wait for AWS to report terminated.");

        const protection=await client.send(new DescribeInstanceAttributeCommand({
          InstanceId:input.instanceId,
          Attribute:"disableApiTermination"
        }));
        if (protection.DisableApiTermination?.Value === true) {
          throw new Error("TERMINATION_PROTECTION_ENABLED: disable EC2 API termination protection in AWS before retrying.");
        }
        await verifyTerminatePermission(client,input.instanceId);

        const volumes=terminationVolumeImpact(instance);
        const deletingVolumes=volumes.filter(volume=>volume.deleteOnTermination);
        const preservedVolumes=volumes.filter(volume=>!volume.deleteOnTermination);
        const planId=randomUUID();
        const confirmation=`TERMINATE VODIA PBX ${target.name} INSTANCE ${input.instanceId} IN ${input.region}`;
        const expiresAt=Date.now()+VODIA_TERMINATION_PLAN_TTL_MS;
        terminationPlans.set(planId,{
          planId,
          customerId:c.customerId||null,
          roleArn:c.roleArn,
          externalId:c.externalId,
          region:input.region,
          instanceId:input.instanceId,
          name:target.name,
          productId:target.productId,
          agreementId:target.agreementId,
          ledgerRecord,
          confirmation,
          createdAt:Date.now(),
          expiresAt
        });
        return scopedSuccess({
          planId,
          expiresAt:new Date(expiresAt).toISOString(),
          confirmation,
          irreversible:true,
          permissionDryRunVerified:true,
          terminationProtection:false,
          deployment:{
            customerId:c.customerId||null,
            name:target.name,
            instanceId:input.instanceId,
            region:input.region,
            state,
            marketplaceAgreementId:target.agreementId,
            marketplaceProductId:target.productId
          },
          volumes,
          volumesDeletedOnTermination:deletingVolumes,
          volumesPreservedAfterTermination:preservedVolumes,
          changesMade:false
        }, { operation:"AWS_MARKETPLACE_PLAN_TERMINATE_VODIA_PBX", readOnly:true }, "Termination preflight passed. No AWS resource was changed. Review volume impact and enter the exact approval phrase to terminate.");
      } catch (error) {
        return failure(error,"AWS Marketplace Vodia PBX termination plan");
      }
    }
  );

  server.registerTool(
    "aws_marketplace_apply_terminate_vodia_pbx",
    {
      title: "Terminate Vodia PBX instance",
      description: "Permanently terminates one preflighted customer-owned Vodia EC2 instance after exact approval. The Vodia deployment slot is released only after AWS later reports the instance terminated.",
      inputSchema: {
        planId: z.string().uuid(),
        confirmation: z.string().min(1)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint:false, destructiveHint:true, openWorldHint:true }
    },
    async ({planId,confirmation},extra) => {
      scopedAudit("aws_marketplace_apply_terminate_vodia_pbx",{planId});
      try {
        cleanExpiredTerminationPlans();
        const plan=terminationPlans.get(planId);
        if (!plan) throw new Error("TERMINATION_PLAN_NOT_FOUND_OR_EXPIRED: create a new termination plan.");
        if (confirmation !== plan.confirmation) throw new Error(`CONFIRMATION_MISMATCH: exact confirmation required: ${plan.confirmation}`);
        if (plan.customerId) requireCustomerAccess(extra,plan.customerId,["MSP_ADMIN","CUSTOMER_ADMIN"]);

        const client=ec2Client(plan.roleArn,plan.externalId,plan.region);
        const out=await client.send(new DescribeInstancesCommand({ InstanceIds:[plan.instanceId] }));
        const instance=out.Reservations?.[0]?.Instances?.[0];
        if (!instance) throw new Error(`INSTANCE_NOT_FOUND: ${plan.instanceId}`);
        const currentLedger=terminationLedgerRecord(plan.instanceId,plan.customerId) || plan.ledgerRecord;
        const target=validateTerminationTarget(instance,currentLedger,plan.customerId);
        if (target.name !== plan.name || target.agreementId !== plan.agreementId || target.productId !== plan.productId) {
          throw new Error("TERMINATION_TARGET_CHANGED: instance identity or Marketplace binding changed after planning.");
        }
        const state=String(instance.State?.Name||"unknown").toLowerCase();
        if (state === "terminated") throw new Error("INSTANCE_ALREADY_TERMINATED: no termination request was sent.");
        if (state === "shutting-down") throw new Error("INSTANCE_TERMINATION_ALREADY_IN_PROGRESS: no duplicate request was sent.");

        const terminated=await approved(client).send(new TerminateInstancesCommand({ InstanceIds:[plan.instanceId] }));
        const transition=(terminated.TerminatingInstances||[])[0]||{};
        const now=new Date().toISOString();
        upsertMarketplaceDeployment({
          ...(currentLedger||{}),
          customerId:plan.customerId||currentLedger?.customerId||null,
          productId:plan.productId,
          agreementId:plan.agreementId,
          instanceId:plan.instanceId,
          name:plan.name,
          region:plan.region,
          instanceState:transition.CurrentState?.Name||"shutting-down",
          terminationRequestedAt:now,
          terminationRequestedBy:"mcp-approved-plan",
          releaseAgreementOnTermination:false,
          agreementReleasedAt:null,
          source:"termination-requested"
        });
        terminationPlans.delete(planId);
        return scopedSuccess({
          instanceId:plan.instanceId,
          name:plan.name,
          region:plan.region,
          previousState:transition.PreviousState?.Name||state,
          state:transition.CurrentState?.Name||"shutting-down",
          terminationRequestedAt:now,
          agreementId:plan.agreementId,
          agreementReleasePending:false,
          agreementRemainsReusable:true,
          agreementReleased:false,
          changesMade:true
        }, { operation:"AWS_MARKETPLACE_APPLY_TERMINATE_VODIA_PBX", readOnly:false }, `Termination requested for ${plan.instanceId}. The EC2 instance will terminate; the active Marketplace agreement remains reusable.`);
      } catch (error) {
        return failure(error,"AWS Marketplace Vodia PBX termination apply");
      }
    }
  );

  server.registerTool(
    "aws_get_vodia_pbx_deployment_status",
    {
      title: "Get Vodia PBX deployment status",
      description: "Reads a customer-owned Vodia PBX EC2 deployment, AWS status checks, network addresses, configuration, scheduled events, and Marketplace binding.",
      inputSchema: {
        customerId: z.string().uuid().optional(),
        roleArn: z.string().min(20).optional(),
        externalId: z.string().min(8).optional(),
        region: z.string().min(3),
        instanceId: z.string().regex(/^(?:i-[0-9a-f]{8}|i-[0-9a-f]{17})$/)
      },
      outputSchema: toolOutputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true }
    },
    async ({ customerId, roleArn, externalId, region, instanceId }, extra) => {
      scopedAudit("aws_get_vodia_pbx_deployment_status", { customerId: customerId || null, roleArn, region, instanceId });
      try {
        const c = resolveToolConnection({ customerId, roleArn, externalId }, extra);
        const client = ec2Client(c.roleArn, c.externalId, region);
        const out = await client.send(new DescribeInstancesCommand({ InstanceIds: [instanceId] }));
        const instance = out.Reservations?.[0]?.Instances?.[0];
        if (!instance) throw new Error(`INSTANCE_NOT_FOUND: ${instanceId}`);

        // Customer isolation: v0.14.9.68+ instances carry the customer tag.
        // Legacy instances are accepted only when already reconciled into this
        // customer's Marketplace deployment ledger.
        const ledger = loadMarketplaceDeploymentLedger();
        const ledgerRecord = ledger.deployments.find(row =>
          row?.instanceId === instanceId &&
          (!c.customerId || !row.customerId || row.customerId === c.customerId)
        ) || null;
        const taggedCustomerId = requiredInstanceTag(instance, "VodiaMspCustomerId");
        const marketplaceProductCodeVerified=instanceHasConfiguredVodiaProductCode(instance);
        if (!marketplaceProductCodeVerified && c.customerId && taggedCustomerId && taggedCustomerId !== c.customerId) {
          throw new Error("DEPLOYMENT_CUSTOMER_MISMATCH: instance belongs to another MSP customer.");
        }
        if (!marketplaceProductCodeVerified && c.customerId && !taggedCustomerId && !ledgerRecord) {
          throw new Error("DEPLOYMENT_NOT_IN_CUSTOMER_LEDGER: legacy instance is not assigned to the selected customer.");
        }

        let instanceStatus = null;
        let statusChecksError = null;
        try {
          const statusOut = await client.send(new DescribeInstanceStatusCommand({
            InstanceIds: [instanceId],
            IncludeAllInstances: true
          }));
          instanceStatus = (statusOut.InstanceStatuses || [])[0] || null;
        } catch (statusError) {
          statusChecksError = String(statusError?.message || statusError);
        }

        const systemStatus = instanceStatus?.SystemStatus?.Status || null;
        const ec2InstanceStatus = instanceStatus?.InstanceStatus?.Status || null;
        const checks = [systemStatus, ec2InstanceStatus];
        const checksPassed = checks.filter(value => value === "ok").length;
        const checkedAt = new Date().toISOString();
        const pbxName = requiredInstanceTag(instance, "Name");
        const marketplaceAgreementId = requiredInstanceTag(instance, "VodiaMarketplaceAgreementId") || ledgerRecord?.agreementId || null;
        const marketplaceProductId = requiredInstanceTag(instance, "VodiaMarketplaceProductId") || ledgerRecord?.productId || null;
        const vodiaDeploymentId=requiredInstanceTag(instance,"VodiaDeploymentId") || ledgerRecord?.deploymentId || null;

        let marketplaceAmi=null;
        let marketplaceAmiVerificationError=null;
        if (marketplaceProductId && instance.ImageId) {
          try {
            const imageOut=await client.send(new DescribeImagesCommand({ ImageIds:[instance.ImageId] }));
            const deployedImage=(imageOut.Images || [])[0];
            const verifiedImage=verifyExactVodiaMarketplaceImage(deployedImage,{
              productId:marketplaceProductId,
              productCode:configuredMarketplaceProductCode()
            });
            const access=await readVodiaMarketplaceAmiInstructions(c.roleArn,c.externalId,marketplaceProductId);
            marketplaceAmi=imageDeploymentMetadata(verifiedImage,marketplaceProductId,access);
          } catch (error) {
            marketplaceAmiVerificationError=String(error?.message || error);
          }
        }

        let otherAgreementInstances=[];
        if(ledgerRecord?.releaseAgreementOnTermination && instance.State?.Name === "terminated" && marketplaceAgreementId && marketplaceProductId){
          const releaseInventory=await scanVodiaManagedInventory(
            c.roleArn,c.externalId,c.customerId||null,marketplaceProductId
          );
          otherAgreementInstances=agreementInventoryMatches(releaseInventory,marketplaceAgreementId)
            .filter(row=>row.instanceId!==instanceId);
        }
        const agreementReleased = Boolean(
          ledgerRecord?.releaseAgreementOnTermination &&
          instance.State?.Name === "terminated" &&
          otherAgreementInstances.length===0
        );
        const agreementReleasedAt = agreementReleased
          ? (ledgerRecord?.agreementReleasedAt || checkedAt)
          : (ledgerRecord?.agreementReleasedAt || null);

        if (ledgerRecord) {
          upsertMarketplaceDeployment({
            ...ledgerRecord,
            name: pbxName || ledgerRecord.name || null,
            instanceState: instance.State?.Name || ledgerRecord.instanceState || null,
            publicIpAddress: instance.PublicIpAddress || null,
            publicDnsName: instance.PublicDnsName || null,
            lastStatusCheckAt: checkedAt,
            agreementReleasedAt,
            source: agreementReleased ? "termination-confirmed" : "deployment-monitor"
          });
        }

        return scopedSuccess({
          instanceId,
          vodiaDeploymentId,
          state: instance.State?.Name || null,
          imageId: instance.ImageId || null,
          instanceType: instance.InstanceType || null,
          availabilityZone: instance.Placement?.AvailabilityZone || null,
          privateIpAddress: instance.PrivateIpAddress || null,
          publicIpAddress: instance.PublicIpAddress || null,
          privateDnsName: instance.PrivateDnsName || null,
          publicDnsName: instance.PublicDnsName || null,
          launchTime: instance.LaunchTime || null,
          checkedAt,
          pbxName,
          marketplaceAgreementId,
          marketplaceProductId,
          customerOwnershipVerified: Boolean(marketplaceProductCodeVerified || !c.customerId || taggedCustomerId === c.customerId || ledgerRecord),
          marketplaceProductCode:configuredMarketplaceProductCode()||null,
          marketplaceProductCodeVerified,
          marketplaceAmi,
          marketplaceAmiVerified:Boolean(marketplaceAmi?.verified),
          marketplaceAmiVerificationError,
          pbxAccessUrl:instance.PublicDnsName ? "https://"+instance.PublicDnsName : (instance.PublicIpAddress ? "https://"+instance.PublicIpAddress : null),
          sshUsername:marketplaceAmi?.sshUsername || "root",
          marketplaceUsageInstructions:marketplaceAmi?.usageInstructions || null,
          statusChecksAvailable: Boolean(instanceStatus),
          statusChecksPassed: checksPassed,
          statusChecksTotal: 2,
          statusCheckSummary: instanceStatus ? `${checksPassed}/2 passed` : "Unavailable",
          systemStatus,
          instanceStatus: ec2InstanceStatus,
          statusChecksError,
          scheduledEvents: (instanceStatus?.Events || []).map(event => ({
            code: event.Code || null,
            description: event.Description || null,
            notBefore: event.NotBefore || null,
            notAfter: event.NotAfter || null
          })),
          monitoringState: instance.Monitoring?.State || null,
          vpcId: instance.VpcId || null,
          subnetId: instance.SubnetId || null,
          securityGroupIds: (instance.SecurityGroups || []).map(group => group.GroupId).filter(Boolean),
          keyName: instance.KeyName || null,
          architecture: instance.Architecture || null,
          platformDetails: instance.PlatformDetails || null,
          rootDeviceName: instance.RootDeviceName || null,
          pbxApplicationReadiness: "NOT_CHECKED",
          terminationRequested: Boolean(ledgerRecord?.terminationRequestedAt),
          agreementReleasePending: Boolean(ledgerRecord?.releaseAgreementOnTermination && !agreementReleased),
          agreementReleased,
          agreementReleasedAt,
          agreementReleaseBlockedByInstances:otherAgreementInstances,
          changesMade: false
        }, { operation: "AWS_EC2_GET_VODIA_PBX_DEPLOYMENT_STATUS", readOnly: true }, `Instance ${instanceId} state: ${instance.State?.Name || "unknown"}.`);
      } catch (error) {
        return failure(error, "AWS Vodia PBX deployment status");
      }
    }
  );
}
