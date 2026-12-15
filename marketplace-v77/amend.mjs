function positiveInteger(value, label) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 1) {
    throw new Error(`${label} must be a whole number of at least 1.`);
  }
  return number;
}

export function selectAmendmentAgreement(agreements, requestedAgreementId = null) {
  const active = (agreements || []).filter(row => row?.agreementId && (!row.status || row.status === "ACTIVE"));
  if (!active.length) return null;
  if (requestedAgreementId) {
    const selected = active.find(row => row.agreementId === requestedAgreementId);
    if (!selected) throw new Error("SOURCE_AGREEMENT_NOT_ACTIVE: refresh Marketplace subscriptions and select an active agreement.");
    return selected;
  }
  if (active.length > 1) {
    throw new Error("MULTIPLE_ACTIVE_AGREEMENTS: select the exact agreement to amend; no purchase quote was created.");
  }
  return active[0];
}

function configurableTerm(acceptedTerms) {
  const matches = (acceptedTerms || [])
    .map(term => term?.configurableUpfrontPricingTerm)
    .filter(Boolean);
  if (matches.length !== 1) {
    throw new Error(`AMENDMENT_TERM_UNAVAILABLE: expected one configurable upfront pricing term; found ${matches.length}.`);
  }
  return matches[0];
}

function matchingRateCard(term, selectorValue) {
  return (term.rateCards || []).find(row =>
    (row?.selector?.value || row?.selectorValue) === selectorValue
  ) || null;
}

function rateCardDimensions(rateCard) {
  return rateCard?.rateCard || rateCard?.dimensions || [];
}

export function buildQuantityAmendment({acceptedTerms, dimensionKey, additionalQuantity, selectorValue}) {
  if (!dimensionKey) throw new Error("AMENDMENT_DIMENSION_REQUIRED: select a Vodia license plan.");
  const add = positiveInteger(additionalQuantity, "Additional license quantity");
  const term = configurableTerm(acceptedTerms);
  const configuration = term.configuration;
  if (!configuration?.selectorValue || !Array.isArray(configuration.dimensions)) {
    throw new Error("AMENDMENT_CONFIGURATION_MISSING: AWS did not return the current purchased duration and dimensions.");
  }
  const currentSelector = configuration.selectorValue;
  if (selectorValue && selectorValue !== currentSelector) {
    throw new Error(
      `AMENDMENT_DURATION_MISMATCH: the active agreement uses ${currentSelector}; the selected plan uses ${selectorValue}. ` +
      "An amendment cannot change the agreement duration."
    );
  }
  const rateCard = matchingRateCard(term, currentSelector);
  if (!rateCard) {
    throw new Error(`AMENDMENT_RATE_CARD_MISSING: no accepted rate card was found for ${currentSelector}.`);
  }
  const offeredDimensions = new Set(rateCardDimensions(rateCard).map(row => row?.dimensionKey).filter(Boolean));
  if (!offeredDimensions.has(dimensionKey)) {
    throw new Error(`AMENDMENT_PLAN_NOT_IN_AGREEMENT: ${dimensionKey} is not available in the active agreement's rate card.`);
  }

  const values = new Map();
  for (const row of configuration.dimensions) {
    if (!row?.dimensionKey) continue;
    const value = Number(row.dimensionValue || 0);
    if (!Number.isInteger(value) || value < 0) {
      throw new Error(`AMENDMENT_CURRENT_QUANTITY_INVALID: ${row.dimensionKey} has an invalid quantity.`);
    }
    values.set(row.dimensionKey, value);
  }
  const oldQuantity = values.get(dimensionKey) || 0;
  const otherPurchased = [...values].some(([key, value]) => key !== dimensionKey && value > 0);
  const constraints = rateCard.constraints || {};
  if (oldQuantity === 0 && otherPurchased && String(constraints.multipleDimensionSelection || "").toLowerCase() !== "allowed") {
    throw new Error(
      `AMENDMENT_DIFFERENT_PLAN_NOT_ALLOWED: the active agreement does not allow multiple plan dimensions. ` +
      `Adding ${dimensionKey} would require a supported agreement replacement or seller upgrade offer.`
    );
  }
  if (oldQuantity > 0 && String(constraints.quantityConfiguration || "").toLowerCase() === "disallowed") {
    throw new Error(`AMENDMENT_QUANTITY_NOT_ALLOWED: the active agreement does not allow increasing ${dimensionKey}.`);
  }

  const newQuantity = oldQuantity + add;
  values.set(dimensionKey, newQuantity);
  const dimensions = [...values]
    .filter(([, value]) => value > 0)
    .map(([key, value]) => ({dimensionKey:key, dimensionValue:value}));

  return {
    requestedTerms: [{
      id: term.id,
      configuration: {
        configurableUpfrontPricingTermConfiguration: {
          selectorValue: currentSelector,
          dimensions
        }
      }
    }],
    quantityChange: {
      dimensionKey,
      additionalQuantity:add,
      oldQuantity,
      newQuantity,
      selectorValue:currentSelector,
      resultingDimensions:dimensions
    }
  };
}
