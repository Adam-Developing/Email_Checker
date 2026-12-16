// Plain-language report model for Email Security Analyser.
// Calculates points earned and points lost for each check with concise, clear explanations.

export const COLORS = {
    red: "#d94848",
    amber: "#f5a623",
    green: "#0d8a4f",
    inkRed: "#8f1d1d",
    inkAmber: "#8a5a07",
    inkGreen: "#0a6b3e",
    inkNeutral: "#002B4D",
    grey: "#9aa4af",
};

export const VERDICTS = {
    safe: {
        color: COLORS.green,
        ink: COLORS.inkGreen,
        glyph: "✓",
        heroBg: "#f4fbf7",
        title: "Looks Genuine",
        badge: { label: "Looks Genuine", bg: "#eaf7f0", border: "#bfe4d0" },
    },
    suspicious: {
        color: COLORS.amber,
        ink: COLORS.inkAmber,
        glyph: "!",
        heroBg: "#fffaf0",
        title: "Suspicious",
        badge: { label: "Suspicious", bg: "#fff6e6", border: "#f0d9ab" },
    },
    highrisk: {
        color: COLORS.red,
        ink: COLORS.inkRed,
        glyph: "!",
        heroBg: "#fdf3f3",
        title: "Likely a Scam",
        badge: { label: "Likely a Scam", bg: "#fdeeee", border: "#eec4c4" },
    },
};

// Maximum points per check; mirrors AllChecks in Backend/scoreSettings.go.
const MAX = {
    domain: 30,
    emailSpoofing: 20,
    companyIdentified: 3,
    companyVerified: 20,
    realism: 25,
    phone: 4,
    urls: 10,
    attachments: 3,
};

const THIRD_PARTY_OR_REDIRECT_PATTERNS = [
    /\b(supabase|firebase|auth0|cognito|okta|clerk|stytch|zendesk|freshdesk|salesforce|hubspot|sendgrid|mailchimp|mailgun|postmark|klaviyo|marketo|intercom|clickmeter|bitly|tinyurl|branch\.io|appsflyer|adjust\.com)\b/i,
    /\b(third-party|third party|external service|external provider|external auth|external host|external platform|external site|external domain|external url|external link|different domain|another domain|separate domain|other domain|different service|another service|other service|redirect|redirects|redirecting|redirection|subdomain|sub-domain|tracking link|tracked link|click tracking|link tracking|click tracker|link tracker|click log|link log|click logging|link logging|link destination|url destination|destination domain|link goes to|links go to|link points to|links point to|link leads to|links lead to|link directs to|links direct to|link routes to|links route to|link doesn't match|link does not match|links don't match|links do not match|mismatched link|mismatched url|mismatched domain|hosted on|hosted by)\b/i,
];

const GENUINE_SCAM_PATTERNS = /\b(phish|impersonat|blackmail|extort|ransom|malware|trojan|virus|threat|stolen|steal|credential harvest|harvest credentials|password theft|wire transfer|gift card|crypto|bitcoin|lottery|inheritance|fake invoice|fraudulent invoice|urgent demand|account suspension|account locked)\b/i;

export function isThirdPartyOrRedirectRealismReason(reason) {
    if (!reason || typeof reason !== "string") return false;
    const text = reason.trim();
    if (!text) return false;
    if (GENUINE_SCAM_PATTERNS.test(text)) return false;
    return THIRD_PARTY_OR_REDIRECT_PATTERNS.some((p) => p.test(text));
}

export function createEmptyResults(enabledChecks = {}) {
    return {
        enabled: { ...enabledChecks },
        maxScore: null,
        domain: null,
        emailSpoofing: null,
        requestedAction: null,
        urlTotal: null,
        urlsToScan: [],
        skippedURLs: [],
        urlResults: [],
        urlAnalysis: null,
        attachments: null,
        text: null,
        rendered: null,
        final: null,
    };
}

export function verdictForPercent(pct) {
    if (pct === null) return null;
    if (pct < 40) return "highrisk";
    if (pct < 70) return "suspicious";
    return "safe";
}

export function formatPoints(value) {
    return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

function average(values) {
    return values.length ? values.reduce((a, b) => a + b, 0) / values.length : 0;
}

function truncate(text, max) {
    const clean = (text || "").replace(/\s+/g, " ").trim();
    if (clean.length <= max) return clean;
    const cut = clean.slice(0, max);
    const lastStop = cut.lastIndexOf(". ");
    return lastStop > max * 0.5 ? cut.slice(0, lastStop + 1) : `${cut.replace(/\s+\S*$/, "")}…`;
}

// Gathers facts from all available backend check outputs.
function gatherFacts(results) {
    const enabled = results.enabled || {};
    const on = (key) => enabled[key] !== false;

    const analyses = [];
    if (on("checkTextAnalysis")) analyses.push({ kind: "text", data: results.text });
    if (on("checkRenderedAnalysis")) analyses.push({ kind: "rendered", data: results.rendered });
    const contentOn = analyses.length > 0;
    const ran = analyses.filter((a) => a.data && !a.data.error);

    const identifiedIn = ran.filter((a) => a.data.companyIdentification?.identified && a.data.companyIdentification.name);
    const company = identifiedIn.length ? identifiedIn[0].data.companyIdentification.name : "";
    const verified = ran.some((a) => a.data.companyVerification?.verified);

    const domain = on("checkDomain") ? results.domain : null;
    const senderDomain = domain?.suspectSubdomain || "";
    const impersonation = domain?.status === "DomainImpersonation";
    const exactMatch = domain?.status === "DomainExactMatch";
    const officialDomain = impersonation ? domain.matchedDomain : (exactMatch && verified ? senderDomain : "");

    const flaggedByReport = new Map();
    for (const v of results.urlAnalysis?.urlVerdicts || []) {
        if (v && v.report) flaggedByReport.set(v.report, v.score);
    }
    const completedResultsMap = new Map();
    for (const r of (results.urlResults || [])) {
        completedResultsMap.set(r.url, {
            url: r.url,
            report: r.report || "",
            kind: r.error ? "error" : (r.finalDecision ? "malicious" : "clean"),
            flagged: flaggedByReport.has(r.report) ? flaggedByReport.get(r.report) : null,
            error: r.error || "",
        });
    }

    const scannedUrls = [];
    if (results.urlsToScan && results.urlsToScan.length > 0) {
        for (const u of results.urlsToScan) {
            if (completedResultsMap.has(u)) {
                scannedUrls.push(completedResultsMap.get(u));
            } else if (!results.urlAnalysis) {
                scannedUrls.push({
                    url: u,
                    report: "",
                    kind: "pending",
                    flagged: null,
                    error: "",
                });
            }
        }
        for (const [url, item] of completedResultsMap.entries()) {
            if (!results.urlsToScan.includes(url)) {
                scannedUrls.push(item);
            }
        }
    } else {
        scannedUrls.push(...completedResultsMap.values());
    }

    const skippedSource = (results.urlAnalysis?.skippedURLs && results.urlAnalysis.skippedURLs.length > 0)
        ? results.urlAnalysis.skippedURLs
        : (results.skippedURLs || []);
    const skippedSensitiveCount = results.urlAnalysis?.skippedSensitiveCount || skippedSource.length;
    const skippedSensitiveReasons = results.urlAnalysis?.skippedSensitiveReasons || skippedSource.map((s) => s.category || "sensitive link");
    const skippedReasonSummary = Array.from(new Set(skippedSensitiveReasons)).join(", ");
    const skippedUrls = skippedSource.map((s) => ({
        url: s.url,
        report: "",
        kind: "skipped",
        reason: s.category || "sensitive link",
        flagged: null,
        error: "",
    }));
    const urls = [...scannedUrls, ...skippedUrls];
    const urlsOn = on("checkUrls");
    const urlsServerDisabled = results.urlAnalysis?.status === "Disabled";
    const maliciousCount = Math.max(results.urlAnalysis?.maliciousCount || 0, urls.filter((u) => u.kind === "malicious").length);
    const urlErrorCount = urls.filter((u) => u.kind === "error").length;
    const urlCount = Math.max(scannedUrls.length, results.urlTotal || 0, results.urlsToScan?.length || 0);
    const urlMessage = results.urlAnalysis?.message || "";

    const attachmentsOn = on("checkAttachments");
    const attachmentFound = attachmentsOn && !!results.attachments?.found;
    const attachmentName = attachmentFound
        ? (results.attachments.message || "").replace(/^Found dangerous attachment:\s*/i, "").trim() || "executable file"
        : "";

    // Neutralize false realism flags triggered solely by legitimate third-party services/subdomains/redirects
    for (const a of ran) {
        if (a.data?.realismAnalysis) {
            const r = a.data.realismAnalysis;
            const assess = (a.data.overallAssessment || "").trim();
            if (!r.isRealistic && (isThirdPartyOrRedirectRealismReason(r.reason || "") || isThirdPartyOrRedirectRealismReason(assess))) {
                r.isRealistic = true;
                r.reason = "Wording reads naturally with no signs of phishing, manipulation, or urgency.";
                r.scoreImpact = MAX.realism;
            } else if (r.isRealistic && isThirdPartyOrRedirectRealismReason(r.reason || "")) {
                r.reason = "Wording reads naturally with no signs of phishing, manipulation, or urgency.";
            }
        }
    }

    const realismKnown = ran.filter((a) => a.data.realismAnalysis);
    const unrealistic = realismKnown.filter((a) => !a.data.realismAnalysis.isRealistic);
    const realismReason = ((unrealistic[0] || realismKnown[0])?.data.realismAnalysis.reason || "").trim();
    let overallAssessment = (ran.find((a) => a.data?.overallAssessment)?.data?.overallAssessment || "").trim();
    if (isThirdPartyOrRedirectRealismReason(overallAssessment)) {
        overallAssessment = "Legitimate presentation with standard external service links.";
    }

    const phones = new Map();
    for (const a of ran) {
        for (const p of a.data.contactMethodAnalysis?.phoneNumbers || []) {
            if (!p?.phoneNumber) continue;
            phones.set(p.phoneNumber, (phones.get(p.phoneNumber) || false) || !!p.isValid);
        }
    }
    const invalidPhones = [...phones].filter(([, valid]) => !valid).map(([n]) => n);
    const validPhones = [...phones].filter(([, valid]) => valid).map(([n]) => n);

    const failed = [];
    if (domain?.status === "Error") failed.push("Sender domain check");
    for (const a of analyses) {
        if (a.data?.error) failed.push(a.kind === "text" ? "Text analysis" : "Rendered image analysis");
    }

    const isChecking = !results.final;
    const domainArrived = !!results.domain;
    const spoofOn = on("checkEmailSpoofing");
    const spoof = spoofOn ? results.emailSpoofing : null;
    const spoofArrived = !!results.emailSpoofing;
    const spoofDetected = spoof?.status === "Spoofed";
    const urlsArrived = !!results.urlAnalysis;
    const attachmentsArrived = !!results.attachments;
    const contentArrived = ran.length > 0 || (analyses.length > 0 && analyses.every((a) => a.data));

    // Requested action analysis (password reset, account activation, etc.)
    const requestedActionData = results.requestedAction
        || results.final?.requestedAction
        || null;
    let isRequestedAction = !!requestedActionData?.isRequestedAction;
    let requestedCategory = requestedActionData?.category || "";
    let requestedMessage = requestedActionData?.warningMessage || "";
    let requestedTitle = requestedActionData?.warningTitle || "";

    const requestedUrlCategories = ["password reset", "account activation", "account confirmation", "one-time login", "verification code"];
    const foundSensitiveCategories = (skippedSensitiveReasons || []).filter((cat) =>
        requestedUrlCategories.some((req) => (cat || "").toLowerCase().includes(req.toLowerCase()))
    );

    if (!isRequestedAction && foundSensitiveCategories.length > 0) {
        isRequestedAction = true;
        requestedCategory = foundSensitiveCategories[0];
    }

    if (!isRequestedAction) {
        const textAction = (results.text?.actionAnalysis?.action || "").toLowerCase();
        const textSummary = (results.text?.summary || "").toLowerCase();
        const textAssessment = (results.text?.overallAssessment || "").toLowerCase();
        const renderedAction = (results.rendered?.actionAnalysis?.action || "").toLowerCase();
        const renderedSummary = (results.rendered?.summary || "").toLowerCase();
        const combinedText = `${textAction} ${textSummary} ${textAssessment} ${renderedAction} ${renderedSummary}`;

        const isCommerceOrOrder = /\b(order|sale|sold|bought|purchase|shipping|postage|dispatch|tracking|delivery|invoice|receipt|listing|bid|buyer|seller)\b/i.test(combinedText);

        if (/\b(reset\s*(your\s*)?password|password\s*reset|change\s*(your\s*)?password|forgot\s*(your\s*)?password|recover\s*(your\s*)?account)\b/i.test(combinedText)) {
            isRequestedAction = true;
            requestedCategory = "password reset";
        } else if (/\b(activate\s*(your\s*)?account|account\s*activation|activate\s*(your\s*)?registration)\b/i.test(combinedText)) {
            isRequestedAction = true;
            requestedCategory = "account activation";
        } else if (!isCommerceOrOrder && /\b(confirm\s*(your\s*)?(email|account)|verify\s*(your\s*)?(email|account)|email\s*verification|account\s*verification|confirm\s*(your\s*)?registration|complete\s*(your\s*)?registration)\b/i.test(combinedText)) {
            isRequestedAction = true;
            requestedCategory = "account confirmation";
        } else if (/\b(magic\s*link|one-time\s*(passcode|password|code|login)|verification\s*code|security\s*code|sign-in\s*code|2fa\s*code|otp)\b/i.test(combinedText)) {
            isRequestedAction = true;
            requestedCategory = "one-time login";
        }
    }

    const textData = (on("checkTextAnalysis") && results.text && !results.text.error) ? results.text : null;
    const renderedData = (on("checkRenderedAnalysis") && results.rendered && !results.rendered.error) ? results.rendered : null;
    const hasBothContentAnalyses = !!textData && !!renderedData;

    return {
        results, on, analyses, contentOn, ran, identifiedIn, company, verified,
        textData, renderedData, hasBothContentAnalyses,
        domain, senderDomain, impersonation, exactMatch, officialDomain,
        spoof, spoofOn, spoofArrived, spoofDetected,
        urls, urlsOn, urlsServerDisabled, maliciousCount, urlErrorCount, urlCount,
        skippedSensitiveCount, skippedSensitiveReasons, skippedReasonSummary, urlMessage,
        attachmentsOn, attachmentFound, attachmentName,
        realismKnown, unrealistic, realismReason, overallAssessment,
        phones, invalidPhones, validPhones, failed,
        isRequestedAction, requestedCategory, requestedTitle, requestedMessage,
        isChecking, domainArrived, urlsArrived, attachmentsArrived, contentArrived,
    };
}

// Builds individual check items (sorted from lowest points to highest):
// 1. User-Requested Action Warning (0 pts)
// 2. Organization Identified (max 3 pts)
// 3. Safe Attachments (max 3 pts)
// 4. Verified Phone Number (max 4 pts)
// 5. Safe Links (max 10 pts)
// 6. Email Spoofing (max 20 pts)
// 7. Sender Address Verified (max 20 pts)
// 8. Legitimate Tone & Content (max 25 pts)
// 9. Domain Checks (Official Domain / No Domain Spoofing) (max 30 pts)
function buildChecks(f) {
    const r = f.results;
    const checks = [];
    const contentPoints = (pick) => (f.ran.length ? average(f.ran.map((a) => pick(a.data) || 0)) : 0);
    const contentHasError = f.contentOn && f.ran.length === 0 && (!f.isChecking || f.contentArrived);
    const company = f.company;

    // 1. Organization Identified (max 3)
    if (f.contentOn) {
        if (f.isChecking && !f.contentArrived) {
            checks.push({
                key: "companyIdentified",
                title: "Organization Identified",
                points: 0,
                lost: 0,
                max: MAX.companyIdentified,
                isPending: true,
                reason: "Identifying sender organization…",
                severity: 20,
            });
        } else if (contentHasError) {
            checks.push({
                key: "companyIdentified",
                title: "Organization Check Failed",
                points: MAX.companyIdentified,
                lost: 0,
                max: MAX.companyIdentified,
                isGained: true,
                isServerError: true,
                reason: "This check could not be ran due to a server error.",
                severity: 0,
            });
        } else {
            const idPoints = contentPoints((d) => d.companyIdentification?.scoreImpact);
            const earnedId = Math.max(0, Math.min(MAX.companyIdentified, idPoints));
            const lostId = Math.max(0, MAX.companyIdentified - earnedId);
            const isGained = earnedId > 0;

            if (f.hasBothContentAnalyses) {
                const tId = f.textData.companyIdentification;
                const rId = f.renderedData.companyIdentification;
                const tIdent = !!tId?.identified;
                const rIdent = !!rId?.identified;
                const tName = (tId?.name || "").trim();
                const rName = (rId?.name || "").trim();
                const isSame = (tIdent === rIdent) && (tName.toLowerCase() === rName.toLowerCase());

                if (!isSame) {
                    const textReason = tIdent && tName
                        ? `Recognized claimed sender as ${tName}.`
                        : (tIdent ? "Recognized legitimate sender organization." : "No organization identified in text.");
                    const renderedReason = rIdent && rName
                        ? `Recognized claimed sender as ${rName}.`
                        : (rIdent ? "Recognized legitimate sender organization." : "No organization identified in rendered layout.");
                    const diff = {
                        text: textReason,
                        rendered: renderedReason,
                    };
                    const title = (tIdent && rIdent)
                        ? "Organization Identified (Discrepancy)"
                        : "Organization Identified (Partial)";
                    checks.push({
                        key: "companyIdentified",
                        title,
                        points: earnedId,
                        lost: lostId,
                        max: MAX.companyIdentified,
                        isGained,
                        isWarning: earnedId > 0 && lostId > 0,
                        pillText: earnedId > 0 ? `+${formatPoints(earnedId)} pts` : (lostId > 0 ? `-${formatPoints(lostId)} pts` : "0 pts"),
                        reason: `Text analysis: ${textReason} • Rendered analysis: ${renderedReason}`,
                        diff,
                        severity: 20,
                    });
                } else {
                    checks.push({
                        key: "companyIdentified",
                        title: isGained ? "Organization Identified" : "No Organization Identified",
                        points: earnedId,
                        lost: lostId,
                        max: MAX.companyIdentified,
                        isGained,
                        reason: isGained
                            ? (company ? `Recognized claimed sender as ${company}.` : "Recognized legitimate sender organization.")
                            : "No specific organization or company was identified in the email.",
                        severity: 20,
                    });
                }
            } else {
                checks.push({
                    key: "companyIdentified",
                    title: isGained ? "Organization Identified" : "No Organization Identified",
                    points: earnedId,
                    lost: lostId,
                    max: MAX.companyIdentified,
                    isGained,
                    reason: isGained
                        ? (company ? `Recognized claimed sender as ${company}.` : "Recognized legitimate sender organization.")
                        : "No specific organization or company was identified in the email.",
                    severity: 20,
                });
            }
        }
    }

    // 2. Domain Checks (No Brand Impersonation / Unregistered Domain / Official Domain) (max 30)
    if (f.on("checkDomain")) {
        const d = f.domain;
        const isDomainError = (!f.isChecking && !f.domainArrived) || (d && (d.status === "Error" || !!d.error));

        if (f.isChecking && !f.domainArrived && !isDomainError) {
            checks.push({
                key: "domainImpersonation",
                title: "No Brand Impersonation",
                points: 0,
                lost: 0,
                max: MAX.domain,
                isPending: true,
                reason: "Checking sender domain against known brand names…",
                severity: 55,
            });
        } else if (isDomainError) {
            checks.push({
                key: "domainImpersonation",
                title: "Domain Check Failed",
                points: MAX.domain,
                lost: 0,
                max: MAX.domain,
                isGained: true,
                isServerError: true,
                reason: "This check could not be ran due to a server error.",
                severity: 0,
            });
        } else {
            const sd = f.senderDomain || "Sender domain";
            const impact = typeof d.scoreImpact === "number" ? d.scoreImpact : 0;
            const earned = Math.max(0, Math.min(MAX.domain, impact));
            const lost = Math.max(0, MAX.domain - earned);

            if (d.status === "DomainExactMatch") {
                checks.push({
                    key: "domain",
                    title: "Official Domain",
                    points: earned,
                    lost: 0,
                    max: MAX.domain,
                    isGained: true,
                    reason: f.verified && f.company
                        ? `Domain "${sd}" is an official domain owned by ${f.company}.`
                        : `Domain "${sd}" matches a verified, authentic company entry.`,
                    severity: 0,
                });
            } else if (d.status === "DomainNoSimilarity") {
                // Earned points for not impersonating known brands
                checks.push({
                    key: "domainImpersonation",
                    title: "No Brand Impersonation",
                    points: earned,
                    lost: 0,
                    max: earned,
                    isGained: true,
                    reason: `Domain "${sd}" does not mimic known brand names.`,
                    severity: 55,
                });
                // Lost points for not being registered in official business registries
                if (lost > 0) {
                    checks.push({
                        key: "unregisteredDomain",
                        title: "Unregistered Domain",
                        points: 0,
                        lost,
                        max: lost,
                        isGained: false,
                        isWarning: true,
                        reason: `Domain "${sd}" is not recognized in official business registries.`,
                        severity: 55,
                    });
                }
            } else if (d.status === "freeMailMatch") {
                checks.push({
                    key: "webmail",
                    title: "Standard Public Webmail",
                    points: earned,
                    lost: 0,
                    max: earned,
                    isGained: true,
                    reason: `Sent through a standard email provider (${sd}).`,
                    severity: 60,
                });
                if (lost > 0) {
                    checks.push({
                        key: "freeMail",
                        title: "Free Webmail Address",
                        points: 0,
                        lost,
                        max: lost,
                        isGained: false,
                        reason: `Sent from a free email address (${sd}) instead of an official company domain.`,
                        severity: 60,
                    });
                }
            } else if (d.status === "DomainImpersonation") {
                checks.push({
                    key: "domainImpersonation",
                    title: "Domain Impersonation",
                    points: 0,
                    lost,
                    max: MAX.domain,
                    isGained: false,
                    reason: `Domain "${sd}" mimics "${d.matchedDomain}" to impersonate them.`,
                    severity: 95,
                });
            } else if (d.status === "AppointmentNotification") {
                checks.push({
                    key: "appointmentNotification",
                    title: "Booking Service",
                    points: earned,
                    lost: 0,
                    max: earned || MAX.domain,
                    isGained: true,
                    reason: `Domain "${sd}" sends appointment notifications.`,
                    severity: 65,
                });
                if (lost > 0) {
                    checks.push({
                        key: "appointmentDomainNotice",
                        title: "Booking Service Domain",
                        points: 0,
                        lost,
                        max: lost,
                        isGained: false,
                        reason: `Automated booking service; unexpected if you did not schedule an appointment.`,
                        severity: 65,
                    });
                }
            } else {
                if (earned >= MAX.domain) {
                    checks.push({
                        key: "domain",
                        title: "Domain Verified",
                        points: earned,
                        lost: 0,
                        max: MAX.domain,
                        isGained: true,
                        reason: `Domain "${sd}" verified.`,
                        severity: 0,
                    });
                } else if (earned > 0 && lost > 0) {
                    checks.push({
                        key: "domainImpersonation",
                        title: "No Brand Impersonation",
                        points: earned,
                        lost: 0,
                        max: earned,
                        isGained: true,
                        reason: `Domain "${sd}" does not mimic known brand names.`,
                        severity: 55,
                    });
                    checks.push({
                        key: "unregisteredDomain",
                        title: "Unregistered Domain",
                        points: 0,
                        lost,
                        max: lost,
                        isGained: false,
                        isWarning: true,
                        reason: `Domain "${sd}" is not recognized in official business registries.`,
                        severity: 55,
                    });
                } else {
                    checks.push({
                        key: "domain",
                        title: "Unregistered Domain",
                        points: 0,
                        lost: MAX.domain,
                        max: MAX.domain,
                        isGained: false,
                        isWarning: true,
                        reason: `Domain "${sd}" is not recognized in official business registries.`,
                        severity: 55,
                    });
                }
            }
        }
    }

    // Email Authentication / Spoof Detection (max 15)
    if (f.spoofOn) {
        const s = f.spoof;
        const isSpoofServerError = (!f.isChecking && !f.spoofArrived) || (s && (s.status === "Error" || !!s.error));

        if (f.isChecking && !f.spoofArrived && !isSpoofServerError) {
            checks.push({
                key: "emailSpoofing",
                title: "No spoofing detected",
                points: 0,
                lost: 0,
                max: MAX.emailSpoofing,
                isPending: true,
                reason: "Checking SPF, DKIM, and DMARC authentication…",
                severity: 85,
            });
        } else if (isSpoofServerError) {
            checks.push({
                key: "emailSpoofing",
                title: "Email Spoofing Check Failed",
                points: MAX.emailSpoofing,
                lost: 0,
                max: MAX.emailSpoofing,
                isGained: true,
                isServerError: true,
                reason: "This check could not be ran due to a server error.",
                severity: 0,
            });
        } else if (s.status === "Spoofed") {
            checks.push({
                key: "emailSpoofing",
                title: "We believe there is spoofing",
                points: 0,
                lost: MAX.emailSpoofing,
                max: MAX.emailSpoofing,
                isGained: false,
                reason: s.message || "Failed email provider authentication (SPF/DKIM/DMARC). Sender address appears forged.",
                severity: 95,
            });
        } else {
            // Authentic or clean: strictly binary "No spoofing detected"
            checks.push({
                key: "emailSpoofing",
                title: "No spoofing detected",
                points: MAX.emailSpoofing,
                lost: 0,
                max: MAX.emailSpoofing,
                isGained: true,
                reason: s.message || "Passed email authentication (SPF/DKIM/DMARC).",
                severity: 0,
            });
        }
    }

    // 3. Verified Phone Number (max 4)
    if (f.contentOn) {
        const hasPhones = f.validPhones.length > 0 || f.invalidPhones.length > 0;
        if (hasPhones) {
            const phonePoints = contentPoints((d) => d.contactMethodAnalysis?.scoreImpact);
            const earnedPhone = Math.max(0, Math.min(MAX.phone, phonePoints));
            const lostPhone = Math.max(0, MAX.phone - earnedPhone);
            let title = "Verified Phone Number";
            let reason = `Phone number (${f.validPhones[0]}) matches official records for ${company || "the sender"}.`;
            let isGained = true;
            let severity = 15;

            if (f.invalidPhones.length > 0 && f.validPhones.length === 0) {
                title = "Unverified Phone Number";
                reason = company
                    ? `Phone number (${f.invalidPhones[0]}) does not match official records for ${company}.`
                    : `Phone number (${f.invalidPhones[0]}) could not be linked to the sender.`;
                isGained = false;
                severity = 70;
            }

            if (f.hasBothContentAnalyses) {
                const tPhones = f.textData?.contactMethodAnalysis?.phoneNumbers || [];
                const rPhones = f.renderedData?.contactMethodAnalysis?.phoneNumbers || [];
                const arePhonesIdentical = (a, b) => {
                    if (a.length !== b.length) return false;
                    const norm = (arr) => arr.map((p) => `${(p.phoneNumber || "").trim()}:${!!p.isValid}`).sort();
                    const nA = norm(a);
                    const nB = norm(b);
                    return nA.every((v, i) => v === nB[i]);
                };

                if (!arePhonesIdentical(tPhones, rPhones)) {
                    const formatPhoneDesc = (pList, kind) => {
                        if (!pList || pList.length === 0) return `No phone numbers detected in ${kind}.`;
                        const valids = pList.filter((p) => p.isValid).map((p) => p.phoneNumber);
                        const invalids = pList.filter((p) => !p.isValid).map((p) => p.phoneNumber);
                        if (valids.length > 0 && invalids.length === 0) {
                            return `Phone number (${valids.join(", ")}) matches official records for ${company || "the sender"}.`;
                        }
                        if (invalids.length > 0 && valids.length === 0) {
                            return company
                                ? `Phone number (${invalids.join(", ")}) does not match official records for ${company}.`
                                : `Phone number (${invalids.join(", ")}) could not be linked to the sender.`;
                        }
                        return `Verified: ${valids.join(", ")}; Unverified: ${invalids.join(", ")}.`;
                    };
                    const diff = {
                        text: formatPhoneDesc(tPhones, "text"),
                        rendered: formatPhoneDesc(rPhones, "rendered layout"),
                    };
                    checks.push({
                        key: "phone",
                        title: earnedPhone > 0 && lostPhone > 0 ? "Phone Verification (Partial)" : title,
                        points: earnedPhone,
                        lost: lostPhone,
                        max: MAX.phone,
                        isGained: earnedPhone > 0,
                        isWarning: earnedPhone > 0 && lostPhone > 0,
                        pillText: earnedPhone > 0 ? `+${formatPoints(earnedPhone)} pts` : (lostPhone > 0 ? `-${formatPoints(lostPhone)} pts` : "0 pts"),
                        reason: `Text analysis: ${diff.text} • Rendered analysis: ${diff.rendered}`,
                        diff,
                        severity,
                    });
                } else {
                    checks.push({
                        key: "phone",
                        title,
                        points: earnedPhone,
                        lost: lostPhone,
                        max: MAX.phone,
                        isGained,
                        reason,
                        severity,
                    });
                }
            } else {
                checks.push({
                    key: "phone",
                    title,
                    points: earnedPhone,
                    lost: lostPhone,
                    max: MAX.phone,
                    isGained,
                    reason,
                    severity,
                });
            }
        }
    }

    // 4. Safe Links (max 10)
    if (f.urlsOn) {
        const count = f.urlCount || 0;
        const hasExternalUrls = count > 0 || f.maliciousCount > 0 || f.skippedSensitiveCount > 0;
        const isUrlServerError = (!f.isChecking && !f.urlsArrived) || (r.urlAnalysis && (r.urlAnalysis.status === "Error" || !!r.urlAnalysis.error));

        if (f.isChecking && !f.urlsArrived && !isUrlServerError) {
            if (r.urlTotal !== 0) {
                const completedCount = (r.urlResults || []).length;
                if (f.maliciousCount > 0) {
                    const progressText = (count > 0 && completedCount > 0)
                        ? ` (${completedCount}/${count} checked)…`
                        : "…";
                    checks.push({
                        key: "urls",
                        title: "Dangerous Links Detected",
                        points: 0,
                        lost: MAX.urls,
                        max: MAX.urls,
                        isGained: false,
                        isPending: false,
                        reason: f.maliciousCount === 1
                            ? `1 dangerous link detected so far${progressText}`
                            : `${f.maliciousCount} dangerous links detected so far${progressText}`,
                        severity: 100,
                    });
                } else {
                    let reason = "Scanning links for security threats…";
                    if (count > 0 && completedCount > 0) {
                        reason = `Scanning links (${completedCount}/${count} clean so far)…`;
                    } else if (count === 1) {
                        reason = "Scanning 1 link for security threats…";
                    } else if (count > 1) {
                        reason = `Scanning ${count} links for security threats…`;
                    }
                    checks.push({
                        key: "urls",
                        title: "Safe Links",
                        points: 0,
                        lost: 0,
                        max: MAX.urls,
                        isPending: true,
                        reason,
                        severity: 0,
                    });
                }
            }
        } else if (isUrlServerError && f.maliciousCount === 0) {
            checks.push({
                key: "urls",
                title: "Link Check Failed",
                points: MAX.urls,
                lost: 0,
                max: MAX.urls,
                isGained: true,
                isServerError: true,
                reason: "This check could not be ran due to a server error.",
                severity: 0,
            });
        } else if (hasExternalUrls) {
            const earnedUrl = Math.max(0, Math.min(MAX.urls, r.urlAnalysis?.scoreImpact || 0));
            const lostUrl = Math.max(0, MAX.urls - earnedUrl);
            let title = "Safe Links";
            let reason;

            if (f.skippedSensitiveCount > 0) {
                const suffix = f.skippedSensitiveCount === 1 ? "to keep your link valid." : "to keep your links valid.";
                reason = f.urlMessage || (count === 0
                    ? (f.skippedSensitiveCount === 1
                        ? `1 sensitive link skipped (${f.skippedReasonSummary || "sensitive"}) ${suffix}`
                        : `${f.skippedSensitiveCount} sensitive links skipped (${f.skippedReasonSummary || "sensitive"}) ${suffix}`)
                    : (count === 1
                        ? `1 link scanned clean. ${f.skippedSensitiveCount} sensitive link(s) skipped ${suffix}`
                        : `All ${count} links scanned clean. ${f.skippedSensitiveCount} sensitive link(s) skipped ${suffix}`));
            } else {
                reason = count === 1
                    ? "1 link scanned clean with no security threats."
                    : `All ${count} links scanned clean with no security threats.`;
            }
            let isGained = earnedUrl > 0;
            let severity = 0;
            let isWarning = false;

            if (f.maliciousCount > 0) {
                title = "Dangerous Links Detected";
                reason = f.maliciousCount === 1
                    ? "1 link flagged as malicious or phishing."
                    : `${f.maliciousCount} links flagged as malicious or phishing.`;
                isGained = false;
                severity = 100;
            } else if (f.urlsServerDisabled) {
                title = "URL Scanning Disabled";
                reason = "URL scanning is turned off on the server.";
                isGained = false;
                severity = 35;
            } else if (f.urlErrorCount > 0 && f.maliciousCount === 0) {
                title = "Link Scan Incomplete";
                reason = f.urlErrorCount === 1
                    ? "1 link skipped due to error."
                    : `${f.urlErrorCount} of ${count} links skipped due to errors.`;
                isGained = false;
                isWarning = true;
                severity = 20;
            }

            checks.push({
                key: "urls",
                title,
                points: earnedUrl,
                lost: lostUrl,
                max: MAX.urls,
                isGained,
                isWarning,
                reason,
                severity,
            });
        }
    }

    // 5. Safe Attachments (max 3)
    if (f.attachmentsOn) {
        const isAttServerError = (!f.isChecking && !f.attachmentsArrived) || (r.attachments && (r.attachments.status === "Error" || !!r.attachments.error));
        const attCount = typeof r.attachments?.attachmentCount === "number"
            ? r.attachments.attachmentCount
            : (typeof r.attachments?.total === "number" ? r.attachments.total : null);
        const hasNoAttachments = r.attachments && !f.attachmentFound && (attCount === 0 || r.attachments.message === "No attachments found in the email.");

        if (f.isChecking && !f.attachmentsArrived && !isAttServerError) {
            checks.push({
                key: "attachments",
                title: "Safe Attachments",
                points: 0,
                lost: 0,
                max: MAX.attachments,
                isPending: true,
                reason: "Scanning attachments for dangerous files…",
                severity: 0,
            });
        } else if (isAttServerError && !f.attachmentFound) {
            checks.push({
                key: "attachments",
                title: "Attachment Check Failed",
                points: MAX.attachments,
                lost: 0,
                max: MAX.attachments,
                isGained: true,
                isServerError: true,
                reason: "This check could not be ran due to a server error.",
                severity: 0,
            });
        } else if (!hasNoAttachments && (f.attachmentFound || (attCount !== null && attCount > 0) || (attCount === null && r.attachments))) {
            const earnedAtt = Math.max(0, Math.min(MAX.attachments, r.attachments?.scoreImpact || 0));
            const lostAtt = Math.max(0, MAX.attachments - earnedAtt);
            const isGained = earnedAtt > 0 && !f.attachmentFound;
            checks.push({
                key: "attachments",
                title: isGained ? "Safe Attachments" : "Dangerous Attachment Found",
                points: earnedAtt,
                lost: lostAtt,
                max: MAX.attachments,
                isGained,
                reason: isGained
                    ? "No dangerous executable files or scripts attached."
                    : `Attached file (${f.attachmentName || "executable"}) could run code on your device.`,
                severity: isGained ? 0 : 100,
            });
        }
    }

    // Requested Action Warning (Advisory security warning for actions that only arrive if requested)
    if (f.isRequestedAction) {
        const cat = f.requestedCategory || "requested action";
        let displayTitle = f.requestedTitle || "User-Requested Action";
        let displayReason = f.requestedMessage;

        if (!displayReason) {
            if (/password/i.test(cat)) {
                displayTitle = "Password Reset Request";
                displayReason = "Password reset emails should only arrive if you requested them. If you did not make this request, someone else may be attempting to access your account or it could be a phishing attempt.";
            } else if (/activat/i.test(cat)) {
                displayTitle = "Account Activation Request";
                displayReason = "Account activation emails should only arrive if you recently registered. If you did not create an account or request this, someone else may be attempting to use your email.";
            } else if (/confirm|verify/i.test(cat)) {
                displayTitle = "Account Confirmation Request";
                displayReason = "Account confirmation emails should only arrive if you recently signed up or updated your account. If you did not make this request, treat this email with caution.";
            } else if (/login|code|otp/i.test(cat)) {
                displayTitle = "Login / Verification Code";
                displayReason = "Login and verification codes should only arrive if you are actively attempting to sign in. If you did not request this code, do not share or enter it anywhere.";
            } else {
                displayTitle = "User-Requested Action";
                displayReason = "This email involves an action that typically only arrives when requested. If you did not make this request, be cautious and do not click links or share verification codes.";
            }
        }

        checks.push({
            key: "requestedActionWarning",
            title: displayTitle,
            points: 0,
            lost: 0,
            max: 0,
            isGained: false,
            isWarning: true,
            pillText: "Warning",
            reason: displayReason,
            severity: 60,
        });
    }

    // 6. Sender Address Verified (max 20)
    if (f.contentOn) {
        if (f.isChecking && !f.contentArrived) {
            checks.push({
                key: "companyVerified",
                title: "Sender Address Verified",
                points: 0,
                lost: 0,
                max: MAX.companyVerified,
                isPending: true,
                reason: "Verifying sender address matches claimed organization…",
                severity: 30,
            });
        } else if (contentHasError) {
            checks.push({
                key: "companyVerified",
                title: "Sender Address Check Failed",
                points: MAX.companyVerified,
                lost: 0,
                max: MAX.companyVerified,
                isGained: true,
                isServerError: true,
                reason: "This check could not be ran due to a server error.",
                severity: 0,
            });
        } else {
            const verPoints = contentPoints((d) => d.companyVerification?.scoreImpact);
            const earnedVer = Math.max(0, Math.min(MAX.companyVerified, verPoints));
            const lostVer = Math.max(0, MAX.companyVerified - earnedVer);
            let title = "Sender Address Verified";
            let reason = company
                ? `Sender domain verified as belonging to ${company}.`
                : "Sender domain matches the claimed organization.";
            let isGained = earnedVer > 0 && f.verified;
            let severity = 0;

            if (company && !f.verified) {
                title = "Sender Address Mismatch";
                reason = f.officialDomain
                    ? `Claims to be ${company}, but sent from an unauthorized domain (${f.senderDomain || "unverified"}). Official domain is ${f.officialDomain}.`
                    : `Claims to be ${company}, but was sent from an unrelated domain (${f.senderDomain || "unverified"}).`;
                isGained = false;
                severity = 90;
            } else if (f.impersonation) {
                title = "Sender Address Mismatch";
                reason = `Sender address does not belong to ${company || "the claimed organization"}.`;
                isGained = false;
                severity = 90;
            } else if (!f.verified) {
                title = "Organization Not Verified";
                reason = "Sender address could not be verified against any known organization.";
                isGained = false;
                severity = 30;
            }

            if (f.hasBothContentAnalyses) {
                const tVerObj = f.textData.companyVerification;
                const rVerObj = f.renderedData.companyVerification;
                const tVer = !!tVerObj?.verified;
                const rVer = !!rVerObj?.verified;
                const tCompany = (f.textData.companyIdentification?.name || "").trim();
                const rCompany = (f.renderedData.companyIdentification?.name || "").trim();

                const isSame = (tVer === rVer) && (!tVer || tCompany.toLowerCase() === rCompany.toLowerCase());
                if (!isSame) {
                    const getAnalysisVerReason = (isV, comp, label) => {
                        if (isV) {
                            return comp
                                ? `Sender domain verified as belonging to ${comp}.`
                                : "Sender domain matches the claimed organization.";
                        }
                        if (comp) {
                            return f.officialDomain
                                ? `Claims to be ${comp}, but sent from an unauthorized domain (${f.senderDomain || "unverified"}). Official domain is ${f.officialDomain}.`
                                : `Claims to be ${comp}, but was sent from an unrelated domain (${f.senderDomain || "unverified"}).`;
                        }
                        return `Sender address could not be verified against ${label} records.`;
                    };
                    const diff = {
                        text: getAnalysisVerReason(tVer, tCompany, "text"),
                        rendered: getAnalysisVerReason(rVer, rCompany, "rendered layout"),
                    };
                    let diffTitle = "Sender Address Verified (Partial)";
                    if (tVer && rVer) {
                        diffTitle = "Sender Address Verified (Different Senders)";
                    } else if (!tVer && !rVer) {
                        diffTitle = (tCompany || rCompany) ? "Sender Address Mismatch" : "Organization Not Verified";
                    }

                    checks.push({
                        key: "companyVerified",
                        title: diffTitle,
                        points: earnedVer,
                        lost: lostVer,
                        max: MAX.companyVerified,
                        isGained: earnedVer > 0 && (tVer || rVer),
                        isWarning: earnedVer > 0 && lostVer > 0,
                        pillText: earnedVer > 0 ? `+${formatPoints(earnedVer)} pts` : (lostVer > 0 ? `-${formatPoints(lostVer)} pts` : "0 pts"),
                        reason: `Text analysis: ${diff.text} • Rendered analysis: ${diff.rendered}`,
                        diff,
                        severity: (tVer || rVer) ? (tVer && rVer ? 0 : 45) : 90,
                    });
                } else {
                    checks.push({
                        key: "companyVerified",
                        title,
                        points: earnedVer,
                        lost: lostVer,
                        max: MAX.companyVerified,
                        isGained,
                        reason,
                        severity,
                    });
                }
            } else {
                checks.push({
                    key: "companyVerified",
                    title,
                    points: earnedVer,
                    lost: lostVer,
                    max: MAX.companyVerified,
                    isGained,
                    reason,
                    severity,
                });
            }
        }
    }

    // 7. Legitimate Tone & Content (max 25)
    if (f.contentOn) {
        if (f.isChecking && !f.contentArrived) {
            checks.push({
                key: "realism",
                title: "Legitimate Tone & Content",
                points: 0,
                lost: 0,
                max: MAX.realism,
                isPending: true,
                reason: "Analyzing email tone, wording, and urgency…",
                severity: 85,
            });
        } else if (contentHasError) {
            checks.push({
                key: "realism",
                title: "Tone & Content Check Failed",
                points: MAX.realism,
                lost: 0,
                max: MAX.realism,
                isGained: true,
                isServerError: true,
                reason: "This check could not be ran due to a server error.",
                severity: 0,
            });
        } else {
            const realPoints = contentPoints((d) => d.realismAnalysis?.scoreImpact);
            const earnedReal = Math.max(0, Math.min(MAX.realism, realPoints));
            const lostReal = Math.max(0, MAX.realism - earnedReal);
            const cleanRealism = f.realismReason ? truncate(f.realismReason, 200) : "";
            const isGained = earnedReal > 0 && f.unrealistic.length === 0;

            if (f.hasBothContentAnalyses) {
                const tReal = f.textData.realismAnalysis;
                const rReal = f.renderedData.realismAnalysis;
                const tIsReal = !!tReal?.isRealistic;
                const rIsReal = !!rReal?.isRealistic;
                const tReason = (tReal?.reason || "").trim();
                const rReason = (rReal?.reason || "").trim();

                let isSame = false;
                if (tIsReal && rIsReal) {
                    isSame = true;
                } else if (!tIsReal && !rIsReal) {
                    isSame = tReason.toLowerCase() === rReason.toLowerCase();
                } else {
                    isSame = false;
                }

                if (!isSame) {
                    const diff = {
                        text: tIsReal
                            ? "Wording reads naturally with no signs of phishing, manipulation, or urgency."
                            : (truncate(tReason, 200) || "Uses false urgency, threats, or claims typical of phishing scams."),
                        rendered: rIsReal
                            ? "Visual layout and wording read naturally with no signs of manipulation."
                            : (truncate(rReason, 200) || "Visual presentation or wording typical of phishing scams."),
                    };
                    const diffTitle = (tIsReal !== rIsReal)
                        ? "Tone & Content Evaluation (Mixed)"
                        : "Suspicious or Deceptive Content";

                    checks.push({
                        key: "realism",
                        title: diffTitle,
                        points: earnedReal,
                        lost: lostReal,
                        max: MAX.realism,
                        isGained: earnedReal > 0 && tIsReal && rIsReal,
                        isWarning: earnedReal > 0 && (!tIsReal || !rIsReal),
                        pillText: earnedReal > 0 ? `+${formatPoints(earnedReal)} pts` : (lostReal > 0 ? `-${formatPoints(lostReal)} pts` : "0 pts"),
                        reason: `Text analysis: ${diff.text} • Rendered analysis: ${diff.rendered}`,
                        diff,
                        severity: (tIsReal && rIsReal) ? 0 : 85,
                    });
                } else {
                    checks.push({
                        key: "realism",
                        title: isGained ? "Legitimate Tone & Content" : "Suspicious or Deceptive Wording",
                        points: earnedReal,
                        lost: lostReal,
                        max: MAX.realism,
                        isGained,
                        reason: isGained
                            ? "Wording reads naturally with no signs of phishing, manipulation, or urgency."
                            : (cleanRealism || "Uses false urgency, threats, or claims typical of phishing scams."),
                        severity: isGained ? 0 : 85,
                    });
                }
            } else {
                checks.push({
                    key: "realism",
                    title: isGained ? "Legitimate Tone & Content" : "Suspicious or Deceptive Wording",
                    points: earnedReal,
                    lost: lostReal,
                    max: MAX.realism,
                    isGained,
                    reason: isGained
                        ? "Wording reads naturally with no signs of phishing, manipulation, or urgency."
                        : (cleanRealism || "Uses false urgency, threats, or claims typical of phishing scams."),
                    severity: isGained ? 0 : 85,
                });
            }
        }
    }

    return checks;
}

// Determines the sorting point value for a check item.
// Lost/failed points are negative (e.g. -20 pts), neutral/warnings are 0 pts,
// pending checks sort by their max point value, and earned points sort by their positive value.
export function getCheckPointSortValue(c) {
    if (c.couldNotRun) return 0;
    if (c.isServerError) return c.points || 0;
    if (c.isPending) return c.max ?? 0;
    if (c.lost > 0 && (!c.points || c.points === 0)) return -c.lost;
    return c.points ?? 0;
}

// Sorts check results from lowest points to highest points.
export function sortChecksLowestToHighest(checks) {
    return [...checks].sort((a, b) => {
        const valA = getCheckPointSortValue(a);
        const valB = getCheckPointSortValue(b);
        if (valA !== valB) {
            return valA - valB;
        }
        const maxA = a.max ?? 0;
        const maxB = b.max ?? 0;
        if (maxA !== maxB) {
            return maxA - maxB;
        }
        return (a.title || "").localeCompare(b.title || "");
    });
}

export function buildReport(results) {
    const f = gatherFacts(results);
    const checks = sortChecksLowestToHighest(buildChecks(f));
    const scorableChecks = checks.filter((c) => !c.couldNotRun);
    const max = scorableChecks.length > 0
        ? scorableChecks.reduce((a, c) => a + c.max, 0)
        : (results.maxScore || 95);
    const earned = Math.round(scorableChecks.reduce((a, c) => a + (c.isPending ? 0 : c.points), 0) * 10) / 10;
    const pct = max > 0 ? Math.round(Math.max(0, Math.min(100, (earned / max) * 100))) : null;

    if (f.isChecking) {
        return {
            isChecking: true,
            verdict: null,
            pct: pct || 0,
            earned,
            max,
            checks,
            theme: {
                color: "#0d8a4f",
                ink: "#002B4D",
                heroBg: "#f8fafc",
                badge: { bg: "#f1f5f9", border: "#cbd5e1" },
                glyph: "",
            },
            title: "Analyzing email…",
            sub: "Checking sender domain, links, attachments, and content realism.",
            actionTip: null,
            urls: f.urls.map((u) => ({
                kind: u.kind,
                url: u.url,
                report: /^https:\/\/www\.virustotal\.com\//.test(u.report) ? u.report : "",
                engines: u.kind === "error" ? "failed" : u.kind === "skipped" ? "skipped" : u.kind === "pending" ? "scanning" : `${u.flagged || 0} flagged`,
                reason: u.reason || "",
            })),
            urlsOn: f.urlsOn,
            urlCount: f.urlCount,
            maliciousCount: f.maliciousCount,
            skippedSensitiveCount: f.skippedSensitiveCount,
        };
    }

    let verdict = verdictForPercent(pct);

    const hasMaliciousIndicators = f.impersonation
        || f.maliciousCount > 0
        || f.attachmentFound
        || f.spoofDetected
        || checks.some((c) => !c.isGained && c.severity >= 70 && !c.couldNotRun && !c.isServerError);

    if (!verdict) {
        return { verdict: null, pct: null, checks };
    }

    const theme = VERDICTS[verdict];

    // Build concise, clear summary
    const stripVerdictPrefix = (text, prefixPattern) => {
        const stripped = String(text || "").replace(prefixPattern, "").trim();
        return stripped ? stripped.charAt(0).toUpperCase() + stripped.slice(1) : "";
    };

    let sub;
    if (verdict === "safe") {
        sub = f.overallAssessment || (f.company && f.verified
            ? `Sender address matches official records for ${f.company}. Passed all security checks.`
            : "Passed security checks with no phishing or malware indicators detected.");
    } else if (verdict === "suspicious") {
        const cleanOverall = stripVerdictPrefix(f.overallAssessment, /^Suspicious\s*[,:\-–—.]+\s*/i);
        if (cleanOverall) {
            sub = `Suspicious: ${cleanOverall}`;
        } else {
            const topFailed = checks.find((c) => !c.isGained && c.severity >= 50 && !c.couldNotRun && !c.isServerError);
            sub = topFailed
                ? `Suspicious: ${topFailed.reason}`
                : "Some checks could not be confirmed. Treat this email with caution.";
        }
    } else {
        // High risk
        if (f.spoofDetected) {
            sub = `Email spoofing detected: sender address failed provider authentication (${f.spoof?.message || "forged sender"}).`;
        } else if (f.impersonation) {
            sub = `Impersonation detected: sender is imitating ${f.company || f.domain?.matchedDomain}.`;
        } else if (f.maliciousCount > 0) {
            sub = "Dangerous email: contains links flagged as malicious or phishing.";
        } else if (f.overallAssessment) {
            const cleanOverall = stripVerdictPrefix(f.overallAssessment, /^High\s*risk\s*[,:\-–—.]+\s*/i);
            sub = cleanOverall ? `High risk: ${cleanOverall}` : "Strong signs of phishing or deception detected.";
        } else {
            const topFailed = checks.find((c) => !c.isGained && c.severity >= 70 && !c.couldNotRun && !c.isServerError);
            sub = topFailed
                ? `High risk: ${topFailed.reason}`
                : "Strong signs of phishing or deception detected.";
        }
    }

    // Short action tip
    let actionTip = null;
    if (verdict === "highrisk") {
        if (f.spoofDetected) {
            actionTip = "Do not trust or reply to this sender; the email address appears to be forged.";
        } else if (f.attachmentFound) {
            actionTip = "Do not click links, open attachments, or reply to this sender.";
        } else if (f.isRequestedAction) {
            actionTip = "Unsolicited or fake request detected. Do not click links or enter passwords.";
        } else {
            actionTip = "Do not click any links or enter passwords on pages linked here.";
        }
    } else if (verdict === "suspicious") {
        if (f.isRequestedAction) {
            actionTip = "Only proceed if you requested this. If you didn't request a password reset or activation, do not click any links.";
        } else {
            actionTip = "Verify the sender through a known trusted channel before acting.";
        }
    } else if (verdict === "safe") {
        if (f.isRequestedAction) {
            actionTip = "Only proceed if you requested this. If you did not make this request, ignore this email and do not click links.";
        }
    }

    let interstitial = null;
    if (verdict === "highrisk") {
        interstitial = {
            variant: "danger",
            shouldBlur: true,
            title: theme.title,
            body: `${sub} ${actionTip || "Do not interact with this email."}`,
        };
    } else if (f.isRequestedAction) {
        const isLoginOrCode = /login|code|verification|passcode|one-time|magic\s*link|sign-in|2fa|otp/i.test(f.requestedCategory);
        let catLabel = "a password reset or account activation";
        if (/password/i.test(f.requestedCategory)) catLabel = "a password reset";
        else if (/activat/i.test(f.requestedCategory)) catLabel = "an account activation";
        else if (/confirm|verify/i.test(f.requestedCategory)) catLabel = "an account confirmation";
        else if (isLoginOrCode) catLabel = "a login or verification code";

        let title = "Did you request this email?";
        let body = `This email contains ${catLabel} link or code. These typically only arrive when requested. If you did not make this request, do not click links or share codes — someone else may be attempting to access your account.`;

        if (isLoginOrCode) {
            title = "Login or verification code";
            body = "If you did not request this login or verification code, do not share it — someone else may be attempting to access your account.";
        }

        interstitial = {
            variant: "warning",
            category: f.requestedCategory,
            isLoginOrCode,
            shouldBlur: !isLoginOrCode,
            title,
            body,
        };
    }

    return {
        verdict,
        pct,
        earned,
        max,
        checks,
        theme,
        title: theme.title,
        sub,
        actionTip,
        badge: {
            ...theme.badge,
            dot: theme.color,
            ink: theme.ink,
            glyph: theme.glyph,
            sub: `${pct}% score`,
        },
        interstitial,
        urls: f.urls.map((u) => ({
            kind: u.kind,
            url: u.url,
            report: /^https:\/\/www\.virustotal\.com\//.test(u.report) ? u.report : "",
            engines: u.kind === "error" ? "failed" : u.kind === "skipped" ? "skipped" : u.kind === "pending" ? "scanning" : `${u.flagged || 0} flagged`,
            reason: u.reason || "",
        })),
        urlsOn: f.urlsOn,
        urlCount: f.urlCount,
        maliciousCount: f.maliciousCount,
        skippedSensitiveCount: f.skippedSensitiveCount,
    };
}
