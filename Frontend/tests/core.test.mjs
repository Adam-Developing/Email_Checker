import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
    createEmptyResults,
    verdictForPercent,
    isThirdPartyOrRedirectRealismReason,
    sortChecksLowestToHighest,
    buildReport,
} from "../core/report-model.js";
import {
    escapeHtml,
    resetPanelState,
    renderReportPanel,
    renderUrlsHtml,
} from "../core/verdict-panel.js";
import {
    hashString,
    saveCachedAnalysis,
    getCachedAnalysis,
    getCachedAnalysisSync,
    removeCachedAnalysis,
    clearAllAnalysisCache,
} from "../core/cache-manager.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test("Frontend/core and Frontend/chrome-extension/core stay byte-for-byte in sync", () => {
    const webCoreDir = path.resolve(__dirname, "..", "core");
    const extCoreDir = path.resolve(__dirname, "..", "chrome-extension", "core");
    const files = fs.readdirSync(webCoreDir).sort();
    const extFiles = fs.readdirSync(extCoreDir).sort();
    assert.deepEqual(files, extFiles, "core file list differs between Website and Chrome Extension");

    for (const file of files) {
        const webContent = fs.readFileSync(path.join(webCoreDir, file), "utf8").replace(/\r\n/g, "\n");
        const extContent = fs.readFileSync(path.join(extCoreDir, file), "utf8").replace(/\r\n/g, "\n");
        assert.equal(webContent, extContent, `Shared core file ${file} drifted between Frontend/core and Frontend/chrome-extension/core`);
    }
});

test("verdictForPercent maps score bands accurately", () => {
    assert.equal(verdictForPercent(null), null);
    assert.equal(verdictForPercent(0), "highrisk");
    assert.equal(verdictForPercent(39), "highrisk");
    assert.equal(verdictForPercent(40), "suspicious");
    assert.equal(verdictForPercent(69), "suspicious");
    assert.equal(verdictForPercent(70), "safe");
    assert.equal(verdictForPercent(100), "safe");
});

test("isThirdPartyOrRedirectRealismReason distinguishes legitimate auth redirects from real phishing", () => {
    assert.equal(
        isThirdPartyOrRedirectRealismReason("The password reset link goes to a Supabase subdomain, not ReasonEra."),
        true
    );
    assert.equal(
        isThirdPartyOrRedirectRealismReason("Links point to sendgrid click tracking servers."),
        true
    );
    assert.equal(
        isThirdPartyOrRedirectRealismReason("Phishing scam impersonating PayPal to steal login credentials."),
        false
    );
    assert.equal(
        isThirdPartyOrRedirectRealismReason("Blackmail message demanding bitcoin payment."),
        false
    );
});

test("buildReport returns streaming state while checks are still pending", () => {
    const partial = createEmptyResults({
        checkDomain: true,
        checkEmailSpoofing: true,
        checkUrls: true,
        checkAttachments: true,
        checkTextAnalysis: false,
        checkRenderedAnalysis: false,
    });
    partial.domain = { status: "DomainExactMatch", scoreImpact: 30, suspectSubdomain: "paypal.com" };
    partial.urlsToScan = ["https://www.paypal.com/myaccount"];

    const report = buildReport(partial);
    assert.equal(report.isChecking, true);
    assert.equal(report.verdict, null);
    assert.equal(report.urls.length, 1);
    assert.equal(report.urls[0].kind, "pending");
});

test("buildReport produces 100% Safe report for authenticated corporate email and sanitizes non-VT report links", () => {
    const res = createEmptyResults();
    res.domain = { status: "DomainExactMatch", scoreImpact: 30, matchedDomain: "paypal.com", suspectSubdomain: "paypal.com" };
    res.emailSpoofing = { status: "Authentic", scoreImpact: 20, message: "SPF, DKIM, and DMARC passed." };
    res.urlsToScan = ["https://www.paypal.com/myaccount", "https://www.paypal.com/help"];
    res.urlResults = [
        {
            url: "https://www.paypal.com/myaccount",
            finalDecision: false,
            report: "https://www.virustotal.com/gui/url/abc/detection",
        },
        {
            url: "https://www.paypal.com/help",
            finalDecision: false,
            report: "javascript:alert(1)",
        },
    ];
    res.urlAnalysis = { status: "Clean", maliciousCount: 0, scoreImpact: 10, urlVerdicts: [] };
    res.attachments = { found: false, attachmentCount: 1, scoreImpact: 3, message: "No dangerous attachments found." };
    const cleanAI = {
        companyIdentification: { identified: true, name: "PayPal", scoreImpact: 3 },
        companyVerification: { verified: true, scoreImpact: 20 },
        realismAnalysis: {
            isRealistic: true,
            reason: "Consistent official branding and tone.",
            overallAssessment: "Legitimate PayPal account statement notification.",
            scoreImpact: 25,
        },
        contactMethodAnalysis: { phoneNumbers: [], scoreImpact: 0 },
    };
    res.text = cleanAI;
    res.rendered = cleanAI;
    res.final = { normalPercentage: 100, renderedPercentage: 100, maxPossibleScore: 111 };

    const report = buildReport(res);
    assert.equal(report.verdict, "safe");
    assert.equal(report.pct, 100);
    assert.equal(report.interstitial, null);
    // VirusTotal GUI URL kept; javascript: URI stripped
    assert.equal(report.urls[0].report, "https://www.virustotal.com/gui/url/abc/detection");
    assert.equal(report.urls[1].report, "");
});

test("buildReport flags High Risk with danger blur interstitial on spoofed/malicious phishing email and strips duplicate prefixes", () => {
    const res = createEmptyResults();
    res.domain = { status: "DomainImpersonation", scoreImpact: 0, matchedDomain: "paypal.com", suspectSubdomain: "paypa1.com" };
    res.emailSpoofing = { status: "Spoofed", scoreImpact: 0, message: "SPF and DKIM failed." };
    res.urlsToScan = ["https://paypa1.com/login"];
    res.urlResults = [{ url: "https://paypa1.com/login", finalDecision: true, report: "https://www.virustotal.com/gui/url/bad/detection" }];
    res.urlAnalysis = {
        status: "MaliciousURLsDetected",
        maliciousCount: 1,
        scoreImpact: 0,
        urlVerdicts: [{ score: 9, finalDecision: true, report: "https://www.virustotal.com/gui/url/bad/detection" }],
    };
    res.attachments = { found: true, attachmentCount: 1, scoreImpact: 0, message: "Found dangerous attachment: invoice.exe" };
    const phishAI = {
        companyIdentification: { identified: true, name: "PayPal", scoreImpact: 3 },
        companyVerification: { verified: false, scoreImpact: 0 },
        realismAnalysis: {
            isRealistic: false,
            reason: "Urgent threat demanding immediate login.",
            overallAssessment: "High risk: Credential harvesting phishing attempt.",
            scoreImpact: 0,
        },
        contactMethodAnalysis: { phoneNumbers: [], scoreImpact: 0 },
    };
    res.text = phishAI;
    res.rendered = phishAI;
    res.final = { normalPercentage: 3, renderedPercentage: 3, maxPossibleScore: 111 };

    const report = buildReport(res);
    assert.equal(report.verdict, "highrisk");
    assert.ok(report.pct < 10);
    assert.ok(report.interstitial);
    assert.equal(report.interstitial.variant, "danger");
    assert.equal(report.interstitial.shouldBlur, true);
    // Highest-severity failed checks must sort before passing checks
    assert.equal(report.checks[0].isGained, false);
});

test("buildReport creates warning interstitial for requested password reset (blurred) vs login code (unblurred)", () => {
    const makeSafeTransactional = (category) => {
        const res = createEmptyResults({
            checkTextAnalysis: false,
            checkRenderedAnalysis: false,
        });
        res.domain = { status: "DomainExactMatch", scoreImpact: 30, suspectSubdomain: "paypal.com" };
        res.emailSpoofing = { status: "Authentic", scoreImpact: 20, message: "SPF/DKIM pass" };
        res.requestedAction = { isRequestedAction: true, category };
        res.skippedURLs = [{ url: "https://paypal.com/reset?token=1", category }];
        res.urlAnalysis = {
            status: "Clean",
            maliciousCount: 0,
            skippedSensitiveCount: 1,
            skippedURLs: [{ url: "https://paypal.com/reset?token=1", category }],
            scoreImpact: 10,
        };
        res.attachments = { found: false, attachmentCount: 0, scoreImpact: 0 };
        res.final = { normalPercentage: 100, renderedPercentage: 100, maxPossibleScore: 60 };
        return buildReport(res);
    };

    const resetReport = makeSafeTransactional("password reset");
    assert.equal(resetReport.verdict, "safe");
    assert.equal(resetReport.interstitial?.variant, "warning");
    assert.equal(resetReport.interstitial?.shouldBlur, true);
    assert.equal(resetReport.urls[0]?.kind, "skipped");

    const otpReport = makeSafeTransactional("one-time login");
    assert.equal(otpReport.verdict, "safe");
    assert.equal(otpReport.interstitial?.variant, "warning");
    assert.equal(otpReport.interstitial?.isLoginOrCode, true);
    assert.equal(otpReport.interstitial?.shouldBlur, false);
});

test("buildReport excludes errored AI checks (couldNotRun) from max score denominator", () => {
    const res = createEmptyResults();
    res.domain = { status: "DomainExactMatch", scoreImpact: 30, suspectSubdomain: "paypal.com" };
    res.emailSpoofing = { status: "Authentic", scoreImpact: 20, message: "SPF/DKIM pass" };
    res.urlAnalysis = { status: "Clean", maliciousCount: 0, urlVerdicts: [], skippedURLs: [], scoreImpact: 0 };
    res.attachments = { found: false, attachmentCount: 0, scoreImpact: 0 };
    res.text = { error: "Gemini API quota exceeded" };
    res.rendered = { error: "Failed to render email screenshot." };
    res.final = { normalPercentage: 100, renderedPercentage: 100, maxPossibleScore: 50 };

    const report = buildReport(res);
    // Domain (30) + Spoofing (20) both passed; errored AI checks must not drag score to <50%
    assert.equal(report.verdict, "safe");
    assert.equal(report.pct, 100);
});

test("verdict-panel escapes untrusted HTML/XSS payloads across report and URL rendering", () => {
    const xss = `<img src=x onerror="alert('xss')"><script>evil()</script>`;
    assert.ok(!escapeHtml(xss).includes("<script>"));
    assert.ok(!escapeHtml(xss).includes("<img"));

    resetPanelState();
    const res = createEmptyResults({ checkTextAnalysis: false, checkRenderedAnalysis: false });
    res.domain = { status: "DomainImpersonation", scoreImpact: 0, matchedDomain: xss, suspectSubdomain: xss };
    res.emailSpoofing = { status: "Spoofed", scoreImpact: 0, message: xss };
    res.urlsToScan = [`https://evil.example/${xss}`];
    res.urlResults = [{ url: `https://evil.example/${xss}`, finalDecision: true, report: "https://www.virustotal.com/gui/url/1/detection" }];
    res.urlAnalysis = { status: "MaliciousURLsDetected", maliciousCount: 1, scoreImpact: 0, urlVerdicts: [] };
    res.attachments = { found: true, attachmentCount: 1, scoreImpact: 0, message: xss };
    res.final = { normalPercentage: 0, renderedPercentage: 0, maxPossibleScore: 63 };

    const report = buildReport(res);
    const panelHtml = renderReportPanel(report);
    const urlsHtml = renderUrlsHtml(report);

    assert.ok(!panelHtml.includes("<script>evil()</script>"), "Unescaped <script> tag in panel HTML");
    assert.ok(!panelHtml.includes(`<img src=x onerror=`), "Unescaped <img onerror> tag in panel HTML");
    assert.ok(!urlsHtml.includes("<script>evil()</script>"), "Unescaped <script> tag in URLs HTML");
});

test("cache-manager stores, retrieves, removes, and clears cached analyses in memory", async () => {
    await clearAllAnalysisCache();
    const key = "synthetic_msg_123";
    const h1 = hashString(key);
    assert.equal(h1, hashString(key));

    assert.equal(await getCachedAnalysis(key), null);
    await saveCachedAnalysis(key, { results: { verdict: "safe" }, settings: { checkDomain: true } });

    const hitSync = getCachedAnalysisSync(key);
    const hitAsync = await getCachedAnalysis(key);
    assert.equal(hitSync?.results?.verdict, "safe");
    assert.equal(hitAsync?.results?.verdict, "safe");

    await removeCachedAnalysis(key);
    assert.equal(await getCachedAnalysis(key), null);
});
