import { initializeUI, streamAnalysis, showAnalysisError } from '../core/analysis-core.js';

// Default checks matching extension settings
const DEFAULT_CHECKS = {
    checkDomain: true,
    checkEmailSpoofing: true,
    checkUrls: true,
    checkAttachments: true,
    checkTextAnalysis: true,
    checkRenderedAnalysis: true,
};

const CHECK_KEYS = Object.keys(DEFAULT_CHECKS);
const STORAGE_KEY = "email_checker_website_checks";

// App state
let currentFile = null;
let currentEmlBase64 = null;
let currentSessionId = null;
let currentAbortController = null;
let isAnalysisRunning = false;

// --- Settings Management ---

function loadChecks() {
    try {
        const stored = localStorage.getItem(STORAGE_KEY);
        if (stored) {
            const parsed = JSON.parse(stored);
            return { ...DEFAULT_CHECKS, ...parsed };
        }
    } catch (e) {
        console.warn("EmailChecker: Error loading saved checks:", e);
    }
    return { ...DEFAULT_CHECKS };
}

function saveChecks(checks) {
    try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(checks));
    } catch (e) {
        console.warn("EmailChecker: Error saving checks:", e);
    }
}

function getEnabledChecks() {
    const checks = {};
    for (const key of CHECK_KEYS) {
        const el = document.getElementById(key);
        checks[key] = el ? el.checked : true;
    }
    return checks;
}

function applyChecksToDOM(checks) {
    let activeCount = 0;
    for (const key of CHECK_KEYS) {
        const el = document.getElementById(key);
        if (el) {
            el.checked = checks[key] !== false;
            if (el.checked) activeCount++;
        }
    }
    updateChecksCountBadge(activeCount);
}

function updateChecksCountBadge(count) {
    const badge = document.getElementById("checks-count-badge");
    if (badge) {
        const total = CHECK_KEYS.length;
        badge.textContent = `${count} of ${total} active`;
    }
}

function handleCheckChange() {
    const current = getEnabledChecks();
    saveChecks(current);
    const activeCount = Object.values(current).filter(Boolean).length;
    updateChecksCountBadge(activeCount);
}

// --- File Handling & Drag & Drop ---

function formatFileSize(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / 1048576).toFixed(1) + " MB";
}

function setSelectedFile(file) {
    if (!file) {
        currentFile = null;
        currentEmlBase64 = null;
        document.getElementById("drop-zone-prompt").style.display = "flex";
        document.getElementById("file-selected-info").style.display = "none";
        document.getElementById("btn-start-analysis").disabled = true;
        document.getElementById("eml-file-input").value = "";
        return;
    }

    if (!file.name.toLowerCase().endsWith(".eml")) {
        alert("Please select a valid .eml email file.");
        return;
    }

    currentFile = file;
    currentEmlBase64 = null;

    document.getElementById("selected-file-name").textContent = file.name;
    document.getElementById("selected-file-size").textContent = formatFileSize(file.size);
    document.getElementById("drop-zone-prompt").style.display = "none";
    document.getElementById("file-selected-info").style.display = "flex";
    document.getElementById("btn-start-analysis").disabled = false;
}

function setupDropZone() {
    const dropZone = document.getElementById("drop-zone");
    const fileInput = document.getElementById("eml-file-input");
    const removeBtn = document.getElementById("btn-remove-file");

    fileInput.addEventListener("change", (e) => {
        if (e.target.files && e.target.files[0]) {
            setSelectedFile(e.target.files[0]);
        }
    });

    removeBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        setSelectedFile(null);
    });

    ["dragenter", "dragover"].forEach(name => {
        dropZone.addEventListener(name, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropZone.classList.add("is-dragover");
        });
    });

    ["dragleave", "drop"].forEach(name => {
        dropZone.addEventListener(name, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropZone.classList.remove("is-dragover");
        });
    });

    dropZone.addEventListener("drop", (e) => {
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
            setSelectedFile(e.dataTransfer.files[0]);
        }
    });
}

// --- EML Conversion ---

function readEmlFileAsBase64(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = (event) => {
            try {
                const rawEmlText = event.target.result;
                const base64 = btoa(unescape(encodeURIComponent(rawEmlText)));
                resolve(base64);
            } catch (err) {
                reject(new Error("Failed to encode email file."));
            }
        };
        reader.onerror = () => reject(new Error("Failed to read the selected file."));
        reader.readAsText(file);
    });
}

// --- UI View Transitions ---

function setStatus(text) {
    const statusElement = document.getElementById("item-subject");
    if (statusElement) statusElement.innerText = text;
}

function showAnalysisView() {
    document.getElementById("setup-view").style.display = "none";
    document.getElementById("analysis-view").style.display = "block";
}

function showSetupView() {
    if (currentAbortController) {
        currentAbortController.abort();
        currentAbortController = null;
    }
    isAnalysisRunning = false;
    document.querySelectorAll(".ec-pane-rerun").forEach(btn => btn.classList.remove("is-running"));
    document.getElementById("analysis-view").style.display = "none";
    document.getElementById("setup-view").style.display = "flex";
}

// --- Analysis Execution ---

async function runAnalysis(forceRerun = false) {
    if (isAnalysisRunning && !forceRerun) return;

    if (!currentFile && !currentEmlBase64) {
        alert("Please select an .eml file to analyse.");
        return;
    }

    if (currentAbortController) {
        currentAbortController.abort();
    }
    currentAbortController = new AbortController();

    isAnalysisRunning = true;
    showAnalysisView();

    const rerunBtn = document.getElementById("btn-rerun");
    if (rerunBtn) rerunBtn.classList.add("is-running");

    const checks = getEnabledChecks();
    currentSessionId = crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;

    setStatus("Starting analysis…");
    const resultsContainer = document.getElementById("results-container");
    if (resultsContainer) {
        initializeUI(resultsContainer.id, currentSessionId, checks);
    }

    try {
        if (!currentEmlBase64 && currentFile) {
            setStatus("Fetching email…");
            currentEmlBase64 = await readEmlFileAsBase64(currentFile);
        }

        setStatus("Analyzing email…");
        await streamAnalysis(currentEmlBase64, checks, {
            signal: currentAbortController.signal,
            sessionId: currentSessionId,
            forceRerun: forceRerun,
            emailKey: currentFile ? `file_${currentFile.name}_${currentFile.size}` : null,
        });

    } catch (error) {
        if (error.name === 'AbortError') {
            console.log("EmailChecker: Analysis aborted.");
            return;
        }
        console.error("EmailChecker: Analysis error:", error);
        isAnalysisRunning = false;
        if (rerunBtn) rerunBtn.classList.remove("is-running");
        setStatus("Analysis failed");
        showAnalysisError("results-container", error.message, currentSessionId);
    }
}

// --- Initialization ---

document.addEventListener("DOMContentLoaded", () => {
    // 1. Initialize checks options
    const checks = loadChecks();
    applyChecksToDOM(checks);

    for (const key of CHECK_KEYS) {
        const el = document.getElementById(key);
        if (el) el.addEventListener("change", handleCheckChange);
    }

    document.getElementById("btn-select-all")?.addEventListener("click", () => {
        const allOn = {};
        CHECK_KEYS.forEach(k => allOn[k] = true);
        applyChecksToDOM(allOn);
        saveChecks(allOn);
    });

    document.getElementById("btn-reset-checks")?.addEventListener("click", () => {
        applyChecksToDOM(DEFAULT_CHECKS);
        saveChecks(DEFAULT_CHECKS);
    });

    // 2. Setup Drop Zone
    setupDropZone();

    // 3. Setup Action Buttons
    document.getElementById("btn-start-analysis")?.addEventListener("click", () => {
        runAnalysis(false);
    });

    document.getElementById("btn-rerun")?.addEventListener("click", () => {
        runAnalysis(true);
    });

    document.getElementById("btn-new-email")?.addEventListener("click", () => {
        showSetupView();
    });

    // 4. Analysis stream event listeners from analysis-core.js
    document.addEventListener("analysisComplete", (e) => {
        isAnalysisRunning = false;
        document.querySelectorAll(".ec-pane-rerun").forEach(btn => btn.classList.remove("is-running"));
        setStatus("Analysis complete");
    });

    document.addEventListener("analysisFailed", (e) => {
        isAnalysisRunning = false;
        document.querySelectorAll(".ec-pane-rerun").forEach(btn => btn.classList.remove("is-running"));
        setStatus("Analysis failed");
    });

    document.addEventListener("requestRerun", () => {
        runAnalysis(true);
    });
});