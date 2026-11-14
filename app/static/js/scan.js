/* DeceptiScan — New Scan page.
   Sends the URL to the Flask scan API, which combines URL parsing,
   regex heuristics, tldextract, dnspython, requests, and VirusTotal. */

(function () {
    "use strict";

    const scanForm = document.getElementById("scan-form");
    if (!scanForm) return;

    const analyzeUrl = scanForm.dataset.analyzeUrl || "/scan/analyze";
    const exportUrlTemplate = scanForm.dataset.exportUrl || "";
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const csrfToken = csrfMeta ? csrfMeta.content : "";
    const urlInput = document.getElementById("scan-url");
    const scanBtn = document.getElementById("scan-submit");
    const scanLabel = scanBtn.querySelector(".btn-label");
    const scanArrow = scanBtn.querySelector(".btn-arrow");
    const scanSpinner = scanBtn.querySelector("[data-spinner]");
    const scanField = scanForm.querySelector(".scan-field");
    const status = document.getElementById("scan-status");
    const resultCard = document.getElementById("scan-result");
    const resultTag = resultCard.querySelector(".analysis-tag");
    const resultUrl = document.getElementById("scan-result-url");
    const scoreRing = document.getElementById("score-ring");
    const scoreValue = document.getElementById("score-value");
    const riskPill = document.getElementById("risk-pill");
    const riskSummary = document.getElementById("risk-summary");
    const signalCount = document.getElementById("signal-count");
    const signalList = document.getElementById("signal-list");
    const exportLink = document.getElementById("scan-export");

    const hideExport = () => {
        if (!exportLink) return;
        exportLink.style.display = "none";
        exportLink.setAttribute("href", "#");
    };

    const showExport = (assessmentId) => {
        if (!exportLink || !assessmentId || !exportUrlTemplate) return;
        exportLink.href = exportUrlTemplate.replace(
            "__ID__",
            encodeURIComponent(assessmentId)
        );
        exportLink.style.display = "inline-flex";
    };

    const LEVELS = {
        high: {
            color: "#FF5F7E",
            label: "High risk",
            summary: "Strong impersonation or phishing indicators detected."
        },
        medium: {
            color: "#FFC24B",
            label: "Medium risk",
            summary: "Several suspicious traits — verify the destination before interacting."
        },
        low: {
            color: "#3BE3A4",
            label: "Low risk",
            summary: "Low-weight anomalies only. No strong impersonation detected."
        }
    };

    const PILL_BASE = "inline-flex items-center rounded-full border px-2.5 py-[5px] text-[0.65rem] font-bold tracking-[0.12em] uppercase";
    const PILL_TONE = {
        high: "border-high/35 bg-high/[0.13] text-[#FFB3C2]",
        medium: "border-medium/30 bg-medium/10 text-[#FFD79A]",
        low: "border-low/30 bg-low/10 text-[#9CF4D2]"
    };

    const SIGNAL_BASE = "signal-item flex items-center gap-2.5 rounded-[11px] border border-cyan/10 bg-white/[0.024] px-3 py-2.5";
    const DOT_BASE = "h-[7px] w-[7px] shrink-0 rounded-full";
    const DOT_TONE = {
        high: "bg-high shadow-[0_0_10px_rgba(255,95,126,0.8)]",
        medium: "bg-medium shadow-[0_0_10px_rgba(255,194,75,0.7)]",
        low: "bg-cyan shadow-[0_0_10px_rgba(47,198,246,0.6)]",
        safe: "bg-low shadow-[0_0_10px_rgba(59,227,164,0.6)]"
    };

    const BADGE_BASE = "shrink-0 rounded-[5px] border px-[7px] py-[3px] font-mono text-[0.6rem] tracking-[0.08em] uppercase not-italic";
    const BADGE_TONE = {
        high: "border-high/25 bg-high/10 text-[#FFB3C2]",
        medium: "border-medium/25 bg-medium/10 text-[#FFD79A]",
        low: "border-cyan/25 bg-cyan/10 text-[#9DDEF6]",
        safe: "border-low/25 bg-low/10 text-[#9CF4D2]"
    };

    const STATUS_BASE = "rounded-full border px-2.5 py-1 font-mono text-[0.6rem] tracking-[0.08em] uppercase";
    const STATUS_TONE = {
        idle: "border-cyan/15 bg-azure/10 text-[#8FA9C6]",
        good: "border-low/25 bg-low/10 text-[#9CF4D2]",
        warn: "border-medium/25 bg-medium/10 text-[#FFD79A]",
        bad: "border-high/25 bg-high/10 text-[#FFB3C2]"
    };

    const COPY_TITLE = "truncate text-[0.79rem] font-semibold text-[#E6F2FF] max-[620px]:whitespace-normal";
    const COPY_DETAIL = "truncate text-[0.71rem] text-[#8199B8] max-[620px]:whitespace-normal";

    const SEVERITY_LABELS = { high: "High", medium: "Medium", low: "Low", safe: "Passed" };
    const SEVERITY_ORDER = { high: 0, medium: 1, low: 2, safe: 3 };

    const setText = (id, value) => {
        const element = document.getElementById(id);
        if (element) element.textContent = value;
    };

    const setStatus = (id, text, tone) => {
        const element = document.getElementById(id);
        if (!element) return;
        element.textContent = text;
        element.className = STATUS_BASE + " " + (STATUS_TONE[tone] || STATUS_TONE.idle);
    };

    const joinList = (values, fallback) => {
        if (!Array.isArray(values) || values.length === 0) return fallback || "—";
        return values.join(", ");
    };

    function displayUrl(url) {
        if (!url) return "—";
        const path = !url.path || url.path === "/" ? "" : url.path;
        const query = url.query ? "?" + url.query : "";
        return (url.host || "") + path + query;
    }

    function renderSignal(signal) {
        const item = document.createElement("li");
        item.className = SIGNAL_BASE;
        item.dataset.tone = signal.severity;

        const dot = document.createElement("span");
        dot.className = DOT_BASE + " " + DOT_TONE[signal.severity];
        dot.setAttribute("aria-hidden", "true");

        const copy = document.createElement("span");
        copy.className = "flex min-w-0 flex-1 flex-col gap-0.5";

        const title = document.createElement("strong");
        title.className = COPY_TITLE;
        title.textContent = signal.title;

        const detail = document.createElement("span");
        detail.className = COPY_DETAIL;
        detail.textContent = signal.detail;

        copy.append(title, detail);

        const badge = document.createElement("em");
        badge.className = BADGE_BASE + " " + BADGE_TONE[signal.severity];
        badge.textContent = SEVERITY_LABELS[signal.severity] || "Info";

        item.append(dot, copy, badge);
        return item;
    }

    function renderDns(dns) {
        if (!dns) {
            setStatus("dns-status", "Unavailable", "idle");
            return;
        }

        const resolved = Boolean(dns.resolved);
        setStatus("dns-status", resolved ? "Resolved" : "No records", resolved ? "good" : "warn");

        setText("dns-a", joinList(dns.a));
        setText("dns-aaaa", joinList(dns.aaaa));
        setText("dns-ns", joinList(dns.ns));
        setText("dns-mx", joinList(dns.mx));
        setText("dns-txt", typeof dns.txt_count === "number" ? dns.txt_count + " record(s)" : "—");
    }

    function renderHttp(http) {
        if (!http) {
            setStatus("http-status", "Unavailable", "idle");
            return;
        }

        const reachable = Boolean(http.reachable);
        if (reachable) {
            const code = http.status || 0;
            const tone = code >= 500 ? "warn" : "good";
            setStatus("http-status", "HTTP " + code, tone);
        } else {
            setStatus("http-status", "Unreachable", "bad");
        }

        setText("http-final", http.final_url || "—");
        setText("http-server", http.server || "—");

        const redirects = Array.isArray(http.redirects) ? http.redirects : [];
        const redirectsElement = document.getElementById("http-redirects");
        if (redirectsElement) {
            if (redirects.length === 0) {
                redirectsElement.textContent = "None";
                redirectsElement.title = "";
            } else {
                redirectsElement.textContent = redirects.length + " hop(s)";
                redirectsElement.title = redirects
                    .map((hop) => hop.status + ": " + hop.from + " → " + hop.to)
                    .join("\n");
            }
        }

        setText("http-form", http.has_password_field ? "Detected" : "Not found");
    }

    function renderVirusTotal(vt) {
        if (!vt) {
            setStatus("vt-status", "Unavailable", "idle");
            return;
        }

        const link = document.getElementById("vt-link");
        if (link) {
            link.hidden = true;
            link.setAttribute("href", "#");
        }

        if (!vt.configured) {
            setStatus("vt-status", "Not configured", "idle");
            ["vt-malicious", "vt-suspicious", "vt-harmless", "vt-undetected", "vt-reputation"].forEach((id) => setText(id, "—"));
            setText("vt-categories", "Set VIRUSTOTAL_API_KEY to enable");
            return;
        }

        if (!vt.available) {
            setStatus("vt-status", "No report", "warn");
            ["vt-malicious", "vt-suspicious", "vt-harmless", "vt-undetected", "vt-reputation"].forEach((id) => setText(id, "—"));
            setText("vt-categories", vt.error || "No report found");
            return;
        }

        const flagged = (vt.malicious || 0) + (vt.suspicious || 0);
        setStatus("vt-status", flagged > 0 ? flagged + " flagged" : "Clean", flagged > 0 ? "bad" : "good");

        setText("vt-malicious", String(vt.malicious || 0));
        setText("vt-suspicious", String(vt.suspicious || 0));
        setText("vt-harmless", String(vt.harmless || 0));
        setText("vt-undetected", String(vt.undetected || 0));
        setText("vt-reputation", vt.reputation === null || vt.reputation === undefined ? "—" : String(vt.reputation));
        setText("vt-categories", joinList(vt.categories, "None listed"));

        if (vt.permalink && link) {
            link.href = vt.permalink;
            link.hidden = false;
        }
    }

    function render(result) {
        const meta = LEVELS[result.level] || LEVELS.low;
        const signals = Array.isArray(result.signals) ? result.signals : [];
        const checks = Array.isArray(result.checks) ? result.checks : [];

        const shown = signals
            .slice()
            .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
            .slice(0, 4);

        if (shown.length < 3) {
            checks.slice(0, 3 - shown.length).forEach((check) => {
                shown.push({ severity: "safe", title: check.title, detail: check.detail });
            });
        }

        if (shown.length === 0) {
            shown.push({
                severity: "safe",
                title: "No risk signals detected",
                detail: "The URL passed the structural, DNS, and HTTP checks."
            });
        }

        resultUrl.textContent = displayUrl(result.url);
        resultUrl.title = (result.url && result.url.normalized) || "";

        scoreValue.textContent = String(result.score);
        scoreRing.style.setProperty("--score", result.score);
        scoreRing.style.setProperty("--ring-color", meta.color);
        scoreRing.setAttribute("aria-label", "Risk score " + result.score + " out of 100");

        riskPill.textContent = meta.label;
        riskPill.dataset.tone = result.level;
        riskPill.className = PILL_BASE + " " + PILL_TONE[result.level];
        riskSummary.textContent = meta.summary;

        signalCount.textContent = result.risk_count
            ? result.risk_count + (result.risk_count === 1 ? " signal" : " signals") + " detected"
            : "No risk signals detected";

        signalList.replaceChildren(...shown.map(renderSignal));

        renderDns(result.dns);
        renderHttp(result.http);
        renderVirusTotal(result.virustotal);

        if (result.assessment_id) {
            showExport(result.assessment_id);
        } else {
            hideExport();
        }

        resultTag.textContent = "Live";
    }

    function setCardScanning(scanning) {
        resultCard.classList.toggle("border-cyan/40", scanning);
        resultCard.classList.toggle("border-cyan/15", !scanning);
        resultTag.textContent = scanning ? "Scanning" : "Live";
    }

    function setScanLoading(loading) {
        scanBtn.disabled = loading;
        scanLabel.textContent = loading ? "Analyzing" : "Analyze URL";
        scanSpinner.classList.toggle("hidden", !loading);
        scanArrow.classList.toggle("hidden", loading);
    }

    const FIELD_ERROR = ["border-high/65!", "ring-4", "ring-high/10!", "animate-shake"];

    function showError(message) {
        status.textContent = message;
        status.classList.remove("text-cyan", "text-medium");
        status.classList.add("text-high");
        scanField.classList.remove("border-cyan/20");
        FIELD_ERROR.forEach((name) => scanField.classList.add(name));
        hideExport();
        setCardScanning(false);
    }

    function clearStatus() {
        status.textContent = "";
        status.classList.remove("text-high", "text-medium");
        status.classList.add("text-cyan");
        scanField.classList.add("border-cyan/20");
        FIELD_ERROR.forEach((name) => scanField.classList.remove(name));
    }

    let activeController = null;
    let scanToken = 0;

    async function runScan(raw) {
        const value = String(raw || "").trim();

        if (!value) {
            showError("Enter a valid domain or URL, e.g. example.com/login");
            return;
        }

        clearStatus();

        const token = ++scanToken;
        if (activeController) activeController.abort();
        activeController = new AbortController();

        setScanLoading(true);
        setCardScanning(true);
        hideExport();

        try {
            const response = await fetch(analyzeUrl, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json",
                    "X-CSRFToken": csrfToken
                },
                body: JSON.stringify({ url: value }),
                signal: activeController.signal
            });

            const data = await response.json().catch(() => null);

            if (token !== scanToken) return;

            if (!response.ok || !data || data.ok === false) {
                const message = (data && data.error) || "The scan could not be completed.";
                showError(message);
                return;
            }

            render(data);

            if (data.saved === false && data.save_error) {
                status.textContent = data.save_error;
                status.classList.remove("text-cyan");
                status.classList.add("text-medium");
            }

            setCardScanning(false);
        } catch (error) {
            if (error.name === "AbortError") return;
            if (token !== scanToken) return;
            showError("Could not reach the scan service. Check your connection and try again.");
        } finally {
            if (token === scanToken) setScanLoading(false);
        }
    }

    scanForm.addEventListener("submit", (event) => {
        event.preventDefault();
        runScan(urlInput.value);
    });

    urlInput.addEventListener("input", () => {
        if (scanField.classList.contains("border-high/65")) clearStatus();
    });

    document.querySelectorAll("[data-sample]").forEach((chip) => {
        chip.addEventListener("click", () => {
            const sample = chip.dataset.sample;
            urlInput.value = sample;
            clearStatus();
            runScan(sample);
        });
    });

    let requested = "";
    try {
        requested = (new URLSearchParams(window.location.search).get("url") || "").trim();
    } catch (error) {
        requested = "";
    }

    if (requested) {
        urlInput.value = requested;
        runScan(requested);
    }
})();
