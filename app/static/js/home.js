/* =========================================================
   DeceptiScan — homepage interactions + client-side
   heuristic preview. No network requests are made.
   ========================================================= */

(function () {
    "use strict";

    /* ---------- Navigation ---------- */

    const header = document.getElementById("site-header");
    const navToggle = document.getElementById("nav-toggle");
    const navLinks = document.getElementById("nav-links");
    const navSpans = navToggle.querySelectorAll("span");

    const HEADER_SOLID = ["bg-ink/80", "backdrop-blur-xl", "border-white/10"];
    let navOpen = false;

    const setHeaderState = () => {
        const solid = window.scrollY > 8 || navOpen;
        HEADER_SOLID.forEach((name) => header.classList.toggle(name, solid));
        header.classList.toggle("border-transparent", !solid);
    };

    setHeaderState();
    window.addEventListener("scroll", setHeaderState, { passive: true });

    const setNavOpen = (open) => {
        navOpen = open;
        navLinks.classList.toggle("hidden", !open);
        navLinks.classList.toggle("flex", open);
        navToggle.setAttribute("aria-expanded", String(open));

        navSpans[0].classList.toggle("translate-y-[6.5px]", open);
        navSpans[0].classList.toggle("rotate-45", open);
        navSpans[1].classList.toggle("opacity-0", open);
        navSpans[2].classList.toggle("-translate-y-[6.5px]", open);
        navSpans[2].classList.toggle("-rotate-45", open);

        setHeaderState();
    };

    navToggle.addEventListener("click", () => setNavOpen(!navOpen));
    navLinks.querySelectorAll("a").forEach((link) => link.addEventListener("click", () => setNavOpen(false)));

    document.addEventListener("click", (event) => {
        if (header.contains(event.target) || !navOpen) return;
        setNavOpen(false);
    });

    document.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && navOpen) setNavOpen(false);
    });

    /* ---------- Scroll reveal ---------- */

    const revealItems = document.querySelectorAll(".reveal");

    if ("IntersectionObserver" in window) {
        const revealObserver = new IntersectionObserver(
            (entries) => {
                entries.forEach((entry) => {
                    if (!entry.isIntersecting) return;
                    entry.target.classList.add("animate-rise", "motion-reduce:animate-none");
                    revealObserver.unobserve(entry.target);
                });
            },
            { threshold: 0.12, rootMargin: "0px 0px -40px 0px" }
        );

        revealItems.forEach((item) => revealObserver.observe(item));
    }

    /* ---------- Active navigation link ---------- */

    const NAV_ACTIVE = ["bg-azure/20", "text-[#DFF6FF]", "ring-1", "ring-inset", "ring-cyan/15"];
    const navLinkMap = new Map();

    document.querySelectorAll(".nav-link").forEach((link) => {
        const href = link.getAttribute("href");
        if (href && href.startsWith("#")) navLinkMap.set(href.slice(1), link);
    });

    const activateLink = (active) => {
        navLinkMap.forEach((link) => {
            const isActive = link === active;
            NAV_ACTIVE.forEach((name) => link.classList.toggle(name, isActive));
            link.classList.toggle("text-[#9DB3D0]", !isActive);
            if (isActive) link.classList.remove("text-[#9DB3D0]");
        });
    };

    if ("IntersectionObserver" in window && navLinkMap.size) {
        const sectionObserver = new IntersectionObserver(
            (entries) => {
                entries.forEach((entry) => {
                    if (!entry.isIntersecting) return;
                    const active = navLinkMap.get(entry.target.id);
                    if (active) activateLink(active);
                });
            },
            { rootMargin: "-45% 0px -50% 0px", threshold: 0 }
        );

        navLinkMap.forEach((_link, id) => {
            const section = document.getElementById(id);
            if (section) sectionObserver.observe(section);
        });
    }

    /* =========================================================
       Heuristic engine (preview)
       ========================================================= */

    const WEIGHTS = { high: 36, medium: 18, low: 9 };
    const HIGH_THRESHOLD = 55;
    const MEDIUM_THRESHOLD = 25;

    const SUSPICIOUS_TLDS = new Set([
        "zip", "mov", "xyz", "top", "click", "link", "tk", "ml", "ga", "cf",
        "gq", "work", "rest", "country", "stream", "download", "review", "win",
        "racing", "loan", "men", "buzz", "cam", "surf", "icu", "cyou", "monster", "sbs"
    ]);

    const SHORTENERS = new Set([
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "cutt.ly", "rb.gy", "shorturl.at"
    ]);

    const KEYWORDS = [
        "login", "signin", "sign-in", "verify", "verification", "secure",
        "security", "account", "update", "confirm", "password", "passwd",
        "billing", "invoice", "payment", "wallet", "unlock", "recover",
        "support", "auth", "session", "token"
    ];

    const BRAND_DOMAINS = {
        paypal: ["paypal.com", "paypal.me"],
        microsoft: ["microsoft.com", "live.com", "office.com", "office365.com", "outlook.com", "microsoftonline.com"],
        google: ["google.com", "gmail.com", "googleusercontent.com", "withgoogle.com", "youtube.com"],
        apple: ["apple.com", "icloud.com"],
        amazon: ["amazon.com", "amazon.co.uk", "aws.amazon.com", "amazon.de", "amazon.in"],
        netflix: ["netflix.com"],
        facebook: ["facebook.com", "fb.com"],
        instagram: ["instagram.com"],
        whatsapp: ["whatsapp.com", "wa.me"],
        linkedin: ["linkedin.com"],
        dropbox: ["dropbox.com"],
        chase: ["chase.com"],
        wellsfargo: ["wellsfargo.com"],
        bankofamerica: ["bankofamerica.com"],
        coinbase: ["coinbase.com"],
        binance: ["binance.com"],
        metamask: ["metamask.io"],
        outlook: ["outlook.com", "live.com"],
        office365: ["office.com", "office365.com", "microsoft.com"],
        icloud: ["icloud.com"],
        steam: ["steampowered.com", "steamcommunity.com"],
        discord: ["discord.com", "discord.gg"],
        github: ["github.com"],
        dhl: ["dhl.com"],
        fedex: ["fedex.com"],
        ups: ["ups.com"],
        usps: ["usps.com"],
        irs: ["irs.gov"]
    };

    const BRAND_LABELS = {
        paypal: "PayPal", microsoft: "Microsoft", google: "Google", apple: "Apple",
        amazon: "Amazon", netflix: "Netflix", facebook: "Facebook", instagram: "Instagram",
        whatsapp: "WhatsApp", linkedin: "LinkedIn", dropbox: "Dropbox", chase: "Chase",
        wellsfargo: "Wells Fargo", bankofamerica: "Bank of America", coinbase: "Coinbase",
        binance: "Binance", metamask: "MetaMask", outlook: "Outlook", office365: "Office 365",
        icloud: "iCloud", steam: "Steam", discord: "Discord", github: "GitHub",
        dhl: "DHL", fedex: "FedEx", ups: "UPS", usps: "USPS", irs: "IRS"
    };

    const LEET_MAP = {
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
        "7": "t", "8": "b", "9": "g", "@": "a", "$": "s"
    };

    const deLeet = (value) => value.replace(/[01345789@$]/g, (char) => LEET_MAP[char] || char);

    const isIPv4 = (host) => {
        const parts = host.split(".");
        return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
    };

    const isIpHost = (host) => isIPv4(host) || host.startsWith("[");

    const isOfficialHost = (host, domains) =>
        domains.some((domain) => host === domain || host.endsWith("." + domain));

    const titleCase = (value) => value.charAt(0).toUpperCase() + value.slice(1);

    const brandLabel = (brand) => BRAND_LABELS[brand] || titleCase(brand);

    function parseInput(raw) {
        const value = String(raw || "").trim();
        if (!value || value.length > 2048 || /\s/.test(value)) return null;

        let candidate = value;
        let explicitScheme = false;

        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
            explicitScheme = true;
        } else if (/^[a-z][a-z0-9+.-]*:/i.test(candidate)) {
            return null;
        } else {
            candidate = "https://" + candidate;
        }

        let url;
        try {
            url = new URL(candidate);
        } catch {
            return null;
        }

        if (url.protocol !== "http:" && url.protocol !== "https:") return null;
        if (!url.hostname) return null;

        const host = url.hostname.toLowerCase();
        if (host === "localhost") return { url, explicitScheme };
        if (!host.includes(".") && !isIpHost(host)) return null;
        if (host.includes("..") || host.startsWith(".") || host.endsWith(".")) return null;

        return { url, explicitScheme };
    }

    function analyze(parsed) {
        const { url, explicitScheme } = parsed;
        const host = url.hostname.toLowerCase();
        const parts = host.split(".");
        const tld = parts[parts.length - 1];
        const pathAndQuery = url.pathname + url.search;
        const normalizedHost = deLeet(host.replace(/^www\./, ""));
        const normalizedPath = deLeet(pathAndQuery.toLowerCase());
        const signals = [];
        const seen = new Set();

        const add = (severity, title, detail) => {
            if (seen.has(title)) return;
            seen.add(title);
            signals.push({ severity, title, detail });
        };

        const ipAddress = isIpHost(host);

        if (ipAddress) {
            add("high", "Raw IP address host", "Phishing pages often skip domain registration and serve directly from an IP.");
        }

        if (/(^|\.)xn--/.test(host)) {
            add("high", "Punycode / IDN host", "Encoded international characters can imitate trusted domains.");
        } else if (/[^\u0000-\u007F]/.test(host)) {
            add("high", "Non-Latin characters in host", "Unicode lookalike characters may spoof a trusted brand.");
        }

        if (url.username || url.password) {
            add("high", "Embedded credentials in URL", "Text before '@' can disguise the real destination host.");
        }

        let brandMatched = false;

        Object.keys(BRAND_DOMAINS).forEach((brand) => {
            if (brandMatched || !normalizedHost.includes(brand)) return;
            if (isOfficialHost(host, BRAND_DOMAINS[brand])) return;

            brandMatched = true;
            const token = host
                .replace(/^www\./, "")
                .split(/[.-]/)
                .find((part) => part && deLeet(part).includes(brand));

            add(
                "high",
                "Lookalike brand token",
                token && token !== brand
                    ? '"' + token + '" resembles ' + brandLabel(brand)
                    : "Host references " + brandLabel(brand) + " outside its official domain."
            );
        });

        if (!brandMatched && !ipAddress) {
            Object.keys(BRAND_DOMAINS).forEach((brand) => {
                if (brandMatched) return;
                if (!normalizedPath.includes(brand)) return;

                brandMatched = true;
                add("medium", "Brand name in URL path", "The path references " + brandLabel(brand) + ", a common impersonation trick.");
            });
        }

        const keywordHits = KEYWORDS.filter(
            (word) => normalizedHost.includes(word) || normalizedPath.includes(word)
        );

        if (keywordHits.length) {
            add(
                "medium",
                keywordHits.length > 1 ? "Credential keyword cluster" : "Credential keyword in URL",
                keywordHits.slice(0, 5).join(", ")
            );
        }

        if (!ipAddress && host.includes("-")) {
            add("low", "Hyphenated host", "Compound hostnames are frequently used to imitate brands.");
        }

        if (SUSPICIOUS_TLDS.has(tld)) {
            add("medium", "Risk-prone top-level domain", "." + tld + " is over-represented in phishing campaigns.");
        }

        if (SHORTENERS.has(host)) {
            add("medium", "URL shortener hides destination", host + " conceals the final landing page.");
        }

        if (url.port && !["80", "443"].includes(url.port)) {
            add("medium", "Non-standard network port", "Port " + url.port + " is unusual for a public web login.");
        }

        if (parts.length >= 5) {
            add("medium", "Deep subdomain nesting", parts.length - 2 + " subdomain labels can bury the real domain.");
        } else if (parts.length === 4 && !ipAddress) {
            add("low", "Multiple subdomains", "Verify the registrable domain before continuing.");
        }

        if (!ipAddress && (host.match(/\d/g) || []).length >= 4) {
            add("low", "Digit-heavy hostname", "Digit substitutions are a common lookalike technique.");
        }

        const length = url.href.length;
        if (length > 120) {
            add("medium", "Unusually long URL", length + " characters can hide the true destination.");
        } else if (length > 78) {
            add("low", "Long URL", length + " characters — scan the right-hand side of the address.");
        }

        if (/%[0-9a-f]{2}/i.test(url.href) && (url.href.match(/%[0-9a-f]{2}/gi) || []).length >= 3) {
            add("low", "Heavy character encoding", "Encoded characters can obscure paths and parameters.");
        }

        const redirectKeys = ["url", "redirect", "redirect_uri", "next", "target", "dest", "destination", "continue", "return", "returnurl"];
        const redirectParam = redirectKeys.find((key) => url.searchParams.has(key));
        if (redirectParam) {
            add("medium", "Open-redirect parameter", "'" + redirectParam + "' can forward visitors to an unrelated site.");
        }

        if (/\.(exe|scr|bat|cmd|msi|apk|jar|vbs|ps1|zip|rar|7z)$/i.test(url.pathname)) {
            add("medium", "Downloadable file in URL", "The link points directly at an executable or archive.");
        }

        if (explicitScheme && url.protocol === "http:") {
            add("low", "No encrypted transport", "The link uses HTTP instead of HTTPS.");
        }

        const score = Math.min(
            100,
            signals.reduce((total, signal) => total + WEIGHTS[signal.severity], 0)
        );

        let level = "low";
        if (score >= HIGH_THRESHOLD) level = "high";
        else if (score >= MEDIUM_THRESHOLD) level = "medium";

        const checks = [];
        if (url.protocol === "https:") {
            checks.push({ title: "Encrypted transport", detail: "Connection uses HTTPS." });
        }
        if (!ipAddress) {
            checks.push({ title: "No raw IP host", detail: "A registered domain name is used." });
        }
        if (!brandMatched) {
            checks.push({ title: "No brand impersonation pattern", detail: "Host does not imitate a tracked brand." });
        }
        if (keywordHits.length === 0) {
            checks.push({ title: "No credential keywords", detail: "No login or account terms detected." });
        }
        if (!SUSPICIOUS_TLDS.has(tld)) {
            checks.push({ title: "Conventional TLD", detail: "." + tld + " is not on the risk-prone list." });
        }
        if (!isIpHost(host) && parts.length <= 4) {
            checks.push({ title: "Conventional domain shape", detail: "Subdomain depth looks typical." });
        }

        return {
            url,
            host,
            score,
            level,
            signals,
            checks,
            riskCount: signals.length
        };
    }

    /* ---------- Preview rendering ---------- */

    const scanForm = document.getElementById("scan");
    const urlInput = document.getElementById("url-input");
    const scanBtn = document.getElementById("scan-btn");
    const scanLabel = scanBtn.querySelector(".btn-label");
    const scanArrow = scanBtn.querySelector(".btn-arrow");
    const scanSpinner = scanBtn.querySelector("[data-spinner]");
    const scanField = document.querySelector(".scan-field");
    const formStatus = document.getElementById("form-status");
    const analysisCard = document.getElementById("analysis-card");
    const analysisTag = document.querySelector(".analysis-tag");
    const previewUrlText = document.getElementById("preview-url-text");
    const scoreRing = document.getElementById("score-ring");
    const scoreValue = document.getElementById("score-value");
    const riskPill = document.getElementById("risk-pill");
    const riskSummary = document.getElementById("risk-summary");
    const signalCount = document.getElementById("signal-count");
    const signalList = document.getElementById("signal-list");
    const navScan = document.querySelector('a[href="#scan"]');
    const ctaScan = document.getElementById("cta-scan");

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

    const COPY_TITLE = "truncate text-[0.79rem] font-semibold text-[#E6F2FF] max-[620px]:whitespace-normal";
    const COPY_DETAIL = "truncate text-[0.71rem] text-[#8199B8] max-[620px]:whitespace-normal";

    const SEVERITY_LABELS = { high: "High", medium: "Medium", low: "Low", safe: "Passed" };
    const SEVERITY_ORDER = { high: 0, medium: 1, low: 2, safe: 3 };

    function displayUrl(url) {
        const path = url.pathname === "/" ? "" : url.pathname;
        return url.hostname + path + url.search;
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

    function render(result) {
        const meta = LEVELS[result.level];
        const shown = result.signals
            .slice()
            .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
            .slice(0, 4);

        if (shown.length < 3) {
            result.checks.slice(0, 3 - shown.length).forEach((check) => {
                shown.push({
                    severity: "safe",
                    title: check.title,
                    detail: check.detail
                });
            });
        }

        const display = displayUrl(result.url);
        previewUrlText.textContent = display;
        previewUrlText.title = result.url.href;

        scoreValue.textContent = String(result.score);
        scoreRing.style.setProperty("--score", result.score);
        scoreRing.style.setProperty("--ring-color", meta.color);
        scoreRing.setAttribute("aria-label", "Risk score " + result.score + " out of 100");

        riskPill.textContent = meta.label;
        riskPill.dataset.tone = result.level;
        riskPill.className = PILL_BASE + " " + PILL_TONE[result.level];
        riskSummary.textContent = meta.summary;

        signalCount.textContent = result.riskCount
            ? result.riskCount + (result.riskCount === 1 ? " signal" : " signals") + " detected"
            : "No risk signals detected";

        signalList.replaceChildren(...shown.map(renderSignal));

        analysisTag.textContent = "Live demo";
    }

    function setCardScanning(scanning) {
        analysisCard.classList.toggle("border-cyan/40", scanning);
        analysisCard.classList.toggle("border-cyan/15", !scanning);
        analysisTag.textContent = scanning ? "Scanning" : "Live demo";
    }

    function setScanLoading(loading) {
        scanBtn.disabled = loading;
        scanLabel.textContent = loading ? "Analyzing" : "Analyze URL";
        scanSpinner.classList.toggle("hidden", !loading);
        scanArrow.classList.toggle("hidden", loading);
    }

    const FIELD_ERROR = ["border-high/65!", "ring-4", "ring-high/10!", "animate-shake"];

    function showError(message) {
        formStatus.textContent = message;
        formStatus.classList.remove("text-cyan");
        formStatus.classList.add("text-high");
        scanField.classList.remove("border-cyan/20");
        FIELD_ERROR.forEach((name) => scanField.classList.add(name));
        setCardScanning(false);
    }

    function clearStatus() {
        formStatus.textContent = "";
        formStatus.classList.remove("text-high");
        formStatus.classList.add("text-cyan");
        scanField.classList.add("border-cyan/20");
        FIELD_ERROR.forEach((name) => scanField.classList.remove(name));
    }

    let scanToken = 0;

    function runScan(raw) {
        const parsed = parseInput(raw);

        if (!parsed) {
            scanToken += 1;
            setScanLoading(false);
            showError("Enter a valid domain or URL, e.g. example.com/login");
            return;
        }

        clearStatus();

        const token = ++scanToken;
        const result = analyze(parsed);

        setScanLoading(true);
        setCardScanning(true);

        window.setTimeout(() => {
            if (token !== scanToken) return;

            render(result);
            setScanLoading(false);
            setCardScanning(false);
        }, 420);
    }

    if (scanForm) {
        scanForm.addEventListener("submit", (event) => {
            event.preventDefault();
            runScan(urlInput.value);
        });
    }

    if (urlInput) {
        urlInput.addEventListener("input", () => {
            if (scanField.classList.contains("border-high/65")) clearStatus();
        });
    }

    document.querySelectorAll("[data-sample]").forEach((chip) => {
        chip.addEventListener("click", () => {
            const sample = chip.dataset.sample;
            urlInput.value = sample;
            clearStatus();
            runScan(sample);
        });
    });

    function focusScanner() {
        if (!scanForm) return;
        scanForm.scrollIntoView({ behavior: "smooth", block: "center" });
        window.setTimeout(() => {
            if (urlInput) urlInput.focus({ preventScroll: true });
        }, 420);
    }

    if (navScan) {
        navScan.addEventListener("click", () => {
            window.setTimeout(() => {
                if (urlInput) urlInput.focus({ preventScroll: true });
            }, 420);
        });
    }
    if (ctaScan) ctaScan.addEventListener("click", focusScanner);

    /* Render the default example immediately so the card is coherent. */
    const defaultInput = urlInput ? urlInput.value : "paypa1-secure-login.com/verify/account";
    const defaultParsed = parseInput(defaultInput || "paypa1-secure-login.com/verify/account");
    if (defaultParsed) {
        render(analyze(defaultParsed));
    }
})();
