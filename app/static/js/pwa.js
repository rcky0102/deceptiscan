/* =========================================================
   DeceptiScan — Progressive Web App support.
   Registers the service worker, handles the install prompt,
   update notifications, and offline status.
   ========================================================= */

(function () {
    "use strict";

    const SW_URL = "/sw.js";
    const INSTALL_KEY = "ds-pwa-install-dismissed";
    const OFFLINE_TOAST_ID = "pwa-offline-toast";
    const INSTALL_TOAST_ID = "pwa-install-toast";
    const UPDATE_TOAST_ID = "pwa-update-toast";

    const isOfflinePage = document.documentElement.hasAttribute("data-pwa-offline");
    const hadController = Boolean(
        "serviceWorker" in navigator && navigator.serviceWorker.controller
    );
    const iconUrl =
        document.querySelector('link[rel="icon"]')?.href ||
        "/static/images/DS-Logo.png";

    let deferredPrompt = null;
    let reloading = false;

    const isStandalone = () =>
        window.matchMedia("(display-mode: standalone)").matches ||
        window.navigator.standalone === true;

    const isIos = /iphone|ipad|ipod/i.test(navigator.userAgent);
    const isIosSafari =
        isIos && !/crios|fxios|edgios|opios/i.test(navigator.userAgent);

    function storageGet(key) {
        try {
            return window.localStorage.getItem(key);
        } catch (error) {
            return null;
        }
    }

    function storageSet(key, value) {
        try {
            window.localStorage.setItem(key, value);
        } catch (error) {
            /* Storage can be unavailable (private mode); ignore. */
        }
    }

    function installDismissed() {
        return storageGet(INSTALL_KEY) === "1";
    }

    function removeToast(id) {
        const toast = document.getElementById(id);
        if (toast) toast.remove();
    }

    function makeButton(label, primary, onClick) {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = label;
        button.className = primary
            ? "rounded-lg border border-cyan-soft/30 bg-gradient-to-br from-[#0B5E8F] via-azure to-[#12A7CE] px-3.5 py-2 text-[0.78rem] font-semibold text-[#F4FCFF] transition duration-200 hover:-translate-y-px focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan"
            : "rounded-lg border border-cyan/15 px-3.5 py-2 text-[0.78rem] font-medium text-[#C9DDF4] transition-colors hover:bg-azure/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan";
        button.addEventListener("click", onClick);
        return button;
    }

    function createToast({ id, title, message, tone, actions = [] }) {
        if (id && document.getElementById(id)) {
            return document.getElementById(id);
        }

        const toast = document.createElement("div");
        toast.id = id;
        toast.setAttribute("role", "status");
        toast.setAttribute("aria-live", "polite");
        toast.className =
            "fixed inset-x-3 bottom-3 z-[80] mx-auto flex w-auto max-w-md flex-col gap-3 rounded-2xl border border-cyan/20 bg-[#040D1E]/[0.98] p-4 text-mist shadow-[0_24px_60px_-20px_rgba(0,0,0,0.9)] backdrop-blur-xl sm:inset-x-auto sm:right-4 sm:bottom-4 sm:left-auto sm:w-[370px]";

        const row = document.createElement("div");
        row.className = "flex items-start gap-3";

        const icon = document.createElement("img");
        icon.src = iconUrl;
        icon.alt = "";
        icon.width = 36;
        icon.height = 36;
        icon.className =
            "mt-0.5 h-9 w-9 shrink-0 rounded-xl border border-cyan/15 bg-azure/10 object-contain p-1";

        const copy = document.createElement("div");
        copy.className = "min-w-0 flex-1";

        const heading = document.createElement("p");
        heading.className =
            "flex items-center gap-2 font-display text-[0.9rem] font-semibold leading-snug text-[#F4FAFF]";

        const dot = document.createElement("span");
        dot.className = "h-1.5 w-1.5 shrink-0 rounded-full " + (
            tone === "warn"
                ? "bg-medium"
                : tone === "update"
                  ? "bg-cyan"
                  : "bg-low"
        );
        dot.setAttribute("aria-hidden", "true");

        heading.append(dot, document.createTextNode(title));

        const body = document.createElement("p");
        body.className = "mt-1 text-[0.76rem] leading-[1.5] text-[#9DB3D0]";
        body.textContent = message;

        copy.append(heading, body);
        row.append(icon, copy);
        toast.append(row);

        if (actions.length) {
            const actionRow = document.createElement("div");
            actionRow.className = "flex items-center justify-end gap-2";
            actions.forEach((action) => {
                actionRow.append(
                    makeButton(action.label, Boolean(action.primary), action.onClick)
                );
            });
            toast.append(actionRow);
        }

        document.body.append(toast);
        return toast;
    }

    /* ---------- Service worker + updates ---------- */

    function showUpdateToast(worker) {
        createToast({
            id: UPDATE_TOAST_ID,
            title: "Update available",
            message: "A newer version of DeceptiScan is ready to load.",
            tone: "update",
            actions: [
                {
                    label: "Reload",
                    primary: true,
                    onClick: () => worker.postMessage({ type: "SKIP_WAITING" }),
                },
                {
                    label: "Later",
                    onClick: () => removeToast(UPDATE_TOAST_ID),
                },
            ],
        });
    }

    function registerServiceWorker() {
        if (!("serviceWorker" in navigator)) return;

        navigator.serviceWorker
            .register(SW_URL, { scope: "/" })
            .then((registration) => {
                if (registration.waiting && navigator.serviceWorker.controller) {
                    showUpdateToast(registration.waiting);
                }

                registration.addEventListener("updatefound", () => {
                    const installing = registration.installing;
                    if (!installing) return;

                    installing.addEventListener("statechange", () => {
                        if (
                            installing.state === "installed" &&
                            navigator.serviceWorker.controller
                        ) {
                            showUpdateToast(installing);
                        }
                    });
                });
            })
            .catch((error) => {
                console.warn("DeceptiScan: service worker registration failed", error);
            });

        navigator.serviceWorker.addEventListener("controllerchange", () => {
            if (!hadController || reloading) return;
            reloading = true;
            window.location.reload();
        });
    }

    if ("serviceWorker" in navigator) {
        if (document.readyState === "complete") {
            registerServiceWorker();
        } else {
            window.addEventListener("load", registerServiceWorker);
        }
    }

    /* ---------- Install prompt ---------- */

    function handleInstallClick() {
        if (!deferredPrompt) return;

        const prompt = deferredPrompt;
        deferredPrompt = null;
        prompt.prompt();

        Promise.resolve(prompt.userChoice)
            .catch(() => {})
            .finally(() => removeToast(INSTALL_TOAST_ID));
    }

    function showInstallToast() {
        if (isStandalone() || installDismissed() || isOfflinePage) return;

        createToast({
            id: INSTALL_TOAST_ID,
            title: "Install DeceptiScan",
            message:
                "Add the scanner to your home screen for quick, offline-ready access.",
            tone: "install",
            actions: [
                {
                    label: "Install",
                    primary: true,
                    onClick: handleInstallClick,
                },
                {
                    label: "Not now",
                    onClick: () => {
                        storageSet(INSTALL_KEY, "1");
                        removeToast(INSTALL_TOAST_ID);
                    },
                },
            ],
        });
    }

    window.addEventListener("beforeinstallprompt", (event) => {
        event.preventDefault();
        deferredPrompt = event;
        showInstallToast();
    });

    window.addEventListener("appinstalled", () => {
        deferredPrompt = null;
        storageSet(INSTALL_KEY, "1");
        removeToast(INSTALL_TOAST_ID);
    });

    function maybeShowIosHint() {
        if (!isIosSafari || isStandalone() || installDismissed() || isOfflinePage) {
            return;
        }

        window.setTimeout(() => {
            if (isStandalone() || installDismissed()) return;

            createToast({
                id: INSTALL_TOAST_ID,
                title: "Add to Home Screen",
                message:
                    "Tap the Share icon, then choose \u201cAdd to Home Screen\u201d to install DeceptiScan.",
                tone: "install",
                actions: [
                    {
                        label: "Got it",
                        primary: true,
                        onClick: () => {
                            storageSet(INSTALL_KEY, "1");
                            removeToast(INSTALL_TOAST_ID);
                        },
                    },
                ],
            });
        }, 4000);
    }

    /* ---------- Connectivity ---------- */

    function renderConnectivity() {
        if (isOfflinePage) return;

        if (navigator.onLine) {
            removeToast(OFFLINE_TOAST_ID);
            return;
        }

        createToast({
            id: OFFLINE_TOAST_ID,
            title: "You\u2019re offline",
            message:
                "Cached pages still work. Reconnect to run new scans and sync your workspace.",
            tone: "warn",
            actions: [
                {
                    label: "Dismiss",
                    onClick: () => removeToast(OFFLINE_TOAST_ID),
                },
            ],
        });
    }

    window.addEventListener("online", () => {
        if (isOfflinePage) {
            window.location.reload();
            return;
        }
        renderConnectivity();
    });

    window.addEventListener("offline", renderConnectivity);

    renderConnectivity();
    maybeShowIosHint();
})();
