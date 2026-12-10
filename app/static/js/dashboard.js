/* DeceptiScan — dashboard interactions */

(function () {
    "use strict";

    const sidebar = document.getElementById("sidebar");
    const overlay = document.getElementById("sidebar-overlay");
    const toggle = document.getElementById("sidebar-toggle");
    const closeButton = document.getElementById("sidebar-close");
    const collapseButton = document.getElementById("sidebar-collapse");

    if (sidebar && overlay && toggle) {
        const STORAGE_KEY = "ds-sidebar-collapsed";
        const desktopQuery = window.matchMedia("(min-width: 1024px)");
        const root = document.documentElement;
        const isDesktop = () => desktopQuery.matches;

        const readCollapsed = () => {
            if (root.classList.contains("sidebar-collapsed")) return true;
            try {
                return localStorage.getItem(STORAGE_KEY) === "1";
            } catch (error) {
                return false;
            }
        };

        let mobileOpen = false;
        let collapsed = readCollapsed();

        // Mobile drawer state. On desktop the sidebar is always visible and
        // only its width (collapsed rail) changes.
        const applyMobile = () => {
            if (isDesktop()) {
                sidebar.classList.remove("-translate-x-full");
                sidebar.classList.add("translate-x-0");
                overlay.classList.add("hidden");
                document.body.classList.remove("overflow-hidden");
                toggle.setAttribute("aria-expanded", "false");
                return;
            }

            sidebar.classList.toggle("-translate-x-full", !mobileOpen);
            sidebar.classList.toggle("translate-x-0", mobileOpen);
            overlay.classList.toggle("hidden", !mobileOpen);
            document.body.classList.toggle("overflow-hidden", mobileOpen);
            toggle.setAttribute("aria-expanded", String(mobileOpen));
        };

        // Desktop rail state. The class lives on <html> so the saved state can
        // be applied before first paint and so sibling content can react to it.
        const applyCollapsed = () => {
            const showCollapsed = collapsed && isDesktop();
            root.classList.toggle("sidebar-collapsed", showCollapsed);

            if (collapseButton) {
                collapseButton.setAttribute("aria-expanded", String(!showCollapsed));
                collapseButton.setAttribute(
                    "aria-label",
                    showCollapsed ? "Expand sidebar" : "Collapse sidebar"
                );
            }
        };

        const applyState = () => {
            applyMobile();
            applyCollapsed();
        };

        const handleBreakpointChange = () => {
            mobileOpen = false;
            applyState();
        };

        applyState();

        toggle.addEventListener("click", () => {
            mobileOpen = !mobileOpen;
            applyMobile();
        });

        if (closeButton) {
            closeButton.addEventListener("click", () => {
                mobileOpen = false;
                applyMobile();
            });
        }

        overlay.addEventListener("click", () => {
            mobileOpen = false;
            applyMobile();
        });

        if (collapseButton) {
            collapseButton.addEventListener("click", () => {
                if (!isDesktop()) return;
                collapsed = !collapsed;
                try {
                    localStorage.setItem(STORAGE_KEY, collapsed ? "1" : "0");
                } catch (error) {
                    /* Storage may be unavailable (private mode); ignore. */
                }
                applyCollapsed();
            });
        }

        sidebar.querySelectorAll("[data-sidebar-link]").forEach((link) => {
            link.addEventListener("click", () => {
                if (isDesktop()) return;
                mobileOpen = false;
                applyMobile();
            });
        });

        document.addEventListener("keydown", (event) => {
            if (event.key !== "Escape" || isDesktop() || !mobileOpen) return;
            mobileOpen = false;
            applyMobile();
        });

        if (desktopQuery.addEventListener) {
            desktopQuery.addEventListener("change", handleBreakpointChange);
        } else {
            desktopQuery.addListener(handleBreakpointChange);
        }
    }

    const dateElement = document.getElementById("today-date-text");
    if (dateElement) {
        dateElement.textContent = new Date().toLocaleDateString(undefined, {
            weekday: "short",
            month: "short",
            day: "numeric",
        });
    }

    const bindFilter = (inputId, rowSelector, emptyId) => {
        const input = document.getElementById(inputId);
        const rows = Array.from(document.querySelectorAll(rowSelector));
        const emptyRow = document.getElementById(emptyId);
        if (!input || !rows.length) return;

        input.addEventListener("input", () => {
            const query = input.value.trim().toLowerCase();
            let visible = 0;
            rows.forEach((row) => {
                const match = !query || row.dataset.search.includes(query);
                row.classList.toggle("hidden", !match);
                if (match) visible += 1;
            });
            if (emptyRow) emptyRow.classList.toggle("hidden", visible !== 0);
        });
    };

    const userMenuToggle = document.getElementById("user-menu-toggle");
    const userMenu = document.getElementById("user-menu");
    const logoutDialog = document.getElementById("logout-dialog");

    const closeUserMenu = () => {
        if (!userMenu || !userMenuToggle) return;
        userMenu.classList.add("hidden");
        userMenuToggle.setAttribute("aria-expanded", "false");
    };

    const notificationToggle = document.getElementById("notification-toggle");
    const notificationMenu = document.getElementById("notification-menu");

    const closeNotificationMenu = () => {
        if (!notificationMenu || !notificationToggle) return;
        notificationMenu.classList.add("hidden");
        notificationToggle.setAttribute("aria-expanded", "false");
    };

    if (userMenu && userMenuToggle) {
        userMenuToggle.addEventListener("click", (event) => {
            event.stopPropagation();
            const open = userMenu.classList.contains("hidden");
            userMenu.classList.toggle("hidden", !open);
            userMenuToggle.setAttribute("aria-expanded", String(open));
            if (open) closeNotificationMenu();
        });

        document.addEventListener("click", (event) => {
            if (
                !userMenu.contains(event.target) &&
                !userMenuToggle.contains(event.target)
            ) {
                closeUserMenu();
            }
        });
    }

    if (notificationMenu && notificationToggle) {
        notificationToggle.addEventListener("click", (event) => {
            event.stopPropagation();
            const open = notificationMenu.classList.contains("hidden");
            notificationMenu.classList.toggle("hidden", !open);
            notificationToggle.setAttribute("aria-expanded", String(open));
            if (open) closeUserMenu();
        });

        document.addEventListener("click", (event) => {
            if (
                !notificationMenu.contains(event.target) &&
                !notificationToggle.contains(event.target)
            ) {
                closeNotificationMenu();
            }
        });
    }

    const closeLogoutDialog = () => {
        if (!logoutDialog) return;
        logoutDialog.classList.add("hidden");
        logoutDialog.classList.remove("flex");
        document.body.classList.remove("overflow-hidden");
        if (userMenuToggle) userMenuToggle.focus();
    };

    const openLogoutDialog = () => {
        if (!logoutDialog) return;
        closeUserMenu();
        logoutDialog.classList.remove("hidden");
        logoutDialog.classList.add("flex");
        document.body.classList.add("overflow-hidden");
        const cancel = logoutDialog.querySelector("[data-logout-close]");
        if (cancel) cancel.focus();
    };

    document.querySelectorAll("[data-logout-open]").forEach((button) => {
        button.addEventListener("click", openLogoutDialog);
    });

    document.querySelectorAll("[data-logout-close]").forEach((element) => {
        element.addEventListener("click", closeLogoutDialog);
    });

    document.addEventListener("keydown", (event) => {
        if (event.key !== "Escape") return;
        closeUserMenu();
        closeNotificationMenu();
        if (logoutDialog && !logoutDialog.classList.contains("hidden")) {
            closeLogoutDialog();
        }
    });

    bindFilter("assessment-search", "#assessment-rows tr[data-search]", "empty-row");
    bindFilter("user-search", "#user-rows tr[data-search]", "empty-user-row");
    bindFilter(
        "user-directory-search",
        "#user-rows tr[data-search]",
        "empty-user-row"
    );

    document.querySelectorAll("form[data-confirm]").forEach((form) => {
        form.addEventListener("submit", (event) => {
            const message = form.getAttribute("data-confirm");
            if (message && !window.confirm(message)) {
                event.preventDefault();
            }
        });
    });

    const avatarForm = document.querySelector("[data-avatar-form]");
    const avatarInput = avatarForm
        ? avatarForm.querySelector("[data-avatar-input]")
        : null;
    const avatarPreview = document.getElementById("avatar-preview");
    const avatarInitials = document.getElementById("avatar-initials");

    if (avatarInput && avatarPreview) {
        const MAX_AVATAR_BYTES = 10 * 1024 * 1024;
        const ALLOWED_TYPES = [
            "image/png",
            "image/jpeg",
            "image/webp",
            "image/gif",
        ];
        let previewUrl = null;

        avatarInput.addEventListener("change", () => {
            const file = avatarInput.files && avatarInput.files[0];
            avatarInput.setCustomValidity("");

            if (!file) return;

            if (ALLOWED_TYPES.indexOf(file.type) === -1) {
                avatarInput.value = "";
                avatarInput.setCustomValidity(
                    "Upload a PNG, JPG, WEBP, or GIF image."
                );
                avatarInput.reportValidity();
                return;
            }

            if (file.size > MAX_AVATAR_BYTES) {
                avatarInput.value = "";
                avatarInput.setCustomValidity(
                    "Profile pictures must be 10 MB or smaller."
                );
                avatarInput.reportValidity();
                return;
            }

            if (previewUrl) URL.revokeObjectURL(previewUrl);
            previewUrl = URL.createObjectURL(file);
            avatarPreview.src = previewUrl;
            avatarPreview.classList.remove("hidden");
            if (avatarInitials) avatarInitials.classList.add("hidden");
        });
    }
})();
