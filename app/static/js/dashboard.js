/* DeceptiScan — dashboard interactions */

(function () {
    "use strict";

    const sidebar = document.getElementById("sidebar");
    const overlay = document.getElementById("sidebar-overlay");
    const toggle = document.getElementById("sidebar-toggle");
    const closeButton = document.getElementById("sidebar-close");

    if (sidebar && overlay && toggle) {
        const setSidebarOpen = (open) => {
            sidebar.classList.toggle("-translate-x-full", !open);
            sidebar.classList.toggle("translate-x-0", open);
            overlay.classList.toggle("hidden", !open);
            toggle.setAttribute("aria-expanded", String(open));

            if (window.innerWidth < 1024) {
                document.body.classList.toggle("overflow-hidden", open);
            } else {
                document.body.classList.remove("overflow-hidden");
            }
        };

        toggle.addEventListener("click", () => {
            const open = sidebar.classList.contains("-translate-x-full");
            setSidebarOpen(open);
        });

        if (closeButton) closeButton.addEventListener("click", () => setSidebarOpen(false));
        overlay.addEventListener("click", () => setSidebarOpen(false));

        sidebar.querySelectorAll("[data-sidebar-link]").forEach((link) => {
            link.addEventListener("click", () => {
                if (window.innerWidth < 1024) setSidebarOpen(false);
            });
        });

        document.addEventListener("keydown", (event) => {
            if (event.key === "Escape") setSidebarOpen(false);
        });

        window.addEventListener("resize", () => {
            if (window.innerWidth >= 1024) {
                document.body.classList.remove("overflow-hidden");
                toggle.setAttribute("aria-expanded", "false");
            }
        });
    }

    const dateElement = document.getElementById("today-date-text");
    if (dateElement) {
        dateElement.textContent = new Date().toLocaleDateString(undefined, {
            weekday: "short",
            month: "short",
            day: "numeric",
        });
    }

    const search = document.getElementById("assessment-search");
    const rows = Array.from(document.querySelectorAll("#assessment-rows tr[data-search]"));
    const emptyRow = document.getElementById("empty-row");

    if (search && rows.length) {
        search.addEventListener("input", () => {
            const query = search.value.trim().toLowerCase();
            let visible = 0;

            rows.forEach((row) => {
                const match = !query || row.dataset.search.includes(query);
                row.classList.toggle("hidden", !match);
                if (match) visible += 1;
            });

            if (emptyRow) emptyRow.classList.toggle("hidden", visible !== 0);
        });
    }
})();
