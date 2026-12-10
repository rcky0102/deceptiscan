/* DeceptiScan — auth page interactions */

(function () {
    "use strict";

    document.querySelectorAll("[data-toggle-password]").forEach((button) => {
        const input = document.getElementById(button.dataset.togglePassword);
        if (!input) return;

        button.addEventListener("click", () => {
            const show = input.type === "password";
            input.type = show ? "text" : "password";
            button.setAttribute("aria-pressed", String(show));
            button.setAttribute("aria-label", show ? "Hide password" : "Show password");
        });
    });

    document.querySelectorAll("form[data-cooldown]").forEach((form) => {
        const submit = form.querySelector('button[type="submit"]');
        const label = form.querySelector("[data-login-label]");
        const defaultLabel = label ? label.dataset.defaultLabel || "Login" : "Login";
        let remaining = Number.parseInt(form.dataset.cooldown, 10);
        let coolingDown = true;

        if (!Number.isFinite(remaining) || remaining <= 0) return;
        if (submit) submit.disabled = true;

        form.addEventListener("submit", (event) => {
            if (coolingDown) event.preventDefault();
        });

        const render = () => {
            if (remaining <= 0) {
                coolingDown = false;
                form.removeAttribute("data-cooldown");
                if (submit) {
                    submit.disabled = false;
                    submit.removeAttribute("title");
                }
                if (label) label.textContent = defaultLabel;
                return;
            }

            if (label) label.textContent = `Try again in ${remaining}s`;
            if (submit) submit.title = `Try again in ${remaining} second${remaining === 1 ? "" : "s"}`;

            remaining -= 1;
            window.setTimeout(render, 1000);
        };

        render();
    });

    const ndaModal = document.getElementById("nda-modal");
    const ndaOpen = document.querySelector("[data-nda-open]");
    const ndaCloseButtons = document.querySelectorAll("[data-nda-close]");
    if (ndaModal && ndaOpen) {
        const openNda = () => {
            ndaModal.classList.remove("hidden");
            ndaModal.classList.add("flex");
            ndaModal.setAttribute("aria-hidden", "false");
            document.body.style.overflow = "hidden";
        };
        const closeNda = () => {
            ndaModal.classList.add("hidden");
            ndaModal.classList.remove("flex");
            ndaModal.setAttribute("aria-hidden", "true");
            document.body.style.overflow = "";
        };

        ndaOpen.addEventListener("click", openNda);
        ndaCloseButtons.forEach((button) => button.addEventListener("click", closeNda));
        document.addEventListener("keydown", (event) => {
            if (event.key === "Escape" && !ndaModal.classList.contains("hidden")) {
                closeNda();
            }
        });
    }
})();
