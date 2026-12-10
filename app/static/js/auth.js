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

    const stepForm = document.querySelector("[data-register-stepper]");
    if (stepForm) {
        const panels = Array.from(stepForm.querySelectorAll("[data-step-panel]"));
        const indicators = Array.from(document.querySelectorAll("[data-step-indicator]"));
        const nextBtn = document.getElementById("register-next");
        const prevBtn = document.getElementById("register-prev");
        const submitBtn = document.getElementById("register-submit");
        const currentEl = document.getElementById("register-step-current");
        const total = panels.length;
        let current = 1;

        const panelFor = (step) => panels.find((p) => Number(p.dataset.stepPanel) === step);

        const setStyles = () => {
            panels.forEach((panel) => {
                const step = Number(panel.dataset.stepPanel);
                panel.classList.toggle("hidden", step !== current);
            });
            indicators.forEach((btn) => {
                const step = Number(btn.dataset.stepIndicator);
                const dot = btn.querySelector("[data-step-dot]");
                const label = btn.querySelector("[data-step-label]");
                const active = step === current;
                const done = step < current;
                btn.classList.toggle("opacity-60", !active && !done);
                btn.disabled = false;
                btn.tabIndex = 0;
                btn.setAttribute("aria-current", active ? "step" : "false");
                if (dot) {
                    dot.className = "grid h-9 w-9 place-items-center rounded-full border font-display text-[0.78rem] font-bold transition-colors " + (done
                        ? "border-low/30 bg-low/15 text-[#9CF4D2] group-hover:border-low/45"
                        : active
                            ? "border-cyan/30 bg-azure/20 text-[#DFF6FF]"
                            : "border-cyan/15 bg-white/[0.02] text-[#7F97B5] group-hover:border-cyan/35 group-hover:text-[#DFF6FF]");
                    dot.textContent = done ? "?" : String(step);
                }
                if (label) {
                    label.className = "block text-[0.8rem] font-medium " + ((active || done) ? "text-[#D7E8FA]" : "text-[#8FA9C6]");
                }
            });
            document.querySelectorAll("[data-step-line]").forEach((line) => {
                const step = Number(line.dataset.stepLine);
                line.style.width = current > step ? "100%" : "0%";
            });
            if (currentEl) currentEl.textContent = String(current);
            if (prevBtn) {
                const showPrev = current !== 1;
                prevBtn.classList.toggle("hidden", !showPrev);
                prevBtn.classList.toggle("inline-flex", showPrev);
            }
            if (nextBtn) {
                const showNext = current !== total;
                nextBtn.classList.toggle("hidden", !showNext);
                nextBtn.classList.toggle("inline-flex", showNext);
            }
            if (submitBtn) {
                const showSubmit = current === total;
                submitBtn.classList.toggle("hidden", !showSubmit);
                submitBtn.classList.toggle("inline-flex", showSubmit);
            }
        };

        const validateCurrent = () => {
            const panel = panelFor(current);
            if (!panel) return true;
            const fields = Array.from(panel.querySelectorAll("input, select, textarea"));
            for (const field of fields) {
                if (!field.checkValidity()) {
                    field.reportValidity();
                    return false;
                }
            }
            return true;
        };

        const goTo = (step) => {
            current = Math.min(Math.max(step, 1), total);
            setStyles();
            const top = stepForm.getBoundingClientRect().top + window.scrollY - 100;
            window.scrollTo({ top: Math.max(top, 0), behavior: "smooth" });
        };

        if (nextBtn) nextBtn.addEventListener("click", () => { if (validateCurrent()) goTo(current + 1); });
        if (prevBtn) prevBtn.addEventListener("click", () => goTo(current - 1));
        indicators.forEach((btn) => {
            btn.addEventListener("click", () => {
                const target = Number(btn.dataset.stepIndicator);
                if (!Number.isFinite(target) || target === current) return;
                goTo(target);
            });
        });

        stepForm.addEventListener("submit", (event) => {
            if (current !== total) {
                event.preventDefault();
                if (validateCurrent()) goTo(current + 1);
                return;
            }
            if (!validateCurrent()) event.preventDefault();
        });

        const invalid = stepForm.querySelector(":invalid");
        if (invalid) {
            const panel = invalid.closest("[data-step-panel]");
            if (panel) current = Number(panel.dataset.stepPanel) || 1;
        }
        // If server returned an error, stay on the step that has values/issues; default to 1.
        setStyles();
    }
})();
