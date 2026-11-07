/* DeceptiScan — PSGC address cascading selects */

(function () {
    "use strict";

    const form = document.querySelector("[data-psgc-form]");
    if (!form) return;

    const regionSelect = form.querySelector("[data-psgc-region]");
    const provinceSelect = form.querySelector("[data-psgc-province]");
    const citySelect = form.querySelector("[data-psgc-city]");
    const barangaySelect = form.querySelector("[data-psgc-barangay]");

    const regionName = document.getElementById("region-name");
    const provinceName = document.getElementById("province-name");
    const cityName = document.getElementById("city-name");
    const barangayName = document.getElementById("barangay-name");
    const status = document.getElementById("psgc-status");

    if (
        !regionSelect ||
        !provinceSelect ||
        !citySelect ||
        !barangaySelect ||
        !regionName ||
        !provinceName ||
        !cityName ||
        !barangayName
    ) {
        return;
    }

    const urls = {
        regions: form.dataset.regionsUrl,
        provinces: form.dataset.provincesUrl,
        cities: form.dataset.citiesUrl,
        barangays: form.dataset.barangaysUrl,
    };

    const preserveAddress = form.dataset.preserveAddress === "true";

    let provinceRequest = 0;
    let cityRequest = 0;
    let barangayRequest = 0;

    function setStatus(message) {
        if (!status) return;
        status.textContent = message || "";
        status.classList.toggle("hidden", !message);
    }

    async function getJson(url) {
        const response = await fetch(url, {
            headers: { Accept: "application/json" },
        });

        let payload = null;
        try {
            payload = await response.json();
        } catch (error) {
            payload = null;
        }

        if (!response.ok) {
            throw new Error(
                (payload && payload.error) || "Unable to load address data."
            );
        }

        return Array.isArray(payload) ? payload : [];
    }

    function addPlaceholder(select, label) {
        const option = document.createElement("option");
        option.value = "";
        option.textContent = label;
        option.dataset.placeholder = "true";
        select.appendChild(option);
    }

    function addOption(select, value, label, kind) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = label;
        option.dataset.name = label;
        if (kind) option.dataset.kind = kind;
        select.appendChild(option);
    }

    function fillSelect(select, items, placeholder, selectedValue) {
        select.innerHTML = "";
        addPlaceholder(select, placeholder);

        items.forEach((item) =>
            addOption(select, item.code, item.name, item.kind)
        );

        if (
            selectedValue &&
            Array.from(select.options).some(
                (option) => option.value === selectedValue
            )
        ) {
            select.value = selectedValue;
        } else {
            select.value = "";
        }
    }

    function selectedName(select) {
        const option = select.options[select.selectedIndex];
        if (!option || option.dataset.placeholder) return "";
        return option.dataset.name || option.textContent || "";
    }

    function syncHidden(select, hidden) {
        hidden.value = selectedName(select);
    }

    function resetSelect(select, placeholder, hidden, disabled) {
        select.innerHTML = "";
        addPlaceholder(select, placeholder);
        select.disabled = Boolean(disabled);
        hidden.value = "";
    }

    function resetSelectVisual(select, placeholder, disabled) {
        select.innerHTML = "";
        addPlaceholder(select, placeholder);
        select.disabled = Boolean(disabled);
    }

    async function loadRegions(selectedRegion) {
        regionSelect.disabled = true;
        setStatus("");

        try {
            const regions = await getJson(urls.regions);
            fillSelect(regionSelect, regions, "Select region", selectedRegion);
            if (selectedRegion) {
                syncHidden(regionSelect, regionName);
            }
        } catch (error) {
            setStatus(error.message);
            if (preserveAddress) {
                resetSelectVisual(regionSelect, "Unable to load regions", false);
            } else {
                resetSelect(
                    regionSelect,
                    "Unable to load regions",
                    regionName,
                    false
                );
            }
        } finally {
            regionSelect.disabled = false;
        }
    }

    async function loadProvinces(
        regionCode,
        selectedProvince,
        selectedCity,
        selectedBarangay
    ) {
        const request = ++provinceRequest;
        setStatus("");

        try {
            const provinces = await getJson(
                `${urls.provinces}?region=${encodeURIComponent(regionCode)}`
            );
            if (request !== provinceRequest) return;

            if (provinces.length === 0) {
                // The NCR has no provinces. Use the conventional label and
                // fetch its cities directly from the region.
                provinceSelect.innerHTML = "";
                addOption(provinceSelect, "", "Metro Manila");
                provinceSelect.disabled = true;
                provinceName.value = "Metro Manila";

                await loadCities({
                    regionCode,
                    provinceCode: null,
                    selectedCity,
                    selectedBarangay,
                });
                return;
            }

            provinceSelect.disabled = false;
            fillSelect(
                provinceSelect,
                provinces,
                "Select province",
                selectedProvince
            );
            syncHidden(provinceSelect, provinceName);

            const selectedOption =
                provinceSelect.options[provinceSelect.selectedIndex];
            const selectedKind = selectedOption
                ? selectedOption.dataset.kind
                : "";

            if (provinceSelect.value && selectedKind === "city") {
                // An independent city is its own province-level area.
                const independentCity = {
                    code: provinceSelect.value,
                    name: selectedName(provinceSelect),
                };
                fillSelect(
                    citySelect,
                    [independentCity],
                    "Select city or municipality",
                    independentCity.code
                );
                syncHidden(citySelect, cityName);
                await loadBarangays(
                    independentCity.code,
                    selectedBarangay
                );
            } else if (provinceSelect.value) {
                await loadCities({
                    regionCode,
                    provinceCode: provinceSelect.value,
                    selectedCity,
                    selectedBarangay,
                });
            } else {
                resetSelect(
                    citySelect,
                    "Select a province first",
                    cityName,
                    false
                );
                resetSelect(
                    barangaySelect,
                    "Select a city or municipality first",
                    barangayName,
                    false
                );
            }
        } catch (error) {
            if (request !== provinceRequest) return;
            setStatus(error.message);
            resetSelect(
                provinceSelect,
                "Unable to load provinces",
                provinceName,
                false
            );
            resetSelect(
                citySelect,
                "Select a province first",
                cityName,
                false
            );
            resetSelect(
                barangaySelect,
                "Select a city or municipality first",
                barangayName,
                false
            );
        }
    }

    async function loadCities({
        regionCode,
        provinceCode,
        selectedCity,
        selectedBarangay,
    }) {
        const request = ++cityRequest;
        setStatus("");

        let url = `${urls.cities}?region=${encodeURIComponent(regionCode)}`;
        if (provinceCode) {
            url += `&province=${encodeURIComponent(provinceCode)}`;
        }

        try {
            const cities = await getJson(url);
            if (request !== cityRequest) return;

            fillSelect(
                citySelect,
                cities,
                "Select city or municipality",
                selectedCity
            );
            syncHidden(citySelect, cityName);

            if (citySelect.value) {
                await loadBarangays(citySelect.value, selectedBarangay);
            } else {
                resetSelect(
                    barangaySelect,
                    "Select a city or municipality first",
                    barangayName,
                    false
                );
            }
        } catch (error) {
            if (request !== cityRequest) return;
            setStatus(error.message);
            resetSelect(
                citySelect,
                "Unable to load cities",
                cityName,
                false
            );
            resetSelect(
                barangaySelect,
                "Select a city or municipality first",
                barangayName,
                false
            );
        }
    }

    async function loadBarangays(cityCode, selectedBarangay) {
        const request = ++barangayRequest;
        setStatus("");

        try {
            const barangays = await getJson(
                `${urls.barangays}?city=${encodeURIComponent(cityCode)}`
            );
            if (request !== barangayRequest) return;

            fillSelect(
                barangaySelect,
                barangays,
                "Select barangay",
                selectedBarangay
            );
            syncHidden(barangaySelect, barangayName);
        } catch (error) {
            if (request !== barangayRequest) return;
            setStatus(error.message);
            resetSelect(
                barangaySelect,
                "Unable to load barangays",
                barangayName,
                false
            );
        }
    }

    regionSelect.addEventListener("change", () => {
        syncHidden(regionSelect, regionName);
        ++provinceRequest;
        ++cityRequest;
        ++barangayRequest;

        resetSelect(provinceSelect, "Loading provinces…", provinceName, true);
        resetSelect(
            citySelect,
            "Select a province first",
            cityName,
            false
        );
        resetSelect(
            barangaySelect,
            "Select a city or municipality first",
            barangayName,
            false
        );

        if (!regionSelect.value) {
            resetSelect(
                provinceSelect,
                "Select a region first",
                provinceName,
                false
            );
            return;
        }

        loadProvinces(regionSelect.value, "", "", "");
    });

    provinceSelect.addEventListener("change", () => {
        syncHidden(provinceSelect, provinceName);
        ++cityRequest;
        ++barangayRequest;

        resetSelect(
            barangaySelect,
            "Select a city or municipality first",
            barangayName,
            false
        );

        if (!provinceSelect.value) {
            resetSelect(
                citySelect,
                "Select a province first",
                cityName,
                false
            );
            return;
        }

        const selectedOption =
            provinceSelect.options[provinceSelect.selectedIndex];
        if (selectedOption && selectedOption.dataset.kind === "city") {
            const independentCity = {
                code: provinceSelect.value,
                name: selectedName(provinceSelect),
            };
            fillSelect(
                citySelect,
                [independentCity],
                "Select city or municipality",
                independentCity.code
            );
            syncHidden(citySelect, cityName);
            loadBarangays(independentCity.code, "");
            return;
        }

        loadCities({
            regionCode: regionSelect.value,
            provinceCode: provinceSelect.value,
            selectedCity: "",
            selectedBarangay: "",
        });
    });

    citySelect.addEventListener("change", () => {
        syncHidden(citySelect, cityName);
        ++barangayRequest;

        if (!citySelect.value) {
            resetSelect(
                barangaySelect,
                "Select a city or municipality first",
                barangayName,
                false
            );
            return;
        }

        loadBarangays(citySelect.value, "");
    });

    barangaySelect.addEventListener("change", () => {
        syncHidden(barangaySelect, barangayName);
    });

    form.addEventListener("submit", () => {
        if (regionSelect.value) syncHidden(regionSelect, regionName);
        if (provinceSelect.value) syncHidden(provinceSelect, provinceName);
        if (citySelect.value) syncHidden(citySelect, cityName);
        if (barangaySelect.value) syncHidden(barangaySelect, barangayName);
    });

    async function init() {
        const selectedRegion = regionSelect.dataset.selected || "";
        const selectedProvince = provinceSelect.dataset.selected || "";
        const selectedCity = citySelect.dataset.selected || "";
        const selectedBarangay = barangaySelect.dataset.selected || "";

        await loadRegions(selectedRegion);

        if (!regionSelect.value) {
            if (preserveAddress) {
                resetSelectVisual(
                    provinceSelect,
                    "Select a region to change the address",
                    false
                );
                resetSelectVisual(
                    citySelect,
                    "Select a province first",
                    false
                );
                resetSelectVisual(
                    barangaySelect,
                    "Select a city or municipality first",
                    false
                );
            } else {
                resetSelect(
                    provinceSelect,
                    "Select a region first",
                    provinceName,
                    false
                );
                resetSelect(
                    citySelect,
                    "Select a province first",
                    cityName,
                    false
                );
                resetSelect(
                    barangaySelect,
                    "Select a city or municipality first",
                    barangayName,
                    false
                );
            }
            return;
        }

        await loadProvinces(
            regionSelect.value,
            selectedProvince,
            selectedCity,
            selectedBarangay
        );
    }

    init();
})();
