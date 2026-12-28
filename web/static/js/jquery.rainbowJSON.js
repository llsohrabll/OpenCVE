// CVE feed viewer. Keep provider strings as text and all event handlers external.
(function ($) {
    "use strict";

    function element(tag, classes, text) {
        const node = document.createElement(tag);
        node.className = classes;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function toggle(target, expanded, label, compact) {
        const button = element("button", compact ? "btn btn-link btn-xs rainbowToggle" : "btn btn-link btn-xs");
        button.type = "button";
        function update() {
            target.style.display = expanded ? "block" : "none";
            button.setAttribute("aria-expanded", String(expanded));
            const action = expanded ? "Hide " : "Show ";
            button.textContent = compact ? (expanded ? "−" : "+") : action + label;
            button.setAttribute("aria-label", action + label);
        }
        button.addEventListener("click", function () {
            expanded = !expanded;
            update();
        });
        update();
        return button;
    }

    function render(parent, value, options, depth, label) {
        if (value === null || typeof value !== "object") {
            const type = value === null ? "null" : typeof value;
            parent.append(element("span", "rainbowValue " + type, String(value)), " ",
                element("span", "rainbowType", "(" + type + ")"));
            return;
        }
        const array = Array.isArray(value);
        const keys = Object.keys(value);
        parent.append(array ? "[" : "{");
        if (!keys.length) {
            parent.append(element("span", "rainbowEmpty", " *empty* "));
        } else if (depth >= (options.maxDepth || 100)) {
            parent.append(element("span", "rainbowEmpty", " See plain JSON for deeper levels "));
        } else {
            const body = element("span", "rainbowArray");
            if (depth) parent.append(toggle(body, true, label, true));
            parent.append(body);
            for (const [index, key] of keys.entries()) {
                if (options.maxElements > 0 && index >= options.maxElements) {
                    body.append(element("div", "rainbowEmpty", "Maximum elements reached"));
                    break;
                }
                const row = element("div", "", key + " : ");
                render(row, value[key], options, depth + 1, key);
                body.append(row);
            }
        }
        parent.append(array ? "]" : "}");
    }

    $.fn.rainbowJSON = function (options = {}) {
        return this.each(function () {
            if ($.data(this, "plugin_rainbowJSON")) return;
            const source = options.json == null ? this.textContent.trim() : options.json;
            const text = typeof source === "string" ? source : JSON.stringify(source);
            const block = element("div", "rainbowJSON");
            const plain = element("pre", "plainJSON", text);
            const formatted = element("div", "formattedJSON");
            if (options.bgColor) formatted.style.backgroundColor = options.bgColor;
            block.append(toggle(plain, false, "plain JSON", false), plain, formatted);
            try {
                render(formatted, JSON.parse(text), options, 0, "");
            } catch (error) {
                formatted.textContent = "Cannot display this record as JSON. Open plain JSON to inspect the source.";
            }
            this.replaceChildren(block);
            $.data(this, "plugin_rainbowJSON", true);
        });
    };
})(jQuery);
