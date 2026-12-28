"use strict";
const record = document.querySelector("#record");
const button = selector => record.querySelector(selector).click();
function check(condition, message) {
    if (!condition) throw new Error(message);
}
$("#record, #empty").rainbowJSON();
check(record.innerText.includes("Release < 3 & update"), "Provider text changed");
const plain = record.querySelector("pre");
check(!plain.offsetHeight, "Plain JSON should start hidden");
button("button");
check(plain.offsetHeight && JSON.parse(plain.innerText).versions[0].version === "2.2", "Show plain JSON failed");
button("button");
check(!plain.offsetHeight, "Hide plain JSON failed");
button(".rainbowToggle");
check(!record.innerText.includes("Training"), "Collapse failed");
button(".rainbowToggle");
check(record.innerText.includes("Training"), "Expand failed");
check(document.querySelector("#empty .rainbowEmpty"), "Empty object missing");
document.querySelector("#result").textContent = "PASS";
