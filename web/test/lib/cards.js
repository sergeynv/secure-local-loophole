// @ts-check
// Reading the page's cards in the DOM tier (docs/DESIGN.md 8): a card's title and line, its rows, and a row's labelled
// values. New in SLL.

/** An element's text, spaces folded. @param {any} e */
export const text = (e) => (e ? (e.textContent || "").replace(/\s+/g, " ").trim() : null);

/** A row's or a head's labelled values: "Address" → "10.20.30.15". @param {any} e @returns {Record<string, string | null>} */
export const fields = (e) => Object.fromEntries([...e.querySelectorAll(".field")]
  .filter((f) => f.querySelector(".field-value")).map((f) => [text(f.querySelector(".field-label")), text(f.querySelector(".field-value"))]));

/** A labelled value's element, by its label. @param {any} e @param {string} label */
export const valueOf = (e, label) => [...e.querySelectorAll(".field")].find((f) => text(f.querySelector(".field-label")) === label).querySelector(".field-value");

/** A card's head: its title, its line, its colour, its badge. @param {any} card */
export const head = (card) => ({ title: text(card.querySelector(".card-title")), line: text(card.querySelector(".card-line")),
  good: card.classList.contains("good"), badge: card.querySelector(".badge").classList.contains("idle") ? "grey" : "green" });

/** A row's name and its labelled values. @param {any} row */
export const row = (row) => ({ name: text(row.querySelector(".row-title")), ...fields(row) });

/** A switch, or a tick-box, flipped as a click does. @param {any} p @param {string} key */
export function flip(p, key) {
  const box = p.page.store.controls.get(key);
  box.checked = !box.checked;
  box.dispatchEvent(new p.window.Event("change", { bubbles: true }));
  return box;
}

/** A form's text field given a value and the form submitted, as Enter or its Save does. @param {any} p @param {string} dialog
 * @param {string} value */
export function save(p, dialog, value) {
  const form = p.$(dialog).querySelector("form.edit-form");
  form.querySelector("input").value = value;
  form.dispatchEvent(new p.window.Event("submit", { bubbles: true, cancelable: true }));
}
