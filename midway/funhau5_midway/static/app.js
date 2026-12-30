// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 jdmoore0883
//
// The Midway's only script of its own: sends the session's CSRF token with
// every htmx request, and opens and closes the prompts' popup. (No inline
// scripts: the Content Security Policy allows only files from the Midway
// itself.) Also gives a guest name's field a clear message when it is refused.

document.addEventListener("htmx:configRequest", (event) => {
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (meta) {
    event.detail.headers["X-CSRF-Token"] = meta.content;
  }
});

// Prompts (parts/prompt.html): a button with data-prompt copies the template
// beside it into the page's one popup, the dialog #prompt, and opens it.
// Cancel (data-prompt-close), Escape or a click on the backdrop closes it.
document.addEventListener("click", (event) => {
  const dialog = document.getElementById("prompt");
  if (!dialog) {
    return;
  }
  const opener = event.target.closest("[data-prompt]");
  if (opener) {
    const template = opener.parentElement.querySelector(":scope > template");
    if (template) {
      dialog.replaceChildren(template.content.cloneNode(true));
      if (window.htmx) { // a copied popup may refresh itself (the catalogue's)
        window.htmx.process(dialog);
      }
      if (!dialog.open) { // a prompt opened from the popup takes its place
        dialog.showModal();
      }
    }
  } else if (event.target.closest("[data-prompt-close]") || event.target === dialog) {
    dialog.close();
  }
});

document.addEventListener("close", (event) => {
  if (event.target.id === "prompt") {
    event.target.replaceChildren();
  }
}, true);

// Guest names (data-name-rule): lower case only. When the browser refuses one,
// say exactly why, capital letters first; typing again clears the message.
document.addEventListener("invalid", (event) => {
  const field = event.target;
  if (!field.matches || !field.matches("input[data-name-rule]")) {
    return;
  }
  const value = field.value.trim();
  let message = "";
  if (value === "") {
    message = "Give it a name: lower case a-z, 0-9 and -, starting with a letter.";
  } else if (/[A-Z]/.test(value)) {
    message = "No capital letters: the name must be all lower case, e.g. \u201c"
      + value.toLowerCase() + "\u201d.";
  } else if (!/^[a-z]/.test(value)) {
    message = "The name must start with a letter (a-z).";
  } else {
    message = "Only lower case letters a-z, digits 0-9 and - are allowed, up to 63.";
  }
  field.setCustomValidity(message);
}, true);

document.addEventListener("input", (event) => {
  if (event.target.matches && event.target.matches("input[data-name-rule]")) {
    event.target.setCustomValidity("");
  }
});
