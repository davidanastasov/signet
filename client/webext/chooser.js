// Names come from websites: they are only ever set as text.
const api = globalThis.browser ?? globalThis.chrome;
const port = api.runtime.connect({ name: `chooser:${location.hash.slice(1)}` });

// "Ada Lovelace" -> "AL", "ada@example.com" -> "A", "" -> "?".
function initials(name) {
  const words = name.split("@")[0].split(/[\s._-]+/).filter(Boolean);
  if (words.length === 0) return "?";
  const first = (w) => Array.from(w)[0].toUpperCase();
  return words.length === 1 ? first(words[0]) : first(words[0]) + first(words.at(-1));
}

function element(tag, className, text) {
  const e = document.createElement(tag);
  e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

const $ = (id) => document.getElementById(id);
let selected; // index of the account being checked

port.onDisconnect.addListener(() => window.close()); // the request is over
document.documentElement.classList.add("loading"); // until the accounts are here
// In the button's panel there is no other method to go to: closing it leaves the offer.
if (location.hash.startsWith("#panel-")) {
  document.documentElement.classList.add("panel");
  $("choose").textContent = "Choose a passkey";
  $("cancel").hidden = true;
}

// The answer: an account and a method. Only a face check keeps the window open.
function answer(choice, method) {
  port.postMessage({ choice, method });
  if (method === "pin") window.close();
}

// The camera is on for one account: only that one stays on the screen.
function showChecking(choice) {
  selected = choice;
  document.title = "Sign in – Signet";
  $("choose").textContent = "Sign in";
  $("purpose").textContent = "to";
  const cards = document.querySelectorAll(".card");
  cards.forEach((card, i) => {
    card.disabled = true;
    card.parentElement.hidden = i !== choice;
  });
  $("back").hidden = cards.length < 2;
  $("checking").hidden = false;
  $("status").textContent = "Look at the camera"; // set now, so that screen readers announce it
}

// Back from the face check, which this stops, to all the accounts.
function showAccounts() {
  port.postMessage({ back: true });
  document.title = "Choose an account – Signet";
  $("choose").textContent = "Choose an account";
  $("purpose").textContent = "to sign in to";
  $("back").hidden = $("checking").hidden = true;
  const cards = document.querySelectorAll(".card");
  for (const card of cards) card.disabled = card.parentElement.hidden = false;
  cards[selected].focus();
}

function card(title, subtitle, avatar) {
  const button = element("button", "card");
  button.type = "button";
  if (avatar) button.append(element("span", "avatar", avatar));
  const text = element("span", "text");
  text.append(element("span", "name", title));
  if (subtitle) text.append(element("span", "user", subtitle));
  button.append(text);
  const item = document.createElement("li");
  item.append(button);
  $("accounts").append(item);
  return button;
}

// A new passkey: how may it be used? Fixed from then on.
function askKind({ userName, displayName }) {
  document.title = "Create a passkey – Signet";
  $("choose").textContent = "How do you want to sign in?";
  $("purpose").textContent = `with the new passkey of ${displayName || userName || "this account"} for`;
  for (const [title, subtitle, method, icon] of [
    ["PIN or face", "Quicker: look at the camera to sign in", "biometric", "kind-face"],
    ["PIN only", "Safer: every sign-in needs your PIN", "pin", "kind-pin"],
  ]) {
    const button = card(title, subtitle);
    button.prepend($(icon).content.cloneNode(true));
    button.addEventListener("click", () => {
      port.postMessage({ choice: 0, method });
      window.close();
    });
  }
}

function askAccount(accounts) {
  accounts.forEach(({ userName, displayName, biometric }, i) => {
    const name = displayName || userName || "(no name)";
    const button = card(name, userName !== name ? userName : "", initials(displayName || userName));
    if (biometric) button.append($("face-icon").content.cloneNode(true));
    button.addEventListener("click", () => {
      answer(i, biometric ? "biometric" : "pin");
      if (biometric) showChecking(i);
    });
  });
}

// The face passed: the site has its answer, and background.js closes this window in a moment.
function showVerified() {
  $("checking").classList.add("verified");
  $("status").textContent = "Verified";
  $("use-pin").disabled = true;
  $("back").hidden = true;
}

port.onMessage.addListener(({ rpId, rpName, site, accounts, create, checking, verified }) => {
  if (verified) return showVerified();
  document.documentElement.classList.remove("loading");
  $("rp-name").textContent = rpName || rpId;
  // The RP ID is what the browser checked; the name is only what the site says.
  $("rp-id").textContent = rpName ? `(${rpId})` : "";
  $("requester").hidden = !site;
  $("requester").textContent = `Requested by ${site}`;
  if (create) return askKind(accounts[0]);
  askAccount(accounts);
  if (checking) showChecking(0);
});

$("back").addEventListener("click", showAccounts);
$("use-pin").addEventListener("click", () => answer(selected, "pin"));

const cancel = () => window.close(); // the closed port is the answer
$("cancel").addEventListener("click", cancel);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") cancel();
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  const cards = [...document.querySelectorAll(".card")];
  const step = event.key === "ArrowDown" ? 1 : -1;
  const at = cards.indexOf(document.activeElement);
  // Nothing is focused at first: down starts at the first card, up at the last.
  const next = at < 0 ? cards.at(step > 0 ? 0 : -1) : cards.at((at + step) % cards.length);
  next?.focus();
  event.preventDefault();
});
