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

port.onDisconnect.addListener(() => window.close()); // the request is over
document.documentElement.classList.add("loading"); // until the accounts are here
// In the button's panel there is no other method to go to: closing it leaves the offer.
if (location.hash.startsWith("#panel-")) {
  document.documentElement.classList.add("panel");
  document.getElementById("choose").textContent = "Choose a passkey";
  document.getElementById("cancel").hidden = true;
}

port.onMessage.addListener(({ rpId, rpName, site, accounts }) => {
  document.documentElement.classList.remove("loading");
  document.getElementById("rp-name").textContent = rpName || rpId;
  // The RP ID is what the browser checked; the name is only what the site says.
  document.getElementById("rp-id").textContent = rpName ? `(${rpId})` : "";
  const requester = document.getElementById("requester");
  requester.hidden = !site;
  requester.textContent = `Requested by ${site}`;

  const list = document.getElementById("accounts");
  accounts.forEach(({ userName, displayName }, i) => {
    const name = displayName || userName || "(no name)";
    const card = element("button", "card");
    card.type = "button";
    card.append(element("span", "avatar", initials(displayName || userName)));
    const text = element("span", "text");
    text.append(element("span", "name", name));
    if (userName && userName !== name) text.append(element("span", "user", userName));
    card.append(text);
    card.addEventListener("click", () => {
      port.postMessage({ choice: i });
      window.close();
    });
    const item = document.createElement("li");
    item.append(card);
    list.append(item);
  });
});

const cancel = () => window.close(); // the closed port is the answer
document.getElementById("cancel").addEventListener("click", cancel);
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
