// Dev-only: mounts the popup with a mock client. Query: ?state=noapp|unpaired|pairing|locked|ready|ready-empty|search|item&theme=light|dark
import { mount } from "svelte";
import { ClientError, setClientForTests, type PopupApi } from "../src/client.ts";
import type { ItemInfo, ListItem, MatchItem, UiState } from "../src/types.ts";
import App from "../src/popup.svelte";

const q = new URLSearchParams(location.search);
const mode = q.get("state") ?? "ready";
const theme = q.get("theme");
if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;

const phaseOf: Record<string, UiState["phase"]> = {
  noapp: "noapp", unpaired: "unpaired", pairing: "pairing", locked: "locked",
};
const state: UiState = { phase: phaseOf[mode] ?? "ready", browserName: "Yab" };
if (mode === "pairing") state.sas = "123 456";
if (mode === "unpaired" && q.get("error")) state.pairError = q.get("error")!;

const matches: MatchItem[] = [
  { id: "1", title: "GitHub", username: "majd@example.com", has_totp: true },
  { id: "2", title: "GitHub (work, a very long title that must truncate nicely)", username: "majd.bnat.with.a.really.long.address@subdomain.example-company.com", has_totp: false },
  { id: "3", title: "Octokit sandbox", username: "octo", has_totp: true },
];
const all: ListItem[] = [
  { id: "1", title: "GitHub" }, { id: "g2", title: "Google" }, { id: "g3", title: "GitLab" },
  { id: "g4", title: "Good Reads and a rather long title for truncation checks" }, { id: "g5", title: "Gusto" },
];
const info: ItemInfo = {
  id: "g2", title: "Google", username: "majd@gmail.com",
  urls: ["https://accounts.google.com/signin", "https://mail.google.com"], has_totp: true,
};
const empty = mode === "ready-empty";
const insecure = q.get("http") === "1";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let n = 0;
const popup: PopupApi = {
  getState: async () => state,
  pair: async () => state,
  launchApp: async () => state,
  unlock: async () => ({}),
  list: async (query) => ({
    items: all.filter((i) => i.title.toLowerCase().includes((query ?? "").toLowerCase())),
    next: undefined,
  }),
  item: async (id) => ({ ...info, id }),
  copy: async () => ({}),
  totp: async () => {
    const remaining = 30 - (Math.floor(Date.now() / 1000) % 30);
    return { code: "482913", period: 30, remaining: q.get("low") ? 4 : remaining };
  },
  generate: async () => ({ password: ["k7#Qm2-vX9!rLp4$Wd8e", "T5&nb3Hs_zU6*cYf1J@a"][n++ % 2]! }),
  matchesForActiveTab: async () => ({
    origin: insecure ? "http://router.local" : "https://github.com",
    secure: !insecure,
    items: empty ? [] : matches,
  }),
  fillActiveTab: async (id, force) => {
    await sleep(50);
    if (id === "nope") throw new ClientError("no_page");
    void force;
    return {};
  },
};
setClientForTests({ popup, onState: () => () => {} });

mount(App, { target: document.getElementById("stage")! });

// Drive the extra states the URL asks for.
async function drive() {
  await sleep(150);
  const input = document.querySelector<HTMLInputElement>(".search input");
  if (mode === "search" && input) {
    input.value = q.get("q") ?? "g";
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }
  if (mode === "item") {
    input!.value = "google";
    input!.dispatchEvent(new Event("input", { bubbles: true }));
    await sleep(400);
    document.querySelector<HTMLButtonElement>(".row-main")?.click();
  }
  if (q.get("gen") === "1") {
    await sleep(500);
    document.querySelector<HTMLButtonElement>(".foot .ghost")?.click();
  }
}
void drive();
