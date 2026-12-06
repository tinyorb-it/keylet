// The kinds of item, the sidebar's scopes and the collection icon and colour sets (ADR 0011): pure
// helpers, no DOM, so `node --test` covers them (kinds.test.ts). The Mac's twins are KindIcon.swift
// and Collections.swift.
import type { CollectionInfo, Counts, ItemKind, ItemSummary } from "./api.ts";

export interface KindInfo {
  kind: ItemKind;
  /** "Secure Note": the name of one item, in the "+" menu and the editor's title. */
  label: string;
  /** "Secure Notes": the name of the list. */
  plural: string;
  /** An Icon.svelte name. */
  icon: string;
  /** Shown in an empty list: what the kind is for. */
  about: string;
}

export const KINDS: readonly KindInfo[] = [
  { kind: "login", label: "Login", plural: "Logins", icon: "key", about: "Sites and apps you sign in to." },
  { kind: "note", label: "Secure Note", plural: "Secure Notes", icon: "note", about: "Text you want kept private: a Wi-Fi code, a recovery phrase, a licence key." },
  { kind: "card", label: "Card", plural: "Cards", icon: "card", about: "Payment cards, with the number and the security code kept hidden." },
  { kind: "identity", label: "Identity", plural: "Identities", icon: "identity", about: "Names, addresses and ID numbers you fill in forms with." },
  { kind: "sshKey", label: "SSH Key", plural: "SSH Keys", icon: "terminal", about: "Keys for signing in to servers. The private key never shows on screen." },
];

export function kindInfo(kind: ItemKind): KindInfo {
  return KINDS.find((k) => k.kind === kind) ?? KINDS[0]!;
}

// ---------------------------------------------------------------- scopes
/** What the list shows: every item, one kind, the logins with a code, one collection, or the Trash. */
export type Scope = "all" | ItemKind | "codes" | "trash" | `c:${string}`;

export const scopeOfCollection = (id: string): Scope => `c:${id}`;
export const isCollectionScope = (s: Scope): s is `c:${string}` => s.startsWith("c:");
export const collectionOf = (s: Scope): string | null => (isCollectionScope(s) ? s.slice(2) : null);
export const isKindScope = (s: Scope): s is ItemKind => KINDS.some((k) => k.kind === s);

/** The rows above the Collections section, in order. */
export const SCOPE_ROWS: readonly { id: Scope; label: string; icon: string }[] = [
  { id: "all", label: "All Items", icon: "layers" },
  ...KINDS.map((k) => ({ id: k.kind as Scope, label: k.plural, icon: k.icon })),
  { id: "codes", label: "Codes", icon: "clock" },
];

/** The `list` / `search` arguments of a scope. Codes and the Trash are not lists of the core's kinds. */
export function listArgs(s: Scope): { trashed: boolean; kind?: ItemKind; collection?: string } {
  if (s === "trash") return { trashed: true };
  const c = collectionOf(s);
  if (c) return { trashed: false, collection: c };
  if (isKindScope(s)) return { trashed: false, kind: s };
  return { trashed: false };
}

export function countOf(counts: Counts | null, s: Scope, collections: readonly CollectionInfo[] = []): number {
  if (!counts) return 0;
  const c = collectionOf(s);
  if (c) return collections.find((x) => x.id === c)?.itemCount ?? 0;
  if (s === "all") return counts.all;
  if (s === "codes") return counts.codes;
  if (s === "trash") return counts.trash;
  return counts[s as keyof Counts];
}

export function scopeLabel(s: Scope, collections: readonly CollectionInfo[] = []): string {
  const c = collectionOf(s);
  if (c) return collections.find((x) => x.id === c)?.name ?? "Collection";
  if (s === "trash") return "Trash";
  return SCOPE_ROWS.find((r) => r.id === s)?.label ?? "All Items";
}

export interface Empty { icon: string; title: string; text: string }
/** What an empty list says, in a sentence for people. */
export function emptyCopy(s: Scope, query: string, collections: readonly CollectionInfo[] = []): Empty {
  if (query) return { icon: "search", title: "No matches", text: "Try a different search." };
  const c = collectionOf(s);
  if (c) return { icon: "folder", title: "Nothing here yet", text: "Drag items here to group them." };
  if (s === "codes") return { icon: "clock", title: "No one-time codes", text: "Logins with a one-time code show up here." };
  if (s === "trash") return { icon: "trash", title: "Trash is empty", text: "Items and collections you remove wait here." };
  if (s === "all") return { icon: "layers", title: "No items yet", text: "Add your first item with the + button." };
  const k = kindInfo(s as ItemKind);
  return { icon: k.icon, title: `No ${k.plural.toLowerCase()} yet`, text: k.about };
}

/** The kind a new item starts as in a scope: the scope's own kind, else a login. */
export function newKindFor(s: Scope): ItemKind {
  return isKindScope(s) ? s : "login";
}

/** What the detail pane says when nothing is selected. */
export function selectCopy(s: Scope, loaded: boolean, empty: boolean): string {
  if (!loaded) return " ";
  if (s === "trash") return empty ? "Nothing to restore" : "Select an item";
  if (isKindScope(s) && s !== "sshKey") return `Select ${s === "identity" ? "an" : "a"} ${kindInfo(s).label.toLowerCase()}`;
  if (s === "sshKey") return "Select an SSH key";
  return "Select an item";
}

// ---------------------------------------------------------------- collections
export interface IconChoice { key: string; label: string; icon: string }
export interface HueChoice { key: string; label: string }
export const DEFAULT_COLLECTION_ICON = "folder";
export const DEFAULT_COLLECTION_COLOR = "graphite";

/** The fixed set (ADR 0011 section 3): the Mac maps the same keys to SF Symbols. */
export const COLLECTION_ICONS: readonly IconChoice[] = [
  { key: "folder", label: "Folder", icon: "folder" },
  { key: "briefcase", label: "Briefcase", icon: "briefcase" },
  { key: "house", label: "House", icon: "house" },
  { key: "creditcard", label: "Card", icon: "card" },
  { key: "key", label: "Key", icon: "key" },
  { key: "person", label: "Person", icon: "user" },
  { key: "heart", label: "Heart", icon: "heart" },
  { key: "star", label: "Star", icon: "star" },
  { key: "cart", label: "Shopping", icon: "cart" },
  { key: "airplane", label: "Travel", icon: "plane" },
  { key: "book", label: "Book", icon: "book" },
  { key: "banknote", label: "Money", icon: "banknote" },
  { key: "laptop", label: "Computer", icon: "laptop" },
  { key: "gamecontroller", label: "Games", icon: "gamepad" },
  { key: "gift", label: "Gift", icon: "gift" },
  { key: "wrench", label: "Tools", icon: "wrench" },
];
export const COLLECTION_COLORS: readonly HueChoice[] = [
  { key: "graphite", label: "Graphite" },
  { key: "red", label: "Red" },
  { key: "orange", label: "Orange" },
  { key: "yellow", label: "Yellow" },
  { key: "green", label: "Green" },
  { key: "teal", label: "Teal" },
  { key: "blue", label: "Blue" },
  { key: "indigo", label: "Indigo" },
  { key: "purple", label: "Purple" },
];

/** The drawing for a stored icon key; an unknown or empty key is the folder. */
export function collectionIcon(key: string): string {
  return (COLLECTION_ICONS.find((i) => i.key === key) ?? COLLECTION_ICONS[0]!).icon;
}
/** The colour key to show for a stored key; unknown or empty is graphite. */
export function collectionColor(key: string): string {
  return COLLECTION_COLORS.some((c) => c.key === key) ? key : DEFAULT_COLLECTION_COLOR;
}
export function colorLabel(key: string): string {
  return COLLECTION_COLORS.find((c) => c.key === collectionColor(key))?.label ?? "Graphite";
}
export function iconLabel(key: string): string {
  return (COLLECTION_ICONS.find((i) => i.key === key) ?? COLLECTION_ICONS[0]!).label;
}

/** Live collections in sidebar order; the trashed ones belong to the Trash. */
export const live = (cs: readonly CollectionInfo[]): CollectionInfo[] => cs.filter((c) => !c.trashed);
export const trashedOnes = (cs: readonly CollectionInfo[]): CollectionInfo[] => cs.filter((c) => c.trashed);

/** The `after` of `collectionMove` that moves `id` one place up (-1) or down (1) among the live collections:
 * a collection id, null for "to the top", or undefined when it can't move that way. */
export function moveAfter(cs: readonly CollectionInfo[], id: string, dir: -1 | 1): string | null | undefined {
  const l = live(cs);
  const i = l.findIndex((c) => c.id === id);
  if (i < 0) return undefined;
  if (dir === -1) return i === 0 ? undefined : (l[i - 2]?.id ?? null);
  return i === l.length - 1 ? undefined : l[i + 1]!.id;
}

/** The "Add to…" check of a collection over the checked items: all of them, some, or none. */
export type Membership = "all" | "some" | "none";
export function membership(items: readonly Pick<ItemSummary, "collections">[], collection: string): Membership {
  if (items.length === 0) return "none";
  const n = items.filter((i) => i.collections.includes(collection)).length;
  return n === 0 ? "none" : n === items.length ? "all" : "some";
}

/** The collection ids of an item as the chips show them: live collections only, in sidebar order. */
export function chipsOf(item: Pick<ItemSummary, "collections">, cs: readonly CollectionInfo[]): CollectionInfo[] {
  return live(cs).filter((c) => item.collections.includes(c.id));
}

/** What a drag carries: item ids as text, so another drop target can't mistake it for a file. */
export const DRAG_TYPE = "application/x-keylet-items";
export function encodeDrag(ids: readonly string[]): string {
  return JSON.stringify(ids);
}
export function decodeDrag(raw: string): string[] {
  try {
    const v: unknown = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

// ---------------------------------------------------------------- cards
/** "Visa •••• 4242" for a row's second line: the core writes it, this is for the detail's title line. */
export function cardLine(brand: string, lastFour: string): string {
  const tail = lastFour ? `•••• ${lastFour}` : "";
  return [brand, tail].filter(Boolean).join(" ");
}
/** The masked number of the detail: "•••• •••• •••• 4242", never longer than the page has seen (the last four only). */
export function maskedNumber(lastFour: string): string {
  return lastFour ? `•••• •••• •••• ${lastFour}` : "••••••••••••";
}
export function expiryText(month: number | null, year: number | null): string {
  if (!month && !year) return "";
  const m = month ? String(month).padStart(2, "0") : "••";
  return year ? `${m}/${year}` : m;
}
/** True when the card's last day has passed. */
export function expired(month: number | null, year: number | null, now: Date = new Date()): boolean {
  if (!month || !year) return false;
  return year < now.getFullYear() || (year === now.getFullYear() && month < now.getMonth() + 1);
}
export const BRANDS = ["Visa", "Mastercard", "Amex", "Discover", "Diners Club", "JCB", "UnionPay", "Maestro", "Other"] as const;

/** The Luhn check of a card number as typed (spaces and dashes ignored). A warning for the editor, never a block. */
export function luhnValid(input: string): boolean {
  const n = input.replace(/[\s-]/g, "");
  if (!/^\d{12,19}$/.test(n)) return false;
  let sum = 0;
  for (let i = 0; i < n.length; i++) {
    let d = n.charCodeAt(n.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

/** A card number in groups of four for the detail ("4242 4242 4242 4242"); an Amex's 4-6-5 grouping when it is 15 digits. */
export function groupNumber(n: string): string {
  const d = n.replace(/\s/g, "");
  if (d.length === 15) return `${d.slice(0, 4)} ${d.slice(4, 10)} ${d.slice(10)}`;
  return d.replace(/(.{4})/g, "$1 ").trim();
}
