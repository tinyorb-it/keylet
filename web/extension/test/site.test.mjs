import { test } from "node:test";
import assert from "node:assert/strict";
import { siteOf, sameSite } from "../src/site.ts";

test("siteOf guesses the registrable domain", () => {
  assert.equal(siteOf("gist.github.com"), "github.com");
  assert.equal(siteOf("web.facebook.com"), "facebook.com");
  assert.equal(siteOf("news.bbc.co.uk"), "bbc.co.uk");
  assert.equal(siteOf("alice.github.io"), "alice.github.io");
  assert.equal(siteOf("co.uk"), null);
  assert.equal(siteOf("localhost"), null);
  assert.equal(siteOf("10.0.0.1"), null);
});

test("sameSite needs the same scheme and site", () => {
  assert.ok(sameSite("https://idmsa.apple.com", "https://account.apple.com"));
  assert.ok(!sameSite("http://idmsa.apple.com", "https://account.apple.com"));
  assert.ok(!sameSite("https://apple.com.evil.test", "https://apple.com"));
  assert.ok(!sameSite("https://alice.github.io", "https://bob.github.io"));
  assert.ok(sameSite("http://localhost:3000", "http://localhost:3000"));
  assert.ok(!sameSite("https://a.test", "not a url"));
});
