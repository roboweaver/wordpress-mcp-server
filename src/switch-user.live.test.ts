import { describe, it, expect } from "vitest";
import { buildSwitchUserUrl } from "./oauth.js";

/**
 * Opt-in check against a real WordPress, no credentials needed: `WP_LIVE_SITE_URL=http://localhost:8089 npm test`.
 * An anonymous request to the switch-user URL must reach WordPress's logout confirmation, whose confirm link
 * keeps our redirect_to (the authorize URL) intact. The remaining steps (sign in as another user, approve) need a person.
 */
const site = process.env.WP_LIVE_SITE_URL;
describe.skipIf(!site)("switch-user URL against a live WordPress", () => {
  it("shows the logout confirmation and keeps redirect_to on the confirm link", async () => {
    const authorize = `${site}/wp-json/indieauth/1.0/auth?client_id=x&state=s%26t&code_challenge=c`;
    const res = await fetch(buildSwitchUserUrl(site!, authorize), { redirect: "manual" });
    const html = await res.text();
    // WordPress sends its logout confirmation (wp_die) with status 403.
    expect(res.status).toBe(403);
    expect(html).toMatch(/log out/i);
    const link = /href="([^"]*action=logout[^"]*_wpnonce=[^"]*)"/.exec(html)?.[1];
    expect(link).toBeTruthy();
    const confirm = new URL(link!.replace(/&amp;/g, "&"));
    expect(confirm.searchParams.get("redirect_to")).toBe(authorize);
  });
});
