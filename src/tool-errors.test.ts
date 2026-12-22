import { describe, expect, it } from "vitest";
import { LoginRequiredError } from "./auth.js";
import { WPApiError } from "./wp-client.js";
import { toolError } from "./tool-errors.js";

describe("toolError", () => {
  it("maps a 403 on users to a permission error naming the users scope", () => {
    const r = toolError("Error retrieving users", new WPApiError("WordPress API error (status 403): Sorry, you are not allowed to list users.", 403, "rest_forbidden_context", "users"));
    expect(r.isError).toBe(true);
    const t = r.content[0].text;
    expect(t).toContain("Error retrieving users: permission denied (status 403, rest_forbidden_context)");
    expect(t).toContain("`users` scope");
    expect(t).not.toContain("No users found");
  });
  it("maps items hidden by permissions (empty 200 with a total) to a permission error", () => {
    const r = toolError("Error retrieving users", new WPApiError("WordPress reported 2 item(s) but returned none.", 200, undefined, "users", true));
    expect(r.isError).toBe(true);
    expect(r.content[0].text).toContain("permission denied. WordPress reported 2");
  });
  it("uses a generic hint for other endpoints and 'not authorized' for 401", () => {
    expect(toolError("Error creating post", new WPApiError("WordPress API error (status 403)", 403, undefined, "posts")).content[0].text).toContain("does not allow this action");
    expect(toolError("Error retrieving posts", new WPApiError("WordPress API error (status 401)", 401, undefined, "posts")).content[0].text).toContain("not authorized");
  });
  it("keeps other errors and login-required messages as the text, flagged isError", () => {
    const lr = toolError("Error retrieving users", new LoginRequiredError("Not logged in to WordPress. Run: login"));
    expect(lr).toEqual({ content: [{ type: "text", text: "Error retrieving users: Not logged in to WordPress. Run: login" }], isError: true });
    const e500 = toolError("Error retrieving posts", new WPApiError("WordPress API error (status 500)", 500, undefined, "posts"));
    expect(e500.content[0].text).toBe("Error retrieving posts: WordPress API error (status 500)");
    expect(e500.isError).toBe(true);
  });
  it("shows the users-scope hint only for 403 context refusals or hidden results, not 401 or role refusals", () => {
    const hint = "`users` scope";
    const t = (e: WPApiError) => toolError("Error", e).content[0].text;
    expect(t(new WPApiError("m", 401, "rest_forbidden_context", "users"))).not.toContain(hint);
    expect(t(new WPApiError("m", 401, "rest_forbidden_context", "users"))).toContain("not authorized");
    expect(t(new WPApiError("m", 403, "rest_cannot_create_user", "users"))).not.toContain(hint);
    expect(t(new WPApiError("m", 403, "rest_cannot_delete", "users"))).toContain("does not allow this action");
    expect(t(new WPApiError("m", 200, undefined, "users", true))).toContain(hint);
  });
});
