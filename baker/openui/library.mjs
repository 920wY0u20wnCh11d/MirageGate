// Decoy component library rendered by OpenUI at build time.
//
// These components are server-rendered into the static `.html.tpl` files under
// baker/templates; nothing here ships to the edge or the browser. Keep the
// output dependency-free: semantic HTML, inline stylesheet, no scripts, no
// images, no external assets. Every page must keep a plain
// `<a href="/">Return to Main Site</a>` exit link.
import React from "react";
import { z } from "zod";
import { createLibrary, defineComponent } from "@openuidev/react-lang";

const e = React.createElement;

const BRAND_GLYPH = "\u25c8"; // ◈, text-only mark: no icon font or image request.

const BrandMark = ({ brand, sub }) =>
  e(
    "div",
    { className: "brandmark" },
    e("span", { className: "mark", "aria-hidden": "true" }, BRAND_GLYPH),
    e(
      "span",
      { className: "brand-text" },
      e("strong", null, brand),
      sub ? e("span", null, sub) : null,
    ),
  );

const NavItem = defineComponent({
  name: "NavItem",
  description: "One sidebar navigation row. active marks the current section.",
  props: z.object({
    label: z.string(),
    href: z.string(),
    active: z.boolean().optional(),
  }),
  component: ({ props }) =>
    e(
      "a",
      {
        className: props.active ? "nav-item is-active" : "nav-item",
        href: props.href,
      },
      e("span", { className: "nav-dot", "aria-hidden": "true" }),
      props.label,
    ),
});

const Stat = defineComponent({
  name: "Stat",
  description:
    "A deployment fact shown in the top summary row. tone is ok, warn or info; detail is small print.",
  props: z.object({
    label: z.string(),
    value: z.string(),
    tone: z.enum(["ok", "warn", "info"]).optional(),
    detail: z.string().optional(),
  }),
  component: ({ props }) =>
    e(
      "div",
      { className: `stat tone-${props.tone || "info"}` },
      e("span", { className: "stat-label" }, props.label),
      e("span", { className: "stat-value" }, props.value),
      props.detail ? e("span", { className: "stat-detail" }, props.detail) : null,
    ),
});

const Check = defineComponent({
  name: "Check",
  description:
    "One release-check row: a link to a staging endpoint plus an optional hint.",
  props: z.object({
    label: z.string(),
    href: z.string(),
    hint: z.string().optional(),
  }),
  component: ({ props }) =>
    e(
      "li",
      { className: "check" },
      e(
        "a",
        { className: "check-link", href: props.href },
        e("span", { className: "check-arrow", "aria-hidden": "true" }, "\u2192"),
        props.label,
      ),
      props.hint ? e("span", { className: "check-hint" }, props.hint) : null,
    ),
});

const DeployConsole = defineComponent({
  name: "DeployConsole",
  description:
    "Root for the staging deployment portal: brand, host, build, maintenance window, change id, navigation, summary stats and release-check links.",
  props: z.object({
    brand: z.string(),
    host: z.string(),
    version: z.string(),
    window: z.string(),
    issue: z.string(),
    nav: z.array(NavItem.ref),
    stats: z.array(Stat.ref),
    checks: z.array(Check.ref),
  }),
  component: ({ props, renderNode }) =>
    e(
      "div",
      { className: "app" },
      e(
        "aside",
        { className: "sidebar" },
        e(BrandMark, { brand: props.brand, sub: "Platform engineering" }),
        e(
          "nav",
          { className: "nav", "aria-label": "Sections" },
          renderNode(props.nav),
        ),
        e(
          "div",
          { className: "sidebar-note" },
          e("span", { className: "pulse", "aria-hidden": "true" }),
          "Staging cluster · internal use",
        ),
      ),
      e(
        "div",
        { className: "workspace" },
        e(
          "header",
          { className: "topbar" },
          e(
            "div",
            { className: "crumbs" },
            e("span", null, "Staging"),
            e("span", { className: "sep" }, "/"),
            e("span", { className: "crumb-host" }, props.host),
          ),
          e(
            "div",
            { className: "chips" },
            e("span", { className: "chip" }, "build ", e("code", null, props.version)),
            e("span", { className: "chip chip-warn" }, "maintenance"),
          ),
        ),
        e(
          "main",
          { className: "content" },
          e(
            "div",
            { className: "page-head" },
            e("h1", null, "Deployment portal"),
            e(
              "p",
              null,
              "Release checks and environment details for the current staging rollout.",
            ),
          ),
          e(
            "section",
            { className: "banner", id: "release-checks" },
            e("strong", null, "Maintenance window"),
            e("code", null, props.window),
            e("span", { className: "banner-note" }, "Writes paused; reads remain available."),
          ),
          e("div", { className: "stat-grid" }, renderNode(props.stats)),
          e(
            "section",
            { className: "panel" },
            e(
              "div",
              { className: "panel-head" },
              e("h2", null, "Release checks"),
              e("span", { className: "panel-hint" }, "staging debug endpoints"),
            ),
            e("ul", { className: "checks" }, renderNode(props.checks)),
          ),
          e(
            "div",
            { className: "split" },
            e(
              "section",
              { className: "panel", id: "environment" },
              e("h2", null, "Environment"),
              e(
                "dl",
                { className: "facts" },
                e("div", null, e("dt", null, "Host"), e("dd", null, e("code", null, props.host))),
                e("div", null, e("dt", null, "Build"), e("dd", null, e("code", null, props.version))),
                e("div", null, e("dt", null, "Change"), e("dd", null, e("code", null, props.issue))),
                e("div", null, e("dt", null, "Window"), e("dd", null, e("code", null, props.window))),
              ),
            ),
            e(
              "section",
              { className: "panel", id: "change-management" },
              e("h2", null, "Change management"),
              e(
                "p",
                null,
                "Change ",
                e("code", null, props.issue),
                " is the only approved change during this window. The platform release team owns the rollout and the post-deploy verification.",
              ),
              e(
                "p",
                { className: "muted" },
                "For access questions, contact the platform team before opening a new ticket.",
              ),
            ),
          ),
          e(
            "footer",
            { className: "page-footer" },
            e("a", { href: "/" }, "Return to Main Site"),
            e("span", { className: "footer-note" }, "Internal use only"),
          ),
        ),
      ),
    ),
});

const Fact = defineComponent({
  name: "Fact",
  description: "A label/value pair in the sign-in brand panel.",
  props: z.object({
    label: z.string(),
    value: z.string(),
  }),
  component: ({ props }) =>
    e(
      "div",
      { className: "fact" },
      e("dt", null, props.label),
      e("dd", null, props.value),
    ),
});

const SignIn = defineComponent({
  name: "SignIn",
  description:
    "Root for the staging staff sign-in page: brand, heading, supporting copy, environment facts and the notice line.",
  props: z.object({
    brand: z.string(),
    title: z.string(),
    subtitle: z.string(),
    facts: z.array(Fact.ref),
    notice: z.string(),
  }),
  component: ({ props, renderNode }) =>
    e(
      "div",
      { className: "login" },
      e(
        "aside",
        { className: "login-brand" },
        e(BrandMark, { brand: props.brand, sub: "Staging environment" }),
        e("h1", null, "Platform access"),
        e(
          "p",
          { className: "login-kicker" },
          "Directory accounts only. Staging sessions expire after eight hours.",
        ),
        e("dl", { className: "facts" }, renderNode(props.facts)),
        e(
          "p",
          { className: "login-foot" },
          "Access is logged and reviewed by the platform team.",
        ),
      ),
      e(
        "main",
        { className: "login-panel" },
        e(
          "div",
          { className: "login-inner" },
          e("h2", null, props.title),
          e("p", { className: "login-sub" }, props.subtitle),
          e(
            "form",
            { method: "post", action: "/legacy-admin/login", className: "login-form" },
            e("label", { htmlFor: "username" }, "Username"),
            e("input", {
              id: "username",
              name: "username",
              autoComplete: "username",
            }),
            e("label", { htmlFor: "password" }, "Password"),
            e("input", {
              id: "password",
              name: "password",
              type: "password",
              autoComplete: "current-password",
            }),
            e("button", { type: "submit" }, "Sign in"),
          ),
          e("p", { className: "muted notice" }, props.notice),
          e("a", { className: "back-link", href: "/" }, "Return to Main Site"),
        ),
      ),
    ),
});

const NotFound = defineComponent({
  name: "NotFound",
  description:
    "Root for the staging 404 page: brand, status code, title and explanatory message.",
  props: z.object({
    brand: z.string(),
    code: z.string(),
    title: z.string(),
    message: z.string(),
  }),
  component: ({ props }) =>
    e(
      "div",
      { className: "error-page" },
      e(
        "header",
        { className: "error-top" },
        e(BrandMark, { brand: props.brand, sub: "Staging" }),
        e("span", { className: "chip chip-warn" }, "maintenance"),
      ),
      e(
        "main",
        { className: "error-card" },
        e("p", { className: "error-code" }, props.code),
        e("h1", null, props.title),
        e("p", { className: "error-message" }, props.message),
        e("a", { className: "button", href: "/" }, "Return to Main Site"),
        e(
          "p",
          { className: "error-hint" },
          "Check the URL, or contact the platform team if you expected this route to exist.",
        ),
      ),
    ),
});

const COMPONENTS = [NavItem, Stat, Check, Fact, DeployConsole, SignIn, NotFound];

/** Build a small library whose root is one of the three page components. */
export function createDecoyLibrary(root) {
  return createLibrary({
    id: `decoy-${root.toLowerCase()}`,
    root,
    components: COMPONENTS,
  });
}