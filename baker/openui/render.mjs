#!/usr/bin/env node
// Render the OpenUI Lang decoy programs into the baker's static templates.
//
// This is a build-time step: it runs on a developer machine (or CI), not in
// the live stack and not during `make bake`. The committed `.html.tpl` files
// are what the baker and the edge consume, so the runtime stays model-free and
// dependency-free.
//
// Usage:
//   npm run render          regenerate baker/templates/*.html.tpl
//   npm run check           fail if the committed templates are stale
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Renderer, createParser } from "@openuidev/react-lang";
import { createDecoyLibrary } from "./library.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TEMPLATES = path.resolve(HERE, "..", "templates");

const PAGES = [
  {
    program: "portal.openui",
    root: "DeployConsole",
    output: "portal.html.tpl",
    title: "{{ORG}} Staging Portal",
  },
  {
    program: "login.openui",
    root: "SignIn",
    output: "login.html.tpl",
    title: "{{ORG}} Staff Login",
  },
  {
    program: "404.openui",
    root: "NotFound",
    output: "404.html.tpl",
    title: "Not found &middot; {{ORG}}",
  },
];

const indent = (text, spaces) => {
  const pad = " ".repeat(spaces);
  return text
    .replace(/\n$/, "")
    .split("\n")
    .map((line) => (line ? pad + line : line))
    .join("\n");
};

function describeProblem(problem) {
  return typeof problem === "string" ? problem : JSON.stringify(problem);
}

function validate(parser, program, root, label) {
  const result = parser.parse(program);
  const problems = [];
  if (!result.root) {
    problems.push("no renderable root statement");
  }
  const meta = result.meta || {};
  if (meta.incomplete) {
    problems.push("program ended with an incomplete statement");
  }
  for (const error of meta.errors || []) {
    problems.push(`${error.code || "error"}: ${error.message || describeProblem(error)}`);
  }
  for (const name of meta.unresolved || []) {
    problems.push(`unresolved reference: ${describeProblem(name)}`);
  }
  for (const name of meta.orphaned || []) {
    problems.push(`orphaned statement: ${describeProblem(name)}`);
  }
  if (problems.length) {
    throw new Error(`${label} (root ${root}) is invalid:\n  - ${problems.join("\n  - ")}`);
  }
}

function buildDocument(title, body, css) {
  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    '  <meta name="robots" content="noindex, nofollow">',
    `  <title>${title}</title>`,
    "  <style>",
    indent(css, 4),
    "  </style>",
    "</head>",
    "<body>",
    body,
    "</body>",
    "</html>",
    "",
  ].join("\n");
}

async function main() {
  const check = process.argv.includes("--check");
  const outFlag = process.argv.indexOf("--out");
  const outDir =
    outFlag >= 0 && process.argv[outFlag + 1]
      ? path.resolve(process.argv[outFlag + 1])
      : TEMPLATES;
  const css = await readFile(path.join(HERE, "styles.css"), "utf8");
  let failed = false;

  if (!check) {
    await mkdir(outDir, { recursive: true });
  }

  for (const page of PAGES) {
    const sourcePath = path.join(HERE, "programs", page.program);
    const program = await readFile(sourcePath, "utf8");
    const library = createDecoyLibrary(page.root);
    const parser = createParser(library.toJSONSchema(), page.root);
    try {
      validate(parser, program, page.root, page.program);
    } catch (error) {
      console.error(`render: ${error.message}`);
      failed = true;
      continue;
    }

    const body = renderToStaticMarkup(
      React.createElement(Renderer, {
        response: program,
        library,
        isStreaming: false,
        publishObservability: false,
      }),
    );
    const document = buildDocument(page.title, body, css);
    const outPath = path.join(outDir, page.output);

    if (check) {
      const current = await readFile(outPath, "utf8").catch(() => null);
      if (current !== document) {
        console.error(
          `render: ${page.output} is stale; run \`npm run render\` in baker/openui`,
        );
        failed = true;
      } else {
        console.log(`render: ${page.output} up to date`);
      }
      continue;
    }

    await writeFile(outPath, document, "utf8");
    console.log(`render: wrote ${path.relative(process.cwd(), outPath)}`);
  }

  if (failed) {
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(`render: ${error.stack || error.message}`);
  process.exitCode = 1;
});