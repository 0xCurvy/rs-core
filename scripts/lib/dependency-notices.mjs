// The licence notices of the crates compiled into an npm package's binaries.
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

/**
 * A Markdown section naming every crates.io dependency that `roots` (workspace
 * crate names) link for the `target` triple, with the licence files each ships.
 * Features are all enabled, so the list covers every build of those crates.
 */
export function dependencyNotices(roots, target) {
  const metadata = JSON.parse(
    execFileSync(
      "cargo",
      ["metadata", "--locked", "--format-version", "1", "--all-features", "--filter-platform", target],
      { cwd: root, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 },
    ),
  );
  const packages = new Map(metadata.packages.map((item) => [item.id, item]));
  const nodes = new Map(metadata.resolve.nodes.map((node) => [node.id, node]));
  const queue = roots.map((name) => {
    const found = metadata.packages.find((item) => item.name === name && item.source === null);
    if (!found) throw new Error(`no workspace crate ${name}`);
    return found.id;
  });
  const seen = new Set(queue);
  while (queue.length) {
    for (const dependency of nodes.get(queue.pop()).deps) {
      // A `null` kind is a normal dependency: build and dev dependencies are not linked.
      if (seen.has(dependency.pkg) || !dependency.dep_kinds.some((kind) => kind.kind === null)) continue;
      seen.add(dependency.pkg);
      queue.push(dependency.pkg);
    }
  }

  const crates = [...seen]
    .map((id) => packages.get(id))
    .filter((item) => item.source !== null)
    .sort((a, b) => `${a.name} ${a.version}`.localeCompare(`${b.name} ${b.version}`));
  const texts = new Map();
  const list = crates.map((item) => {
    const label = `${item.name} ${item.version}`;
    const directory = dirname(item.manifest_path);
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      if (!entry.isFile() || !/^(licen[cs]e|copying|notice|unlicense|copyright)/i.test(entry.name)) continue;
      const text = readFileSync(join(directory, entry.name), "utf8").replace(/\r\n/g, "\n").trim();
      if (!texts.has(text)) texts.set(text, new Set());
      texts.get(text).add(label);
    }
    return `- ${label}: ${item.license ?? `see ${item.license_file}`}`;
  });

  return [
    "## Crates compiled into these binaries",
    "",
    ...list,
    "",
    "## Their licence files",
    "",
    ...[...texts].flatMap(([text, users]) => [`### ${[...users].join(", ")}`, "", "````text", text, "````", ""]),
  ].join("\n");
}
