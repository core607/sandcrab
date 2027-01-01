import { createHash } from "node:crypto";
import { checkDigest, checkRelativePath } from "./index.js";

const word = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const limit = 65536;
const string = (v) => typeof v === "string" && !/[\uD800-\uDFFF]/u.test(v);

function check(ok, field) {
  if (!ok) throw new TypeError("Invalid sb " + field);
}

function object(obj, allowed) {
  check(obj && Object.getPrototypeOf(obj) === Object.prototype &&
    Object.keys(obj).every((key) => allowed.includes(key)), "object or field");
}

function parse(raw) {
  check(raw instanceof Uint8Array && raw.byteLength <= limit, "payload");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  // JSON.parse collapses duplicate keys. Compare the surviving member count
  // with all colons outside strings, and reject rounded number spellings.
  let members = 0;
  const parsed = JSON.parse(text, (_, value) => {
    if (value && typeof value === "object" && !Array.isArray(value)) members += Object.keys(value).length;
    return value;
  });
  for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"|:|-?\d[+.\deE-]*/g)) {
    if (token === ":") members--;
    else if (token[0] !== '"') check(/^-?\d+$/.test(token), "integer");
  }
  check(members === 0, "duplicate key");
  return parsed;
}

function values(arg, value, files) {
  if (arg.multiple) check(Array.isArray(value) && (!arg.required || value.length), "array");
  for (const item of arg.multiple ? value : [value]) {
    if (arg.kind === "int") check(Number.isSafeInteger(item), "integer");
    else if (arg.kind === "bool") check(typeof item === "boolean", "boolean");
    else if (arg.kind === "file" && files) {
      object(item, ["path", "sha256"]);
      check(string(item.path), "path");
      checkRelativePath(item.path);
      checkDigest(item.sha256);
      files.push(item);
    } else check(string(item), "string");
  }
}

function validate(args) {
  check(Array.isArray(args) && args.length <= 64, "arguments");
  const seen = new Set(["help"]);
  let optional = false, variadic = false;
  for (const arg of args) {
    object(arg, ["name", "description", "kind", "positional", "multiple", "required", "default"]);
    const { name, kind, description = "" } = arg;
    check(string(name) && word.test(name) && !name.includes("-"), "argument name");
    check(["str", "int", "bool", "file"].includes(kind) && string(description), "argument");
    for (const flag of kind === "bool" ? [name, "no_" + name] : [name]) {
      check(!seen.has(flag), "flag conflict");
      seen.add(flag);
    }
    for (const flag of ["multiple", "required", "positional"]) {
      check(!Object.hasOwn(arg, flag) || typeof arg[flag] === "boolean", flag);
    }
    if (arg.positional) {
      check(!variadic && !(optional && arg.required), "positional order");
      optional = !arg.required;
      variadic = arg.multiple;
    }
    if (Object.hasOwn(arg, "default")) {
      check(!arg.required, "required default");
      values(arg, arg.default);
    }
  }
}

export function guest(command, executable, handler) {
  check(executable !== undefined, "executable");
  return { command, handler, executable };
}

export function host(command, handler) {
  return { command, handler };
}

export class Registry {
  #bindings = new Map();
  #manifest;

  constructor(tools, groups = []) {
    const prefixes = new Set();
    const commands = [];
    check(Array.isArray(tools) && tools.length <= 256, "command count");
    for (const tool of tools) {
      const { handler, executable } = tool;
      const cmd = structuredClone(tool.command);
      object(cmd, ["name", "description", "args"]);
      const { name, description = "" } = cmd;
      check(string(name) && !this.#bindings.has(name), "command name");
      const words = name.split(" ");
      check(words.length <= 8 && words.every((w) => word.test(w)), "command word");
      for (let i = 1; i < words.length; i++) prefixes.add(words.slice(0, i).join(" "));
      check(typeof handler === "function" && string(description), "command");
      if (!Object.hasOwn(cmd, "args")) cmd.args = [];
      validate(cmd.args);
      if (executable === undefined) cmd.host = true;
      else {
        check(string(executable) && executable && !executable.includes("\0"), "executable");
        cmd.exec = [executable, name];
      }
      this.#bindings.set(name, { args: cmd.args, handler, host: !!cmd.host });
      commands.push(cmd);
    }
    for (const name of prefixes) check(!this.#bindings.has(name), "command/group overlap");
    check(Array.isArray(groups), "groups");
    for (const group of groups) {
      object(group, ["name", "description"]);
      check(string(group.description) && /\P{White_Space}/u.test(group.description) && prefixes.delete(group.name), "group");
    }
    const doc = { version: 1, commands };
    if (groups.length) doc.groups = groups;
    this.#manifest = Buffer.from(JSON.stringify(doc));
    check(this.#manifest.length <= 256 << 10, "manifest size");
  }

  manifest() { return Buffer.from(this.#manifest); }

  async serve(argv, raw) {
    check(Array.isArray(argv) && argv.length === 1, "guest argv");
    return this.#run(argv[0], parse(raw), false);
  }

  async dispatch(request, read) {
    const call = parse(request);
    object(call, ["command", "args"]);
    return this.#run(call.command, call.args, true, read);
  }

  async #run(name, input, host, read) {
    const binding = this.#bindings.get(name);
    check(binding && binding.host === host, "command or target");
    object(input, binding.args.map((a) => a.name));
    const args = Object.assign(Object.create(null), input);
    const files = [];
    for (const spec of binding.args) {
      const key = spec.name;
      if (!Object.hasOwn(args, key)) {
        check(!spec.required, "missing argument");
        if (Object.hasOwn(spec, "default")) {
          check(spec.kind !== "file", "unresolved file");
          args[key] = structuredClone(spec.default);
        } else if (spec.multiple) args[key] = [];
        else if (spec.kind === "bool") args[key] = false;
        else continue;
      }
      values(spec, args[key], files);
    }
    if (host) {
      let remaining = 64 << 20;
      for (const ref of files) {
        check(typeof read === "function", "missing reader");
        const data = await read(ref.path);
        check(data instanceof Uint8Array && data.byteLength <= remaining, "file bytes");
        remaining -= data.byteLength;
        ref.bytes = Buffer.from(data);
        check(createHash("sha256").update(ref.bytes).digest("hex") === ref.sha256, "digest");
      }
    }
    const reply = await binding.handler(args);
    check(reply instanceof Uint8Array && (!host || reply.byteLength <= limit), "reply");
    return Buffer.from(reply);
  }
}
