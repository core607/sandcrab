/// <reference types="node" />

export interface Group { name: string; description: string }
export interface Arg {
  name: string;
  kind: "str" | "int" | "bool" | "file";
  description?: string;
  positional?: boolean;
  multiple?: boolean;
  required?: boolean;
  default?: string | number | boolean | string[] | number[] | boolean[];
}
export interface Command { name: string; description?: string; args?: Arg[] }
export interface FileRef { path: string; sha256: string; bytes?: Buffer }
type Value = string | number | boolean | FileRef;
type Bytes = Uint8Array | Promise<Uint8Array>;
type Handler = (args: Record<string, Value | Value[] | undefined>) => Bytes;
interface Tool { command: Command; handler: Handler; executable?: string }
export function guest(command: Command, executable: string, handler: Handler): Tool;
export function host(command: Command, handler: Handler): Tool;
export class Registry {
  constructor(tools: Tool[], groups?: Group[]);
  manifest(): Buffer;
  serve(argv: string[], raw: Uint8Array): Promise<Buffer>;
  dispatch(request: Uint8Array, read?: (path: string) => Bytes): Promise<Buffer>;
}
