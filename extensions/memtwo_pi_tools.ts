/**
 * Memtwo Snapshot, C/C++ Structural & Living CodeWiki Tool Extension for Pi (`pi-coding-agent`).
 *
 * Loaded via:
 *   pi --mode rpc --no-session --no-builtin-tools -e ./extensions/memtwo_pi_tools.ts
 */

interface ToolResultContent {
  type: "text";
  text: string;
}

interface ToolExecutionResult {
  content: ToolResultContent[];
  details?: unknown;
  isError?: boolean;
}

interface PiToolDefinition {
  name: string;
  label: string;
  description: string;
  parameters: Record<string, unknown>;
  execute: (
    toolCallId: string,
    params: Record<string, unknown>,
    signal?: AbortSignal
  ) => Promise<ToolExecutionResult>;
}

export interface ExtensionAPI {
  registerTool(tool: PiToolDefinition): void;
}

async function callMemtwoBridge(
  endpoint: string,
  payload: Record<string, unknown>,
  signal?: AbortSignal
): Promise<ToolExecutionResult> {
  const baseUrl = process.env.MEMTWO_BRIDGE_URL;
  const token = process.env.MEMTWO_BRIDGE_TOKEN || "";

  if (!baseUrl) {
    return {
      content: [{ type: "text", text: JSON.stringify({ ok: false, error: "MEMTWO_BRIDGE_URL not set" }) }],
      isError: true,
    };
  }

  try {
    const resp = await fetch(`${baseUrl.replace(/\/$/, "")}/${endpoint}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Memtwo-Token": token,
      },
      body: JSON.stringify(payload),
      signal,
    });
    const text = await resp.text();
    return { content: [{ type: "text", text }], isError: !resp.ok };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { content: [{ type: "text", text: JSON.stringify({ ok: false, error: msg }) }], isError: true };
  }
}

export default function memtwoExtension(pi: ExtensionAPI): void {
  const specs: Array<[string, string, string, Record<string, unknown>]> = [
    [
      "snapshot_list_files",
      "Snapshot List Files",
      "List repository-relative files in the pinned Git commit snapshot.",
      {
        type: "object",
        properties: {
          path_prefix: { type: "string" },
          pattern: { type: "string" },
          max_entries: { type: "integer" },
        },
        additionalProperties: false,
      },
    ],
    [
      "snapshot_read_lines",
      "Snapshot Read Lines",
      "Read numbered 1-based source lines [start_line..end_line] (clamped to <= 90 lines per call to keep context compact).",
      {
        type: "object",
        properties: {
          file_path: { type: "string" },
          start_line: { type: "integer" },
          end_line: { type: "integer" },
        },
        required: ["file_path", "start_line", "end_line"],
        additionalProperties: false,
      },
    ],
    [
      "snapshot_search_text",
      "Snapshot Search Text",
      "Search literal text or regex across snapshot source files.",
      {
        type: "object",
        properties: {
          query: { type: "string" },
          is_regex: { type: "boolean" },
          path_prefix: { type: "string" },
          max_hits: { type: "integer" },
        },
        required: ["query"],
        additionalProperties: false,
      },
    ],
    [
      "code_find_symbol",
      "C/C++ Find Symbol",
      "Locate C/C++ function, struct/union, macro, or global pointer definitions with line spans.",
      {
        type: "object",
        properties: { symbol: { type: "string" }, path_prefix: { type: "string" } },
        required: ["symbol"],
        additionalProperties: false,
      },
    ],
    [
      "code_inspect_type",
      "C/C++ Inspect Struct/Union",
      "Inspect full C/C++ struct or union field layout, pointer fields, and array bounds.",
      {
        type: "object",
        properties: { type_name: { type: "string" } },
        required: ["type_name"],
        additionalProperties: false,
      },
    ],
    [
      "code_find_callers",
      "C/C++ Find Callers",
      "Find static callers and call-site lines invoking a function.",
      {
        type: "object",
        properties: { symbol: { type: "string" }, max_hits: { type: "integer" } },
        required: ["symbol"],
        additionalProperties: false,
      },
    ],
    [
      "code_find_callees",
      "C/C++ Find Callees & Lifecycle Hooks",
      "Inspect callees, allocation sites, free sites, and non-local jumps inside a function.",
      {
        type: "object",
        properties: { symbol: { type: "string" } },
        required: ["symbol"],
        additionalProperties: false,
      },
    ],
    [
      "code_track_global_or_field",
      "Track Global Pointer or Struct Field",
      "Track all writes, NULL resets, frees, and dereferences of a global pointer or struct field.",
      {
        type: "object",
        properties: { identifier: { type: "string" }, max_hits: { type: "integer" } },
        required: ["identifier"],
        additionalProperties: false,
      },
    ],
    [
      "wiki_read",
      "Living CodeWiki Read",
      "Query Runtime Axioms and semantic cards in Living CodeWiki.",
      {
        type: "object",
        properties: { query: { type: "string" }, card_type: { type: "string" }, max_results: { type: "integer" } },
        additionalProperties: false,
      },
    ],
    [
      "wiki_write",
      "Living CodeWiki Write Note",
      "Write a concise semantic contract or lifecycle note into Living CodeWiki.",
      {
        type: "object",
        properties: {
          subject: { type: "string" },
          summary: { type: "string" },
          card_type: { type: "string" },
          file_paths: { type: "array", items: { type: "string" } },
          related_symbols: { type: "array", items: { type: "string" } },
          invariants_noted: { type: "array", items: { type: "string" } },
          open_risks: { type: "array", items: { type: "string" } },
        },
        required: ["subject", "summary"],
        additionalProperties: false,
      },
    ],
    [
      "submit_role_output",
      "Submit Verified Role Output",
      "Submit your AgentTaskOutput JSON object for immediate schema and Git line-citation verification.",
      {
        type: "object",
        properties: { output: { type: "object" } },
        required: ["output"],
        additionalProperties: false,
      },
    ],
  ];

  for (const [name, label, description, parameters] of specs) {
    pi.registerTool({
      name,
      label,
      description,
      parameters,
      async execute(_id, params, signal) {
        return callMemtwoBridge(name, params, signal);
      },
    });
  }
}
