/**
 * panograph — omp adapter for Panograph hooks (https://github.com/samhvw8/panograph).
 *
 * Delegates to the native Rust `pano hook` subcommands:
 *   - session start: `pano hook session-start --harness omp` (once per session & cwd)
 *   - each prompt:   `pano hook prompt --harness omp` (<= 1.5 KB 1-hop skeleton, hidden)
 *   - pre-tool:      `pano hook pre-tool --harness omp` on grep/bash symbol searches
 * Non-blocking: missing binary or timeouts never interrupt a turn.
 */
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

const MISE_SHIM = path.join(os.homedir(), ".local/share/mise/shims/pano");
const PANO_BIN = fs.existsSync(MISE_SHIM) ? MISE_SHIM : "pano";
const TOOL_MAP: Record<string, string> = { grep: "Grep", bash: "Bash" };

function runPano(sub: string, input: Record<string, unknown>): string | undefined {
	const r = spawnSync(PANO_BIN, ["hook", sub, "--harness", "omp"], {
		input: JSON.stringify(input),
		encoding: "utf8",
		timeout: 5_000,
	});
	if (r.status !== 0) return undefined;
	const out = (r.stdout ?? "").trim();
	return out || undefined;
}

export default function panographHooks(pi: ExtensionAPI) {
	let session = `omp-${randomUUID()}`;
	let note: string | null | undefined;
	let noteCwd: string | undefined;

	pi.on("session_start", () => {
		session = `omp-${randomUUID()}`;
		note = undefined;
	});

	pi.on("before_agent_start", async (event, ctx) => {
		if (note === undefined || noteCwd !== ctx.cwd) {
			note = runPano("session-start", { session_id: session, cwd: ctx.cwd, source: "startup" }) ?? null;
			noteCwd = ctx.cwd;
		}
		const prompt = (event as { prompt?: string }).prompt ?? "";
		const hint = prompt.trim()
			? runPano("prompt", { session_id: session, cwd: ctx.cwd, prompt })
			: undefined;
		if (!note && !hint) return;
		const sysPrompt = Array.isArray(event.systemPrompt)
			? [...event.systemPrompt, note]
			: `${event.systemPrompt}\n\n${note}`;
		return {
			...(note ? { systemPrompt: sysPrompt } : {}),
			...(hint ? { message: { customType: "panograph-context", content: hint, display: false } } : {}),
		};
	});

	pi.on("tool_execution_start", async (event, ctx) => {
		const mapped = TOOL_MAP[event.toolName];
		if (!mapped) return;
		const reminder = runPano("pre-tool", {
			tool_name: mapped,
			tool_input: (event.args ?? {}) as Record<string, unknown>,
			cwd: ctx.cwd,
		});
		if (!reminder) return;
		try {
			pi.sendMessage(reminder, { deliverAs: "steer" });
		} catch {
			/* never block tool execution */
		}
	});
}
