// panograph — opencode 2 adapter for Panograph hooks (https://github.com/samhvw8/panograph).
//
// Zero node_modules imports: default-exports { id, setup }.
//   - first prompt per session: `pano hook session-start --harness opencode`
//   - each prompt:              `pano hook prompt --harness opencode`
//   - grep/bash pre-tool:       `pano hook pre-tool --harness opencode` (when supported)
// Silent on any failure: a missing binary or timeout never blocks a prompt or tool.
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"

const MISE_SHIM = path.join(os.homedir(), ".local/share/mise/shims/pano")
const PANO_BIN = fs.existsSync(MISE_SHIM) ? MISE_SHIM : "pano"
const TOOL_MAP: Record<string, string> = { grep: "Grep", bash: "Bash" }

function runPano(sub: string, input: Record<string, unknown>): string | undefined {
  const r = spawnSync(PANO_BIN, ["hook", sub, "--harness", "opencode"], {
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 5_000,
  })
  if (r.status !== 0) return undefined
  const out = (r.stdout ?? "").trim()
  return out || undefined
}

export default {
  id: "panograph",
  setup: async (ctx: any) => {
    if (typeof ctx?.session?.hook !== "function") return
    const cwd = (): string => ctx?.location?.directory ?? process.cwd()
    const started = new Set<string>()
    await ctx.session.hook("prompt", async (event: any) => {
      try {
        const sessionID = String(event?.sessionID ?? "")
        if (sessionID && !started.has(sessionID)) {
          started.add(sessionID)
          const note = runPano("session-start", { session_id: sessionID, cwd: cwd(), source: "startup" })
          if (note && typeof ctx.session.instructions?.entry?.put === "function") {
            await ctx.session.instructions.entry.put({ sessionID, key: "panograph", value: note })
          }
        }
        const text = event?.prompt?.text
        if (typeof text !== "string" || !text.trim()) return
        const hint = runPano("prompt", { session_id: sessionID, cwd: cwd(), prompt: text })
        if (hint) event.prompt.text = `${text}\n\n${hint}`
      } catch {
        /* never block prompt */
      }
    })
    if (typeof ctx?.tool?.hook === "function") {
      try {
        await ctx.tool.hook("before", async (event: any) => {
          try {
            const name = String(event?.tool ?? event?.toolName ?? "").toLowerCase()
            const mapped = TOOL_MAP[name]
            if (!mapped) return
            const reminder = runPano("pre-tool", {
              tool_name: mapped,
              tool_input: (event?.args ?? event?.input ?? {}) as Record<string, unknown>,
              cwd: cwd(),
            })
            if (reminder && typeof ctx.session?.instructions?.entry?.put === "function" && event?.sessionID) {
              await ctx.session.instructions.entry.put({
                sessionID: String(event.sessionID),
                key: "panograph-steer",
                value: reminder,
              })
            }
          } catch {
            /* never block tool */
          }
        })
      } catch {
        /* tool.hook optional */
      }
    }
  },
}
