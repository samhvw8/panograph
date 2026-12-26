//! Default parent-bound `stdio` MCP transport (`pano-mcp::stdio`).
//!
//! Speaks line-delimited JSON-RPC 2.0 over stdin/stdout inside a `tokio`
//! `current_thread` runtime, with zero open ports and clean EOF exit when the
//! parent harness closes stdin.

use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::protocol::{JsonRpcResponse, McpServerState};
use crate::{McpResult, run_current_thread};

/// Run the `stdio` MCP server over process stdin/stdout until EOF.
pub async fn run_stdio(state: Arc<McpServerState>) -> McpResult<()> {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    run_stdio_with_io(state, stdin, stdout).await
}

/// Run the `stdio` MCP server inside a fresh `tokio` `current_thread` runtime.
///
/// Intended as the direct entrypoint for `bins/pano` (`pano mcp --transport stdio`).
pub fn run_stdio_blocking(state: Arc<McpServerState>) -> McpResult<()> {
    run_current_thread(async move { run_stdio(state).await })?
}

/// Run line-delimited JSON-RPC 2.0 over any async reader/writer pair.
///
/// Exits cleanly with `Ok(())` on EOF or broken pipe.
pub async fn run_stdio_with_io<R, W>(
    state: Arc<McpServerState>,
    reader: R,
    mut writer: W,
) -> McpResult<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    let session_id = format!("stdio-{}", std::process::id());
    let flush_secs = state.telemetry().config().flush_interval_secs.max(1);
    let mut flush_tick = tokio::time::interval(std::time::Duration::from_secs(flush_secs));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate initial tick so idle servers perform zero syscalls.
    flush_tick.tick().await;

    loop {
        let next = tokio::select! {
            line = lines.next_line() => line?,
            _ = flush_tick.tick() => {
                state.telemetry().flush_if_due();
                continue;
            }
        };
        let Some(line) = next else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(val) => state.handle_jsonrpc_async(val, session_id.clone()).await,
            Err(err) => Some(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
                None,
            )),
        };

        if let Some(resp) = response {
            let mut serialized = serde_json::to_string(&resp)?;
            serialized.push('\n');
            if let Err(err) = writer.write_all(serialized.as_bytes()).await {
                if err.kind() == std::io::ErrorKind::BrokenPipe {
                    break;
                }
                state.flush_telemetry();
                return Err(err.into());
            }
            if let Err(err) = writer.flush().await {
                if err.kind() == std::io::ErrorKind::BrokenPipe {
                    break;
                }
                state.flush_telemetry();
                return Err(err.into());
            }
        }
    }

    state.flush_telemetry();
    Ok(())
}
