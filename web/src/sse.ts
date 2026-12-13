// Server-sent events over fetch (EventSource cannot send an Authorization header).

export type SSEvent = { event: string; id: string; data: string };

// SSEParser turns text chunks into complete events (WHATWG event-stream format, subset:
// event, id, data; comments and retry are ignored).
export class SSEParser {
  private buf = "";

  push(chunk: string): SSEvent[] {
    this.buf += chunk.replace(/\r\n?/g, "\n");
    const out: SSEvent[] = [];
    let i: number;
    while ((i = this.buf.indexOf("\n\n")) >= 0) {
      const block = this.buf.slice(0, i);
      this.buf = this.buf.slice(i + 2);
      const ev: SSEvent = { event: "message", id: "", data: "" };
      const data: string[] = [];
      for (const line of block.split("\n")) {
        if (line === "" || line.startsWith(":")) continue;
        const c = line.indexOf(":");
        const field = c < 0 ? line : line.slice(0, c);
        let value = c < 0 ? "" : line.slice(c + 1);
        if (value.startsWith(" ")) value = value.slice(1);
        if (field === "event") ev.event = value;
        else if (field === "id") ev.id = value;
        else if (field === "data") data.push(value);
      }
      ev.data = data.join("\n");
      if (data.length > 0) out.push(ev);
    }
    return out;
  }
}

// stream reads path as an event stream until it ends or signal aborts.
export async function stream(
  path: string,
  token: string,
  onEvent: (e: SSEvent) => void,
  signal: AbortSignal,
  lastId = "",
): Promise<number> {
  const headers: Record<string, string> = { Authorization: "Bearer " + token, Accept: "text/event-stream" };
  if (lastId) headers["Last-Event-ID"] = lastId;
  const res = await fetch(path, { headers, signal });
  if (!res.ok || !res.body) return res.status;
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  const p = new SSEParser();
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return res.status;
    for (const e of p.push(value)) onEvent(e);
  }
}
