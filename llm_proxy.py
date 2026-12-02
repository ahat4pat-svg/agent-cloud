"""Tiny OpenAI-compatible proxy in front of the LLM.
 - OPENROUTER_API_KEY present (env or home-complet/.env, re-read on every call) -> OpenRouter (free ':free' models first, no paid fallback).
 - otherwise -> Pollinations anonymous free LLM (provisional), with tool descriptions trimmed to fit its ~16 KB limit.
Always asks upstream non-streaming and re-streams to the client (Hermes streams)."""
import os, json, time, uuid, httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
import uvicorn
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", BASE)
ENVF = os.path.join(DATA, "home-complet", ".env")
FREE_MODELS = ["nvidia/nemotron-3-ultra-550b-a55b:free", "google/gemma-4-31b-it:free", "nvidia/nemotron-3.5-super-vl:free"]
app = FastAPI()

def read_env():
    d = {}
    if os.path.exists(ENVF):
        for l in open(ENVF):
            l = l.strip()
            if l and not l.startswith("#") and "=" in l:
                k, v = l.split("=", 1); d[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("OPENROUTER_API_KEY", "OPENROUTER_MODEL"):
        if os.environ.get(k) and k not in d: d[k] = os.environ[k]
    return d

def trim_tools(tools, limit=160):
    for t in tools or []:
        f = t.get("function", {})
        if len(f.get("description", "")) > limit: f["description"] = f["description"][:limit]
        def walk(o):
            if isinstance(o, dict):
                if isinstance(o.get("description"), str) and len(o["description"]) > 90: o["description"] = o["description"][:90]
                for v in o.values(): walk(v)
            elif isinstance(o, list):
                for v in o: walk(v)
        walk(f.get("parameters", {}))
    return tools

LIMIT = 15200
def size(b): return len(json.dumps(b, ensure_ascii=False))

DROP_TOOLS = ("execute_code", "kanban", "todo", "patch", "process")
def digest(ms):
    out = []
    for m in ms:
        if m.get("role") == "assistant" and m.get("tool_calls"):
            f = m["tool_calls"][0]["function"]; out.append("CALL " + f["name"] + " " + (f.get("arguments") or "")[:90].replace("\n", " "))
        elif m.get("role") == "tool": out.append("RESULT " + str(m.get("content"))[:70].replace("\n", " "))
    return "\n".join(out)[-1500:]

def compact(b):
    """Fit a request under the free API's 16k-char cap: shorter tool results, shorter system prompt, drop oldest turns."""
    msgs = b["messages"]
    for m in msgs:
        if m.get("role") == "tool" and isinstance(m.get("content"), str) and len(m["content"]) > 900:
            m["content"] = m["content"][:900] + "...[truncated]"
    if size(b) > LIMIT and msgs and msgs[0].get("role") == "system":
        c = msgs[0]["content"]
        if isinstance(c, str) and len(c) > 3500: msgs[0]["content"] = c[:700] + "\n...\n" + c[-2800:]
    while size(b) > LIMIT and len(msgs) > 4:
        # keep system + first user message (the task); fold the oldest tool exchanges into a short progress digest
        i = 2
        if msgs[i].get("role") == "user" and str(msgs[i].get("content", "")).startswith("[Progress digest"): i = 3
        dropped = [msgs.pop(i)]
        while i < len(msgs) and msgs[i].get("role") == "tool": dropped.append(msgs.pop(i))
        old = msgs[2]["content"][len("[Progress digest of earlier steps, do not repeat them]\n"):] if msgs[2].get("role") == "user" and str(msgs[2].get("content", "")).startswith("[Progress digest") else ""
        note = {"role": "user", "content": "[Progress digest of earlier steps, do not repeat them]\n" + (old + "\n" + digest(dropped)).strip()[-1500:]}
        if old: msgs[2] = note
        else: msgs.insert(2, note)
    if size(b) > LIMIT:
        for m in msgs:
            if isinstance(m.get("content"), str) and len(m["content"]) > 3000: m["content"] = m["content"][-3000:]
    return b

def sse(resp, model):
    ch = resp["choices"][0]; msg = ch["message"]; cid = resp.get("id", "chatcmpl-" + uuid.uuid4().hex[:12])
    delta = {"role": "assistant", "content": msg.get("content") or ""}
    if msg.get("tool_calls"):
        delta["tool_calls"] = [{"index": i, "id": tc.get("id") or "call_" + uuid.uuid4().hex[:8], "type": "function",
                                "function": {"name": tc["function"]["name"], "arguments": tc["function"].get("arguments") or "{}"}} for i, tc in enumerate(msg["tool_calls"])]
    c1 = {"id": cid, "object": "chat.completion.chunk", "created": int(time.time()), "model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
    c2 = {"id": cid, "object": "chat.completion.chunk", "created": int(time.time()), "model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": ch.get("finish_reason") or "stop"}], "usage": resp.get("usage")}
    yield "data: " + json.dumps(c1) + "\n\n"; yield "data: " + json.dumps(c2) + "\n\n"; yield "data: [DONE]\n\n"

async def call(url, headers, body, tries=3):
    last = None
    async with httpx.AsyncClient(timeout=150) as c:
        for i in range(tries):
            try:
                r = await c.post(url, headers=headers, json=body)
                if r.status_code == 200 and r.json().get("choices"): return r.json(), None
                last = f"{r.status_code} {r.text[:200]}"
            except Exception as e: last = repr(e)
            await __import__("asyncio").sleep(2 * (i + 1))
    return None, last

@app.get("/health")
def health():
    e = read_env(); return {"ok": True, "backend": "openrouter" if e.get("OPENROUTER_API_KEY") else "pollinations-provisoire"}

@app.post("/v1/chat/completions")
async def chat(req: Request):
    body = await req.json(); want_stream = bool(body.pop("stream", False)); body.pop("stream_options", None)
    e = read_env(); key = e.get("OPENROUTER_API_KEY")
    if key:
        models = [e["OPENROUTER_MODEL"]] if e.get("OPENROUTER_MODEL") else FREE_MODELS
        resp = err = None
        for m in models:
            b = dict(body, model=m)
            resp, err = await call("https://openrouter.ai/api/v1/chat/completions", {"Authorization": "Bearer " + key, "Content-Type": "application/json"}, b, tries=2)
            if resp: used = m; break
    else:
        b = dict(body, model="openai"); b["tools"] = trim_tools([t for t in (b.get("tools") or []) if not t["function"]["name"].startswith(DROP_TOOLS)]); b = compact(b); print("pollinations req chars", size(b), flush=True)
        for k in ("parallel_tool_calls", "reasoning", "reasoning_effort"): b.pop(k, None)
        resp, err = await call("https://text.pollinations.ai/openai", {"Content-Type": "application/json"}, b, tries=3); used = "pollinations"
    if not resp: return JSONResponse({"error": {"message": "upstream failed: " + str(err), "type": "upstream"}}, status_code=502)
    if resp.get("usage"): print("COST", used, resp["usage"].get("cost"), resp["usage"].get("prompt_tokens"), resp["usage"].get("completion_tokens"), flush=True)
    for ch in resp["choices"]:
        ch["message"].pop("reasoning", None); ch["message"].pop("reasoning_content", None)
    if want_stream: return StreamingResponse(sse(resp, used), media_type="text/event-stream")
    return resp

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8766)
