"""Message normalization and optional account health check. No report access."""


def split_messages(messages):
    system_parts, convo = [], []
    for m in messages:
        role, content = m.get("role"), m.get("content") or ""
        if role == "system":
            system_parts.append(content)
        elif role in ("user", "assistant"):
            if convo and convo[-1]["role"] == role:
                convo[-1]["content"] += "\n\n" + content
            else:
                convo.append({"role": role, "content": content})
    if not convo or convo[0]["role"] != "user":
        convo.insert(0, {"role": "user", "content": "(context follows)"})
    if convo[-1]["role"] != "user":  # no assistant prefill on Opus 4.6
        convo.append({"role": "user", "content": "Continue."})
    return "\n\n".join(system_parts), convo


def ping(client, model: str) -> dict:
    """Minimal connectivity test; returns metadata only, never the key."""
    resp = client.messages.create(
        model=model, max_tokens=64,
        messages=[{"role": "user", "content": "Reply with the single word: pong"}],
    )
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
    return {"backend": "claude", "model": resp.model, "stop_reason": resp.stop_reason,
            "reply": text[:20], "input_tokens": resp.usage.input_tokens,
            "output_tokens": resp.usage.output_tokens}
