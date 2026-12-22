"""VEIL AI Mentor brain — loads the fine-tuned mentor model and answers questions.

The mentor is a cybersecurity teacher. Two response paths:

1. FAST-PATH: a keyword dictionary answers common topics (hVNC, kernel threads,
   MITRE ATT&CK) instantly, so the demo never stalls waiting for the LLM.
2. LLM: Qwen2.5-7B-Instruct at 4-bit with the LoRA adapter from
   ``results-mentor-7b/`` (device_map="auto" offloads to RAM if VRAM is tight),
   falling back to the bundled 3B if the 7B/adapter is unavailable.
   Loaded once per Streamlit session via ``st.cache_resource``.
"""

import gc
import os

import streamlit as st

MODEL_ID = "Qwen/Qwen2.5-3B-Instruct"
LOCAL_MODEL_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "models", "qwen2.5-3b-instruct"
)
MENTOR_7B_ID = "Qwen/Qwen2.5-7B-Instruct"
MENTOR_7B_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "models", "qwen2.5-7b-instruct"
)
ADAPTER_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "results-mentor-7b"
)


def _resolve_7b_source():
    """Prefer the self-contained local 7B folder; fall back to the HF cache."""
    if os.path.isfile(os.path.join(MENTOR_7B_DIR, "config.json")):
        return MENTOR_7B_DIR
    return MENTOR_7B_ID


def _resolve_model_source():
    """Prefer the self-contained local copy; fall back to the HF cache."""
    if os.path.isfile(os.path.join(LOCAL_MODEL_DIR, "config.json")):
        return LOCAL_MODEL_DIR
    return MODEL_ID

SYSTEM_PROMPT = (
    "You are VEIL, a friendly cybersecurity mentor teaching a student. "
    "Answer the exact question asked: define terms when asked 'what is X', "
    "give an analogy when asked for one, and explain reasoning when asked "
    "why or how. Use plain language and concrete examples. Keep answers "
    "under 3 sentences."
)

# (keyword, response) pairs in priority order — more specific keywords first so
# they win over broader substrings like "vnc". All matching is case-insensitive.
FAST_PATH = [
    (
        "hidden vnc",
        "Hidden VNC (hVNC) is a stealthy variant of VNC that controls a hidden virtual "
        "desktop instead of the victim's real screen, so the victim sees nothing while "
        "the attacker operates the machine. It's a favourite in banking-fraud and RAT "
        "campaigns and maps to MITRE T1219 (Remote Access Software).",
    ),
    (
        "hvnc",
        "hVNC (Hidden VNC) drives an invisible desktop session, so the attacker silently "
        "controls the machine while the victim keeps seeing a normal screen. It's common "
        "in banking-fraud and RAT campaigns and maps to MITRE T1219 (Remote Access Software).",
    ),
    (
        "kernel thread",
        "A kernel thread is a lightweight task the OS kernel runs internally (like kworker), "
        "with no user-space executable and a parent of PID 2 (kthreadd). So a process named "
        "'kworker' that owns a listening socket or has a real /proc/<pid>/exe is an impostor: "
        "a user-space backdoor masquerading as a kernel thread (T1036).",
    ),
    (
        "kworker",
        "kworker is a genuine Linux kernel worker thread, but attackers abuse the name to hide "
        "a user-space backdoor that opens a listening socket. In VEIL, a 'kworker' owning port "
        "45001 with a real executable is masquerading (T1036) and acting as remote access "
        "software (T1219).",
    ),
    (
        "t1036",
        "T1036 is MITRE ATT&CK 'Masquerading': an attacker names or styles their malware to "
        "look like a trusted process or file. In this project it shows up as a fake 'kworker' — "
        "a kernel-thread name used to disguise a user-space backdoor.",
    ),
    (
        "t1219",
        "T1219 is MITRE ATT&CK 'Remote Access Software': an attacker installs legitimate "
        "remote-control tools (VNC, AnyDesk, TeamViewer) to keep a foothold on the victim "
        "machine. The kworker finding's listening socket is exactly this kind of evidence.",
    ),
    (
        "mitre",
        "MITRE ATT&CK is a public knowledge base of adversary tactics and techniques, each with "
        "an ID like T1036 (Masquerading) or T1219 (Remote Access Software). Security tools map "
        "their detections to these IDs so analysts can describe attacks in a shared vocabulary.",
    ),
    (
        "socket",
        "A socket is an endpoint of a network connection, identified by an IP address and port. "
        "A kernel thread like kworker should never own a listening socket, so that combination "
        "is a strong anomaly signal.",
    ),
    (
        "vnc",
        "VNC is a protocol for viewing and controlling a remote desktop; a malicious copy lets an "
        "attacker silently operate a machine. Hidden VNC (hVNC) goes further by controlling an "
        "invisible desktop, so the victim never sees the attacker's activity.",
    ),
]

OFFLINE_REPLY = (
    "I can't reach the language model right now, but I can still explain the basics. "
    "Try asking about hVNC, kernel threads, or a specific MITRE technique like T1036."
)


# The canned FAST_PATH is only safe for direct definitional questions.
DEFINITION_MARKERS = (
    "what is", "what's", "what are", "what does", "explain", "define",
    "tell me about", "meaning of", "describe",
)

# Questions that need real reasoning — never answer these from the fast-path.
REASONING_MARKERS = (
    "analogy", "analogies", "example", "compare", "comparison", "difference",
    "versus", " vs ", "why", "how", "imagine", "metaphor", "scenario",
    "in simple terms", "eli5",
)


def fast_path_reply(text):
    """Answer definitional questions instantly; route everything else to the LLM.

    Only a direct "what is X / explain X" question is answered from the canned
    dictionary. Anything else (an analogy, a comparison, a follow-up) is a
    reasoning question and returns None so the model answers it — otherwise the
    mentor repeats the same definition and feels dumb.
    """
    t = (text or "").lower()
    if any(m in t for m in REASONING_MARKERS):
        return None
    if not any(m in t for m in DEFINITION_MARKERS):
        return None
    for keyword, response in FAST_PATH:
        if keyword in t:
            return response
    return None


def _load_mentor_model():
    """Load the 7B mentor (4-bit + LoRA adapter), falling back to the 3B."""
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from peft import PeftModel

    # Primary: Qwen2.5-7B-Instruct at 4-bit + the fine-tuned LoRA adapter.
    # device_map="auto" keeps everything on the GPU when it fits and offloads
    # layers to system RAM when it doesn't (the "offloading" path).
    if os.path.isfile(os.path.join(ADAPTER_DIR, "adapter_model.safetensors")):
        try:
            seven_b_source = _resolve_7b_source()
            tokenizer = AutoTokenizer.from_pretrained(seven_b_source)
            if tokenizer.pad_token is None:
                tokenizer.pad_token = tokenizer.eos_token
            bnb = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_compute_dtype=torch.bfloat16,
                bnb_4bit_use_double_quant=True,
            )
            base = AutoModelForCausalLM.from_pretrained(
                seven_b_source,
                quantization_config=bnb,
                device_map="auto",
                attn_implementation="eager",
            )
            model = PeftModel.from_pretrained(base, ADAPTER_DIR)
            model.eval()
            return model, tokenizer, "7b-4bit-adapter"
        except Exception:
            # 7B/adapter failed (OOM, not downloaded, ...) -> fall through to 3B.
            gc.collect()
            if torch.cuda.is_available():
                torch.cuda.empty_cache()

    # Fallback: the bundled 3B (bf16, or 4-bit if VRAM is tight).
    source = _resolve_model_source()
    tokenizer = AutoTokenizer.from_pretrained(source)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    try:
        model = AutoModelForCausalLM.from_pretrained(
            source,
            dtype=torch.bfloat16,
            device_map="auto",
            attn_implementation="eager",
        )
        mode = "3b-bf16"
    except Exception:
        # bf16 didn't fit or failed — retry at 4-bit.
        gc.collect()
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
        bnb = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.bfloat16,
            bnb_4bit_use_double_quant=True,
        )
        model = AutoModelForCausalLM.from_pretrained(
            source,
            quantization_config=bnb,
            device_map="auto",
            attn_implementation="eager",
        )
        mode = "3b-4bit"

    model.eval()
    return model, tokenizer, mode


@st.cache_resource(show_spinner="Loading the VEIL mentor model...")
def load_mentor():
    """Cached model loader. Returns (model, tokenizer, mode) or (None, None, err)."""
    try:
        return _load_mentor_model()
    except Exception as exc:  # download failed / offline / gated, etc.
        return None, None, f"unavailable: {exc}"


def generate(model, tokenizer, messages, max_new_tokens=180):
    """Run the model over a chat-message list and return the decoded reply."""
    import torch

    prompt = tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True
    )
    device = next(model.parameters()).device
    inputs = tokenizer(prompt, return_tensors="pt").to(device)
    with torch.no_grad():
        outputs = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            do_sample=True,
            temperature=0.7,
            top_p=0.9,
            pad_token_id=tokenizer.eos_token_id,
        )
    new_tokens = outputs[0][inputs["input_ids"].shape[1]:]
    return tokenizer.decode(new_tokens, skip_special_tokens=True).strip()


def mentor_reply(user_text, history=None):
    """Answer a student question. Returns (reply, source) where source is
    'fast', 'llm', 'offline', or 'llm-error'."""
    fast = fast_path_reply(user_text)
    if fast is not None:
        return fast, "fast"

    model, tokenizer, _mode = load_mentor()
    if model is None:
        return OFFLINE_REPLY, "offline"

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    if history:
        for m in history[-8:]:  # keep context bounded for the 8 GB card
            if isinstance(m, dict) and m.get("role") in ("user", "assistant"):
                messages.append({"role": m["role"], "content": m["content"]})
    messages.append({"role": "user", "content": user_text})

    try:
        reply = generate(model, tokenizer, messages)
    except Exception:
        reply = None
    if not reply:
        return OFFLINE_REPLY, "llm-error"
    return reply, "llm"
