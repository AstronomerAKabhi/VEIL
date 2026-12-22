#!/usr/bin/env python3
"""Load the fine-tuned LoRA adapter and generate a JSON verdict for a security finding.

Loads the base model in 4-bit NF4 (bitsandbytes, matching training numerics;
falls back to fp16 on GPU or fp32 CPU), attaches the LoRA adapter from
./results, and generates a JSON response with `explanation`, `proposed_rule`,
and `mitre_tag` keys.

Usage:
    python run_inference.py '{"check":"A","process_name":"kworker","port":45001,"evidence":"..."}'
"""
import ast
import json
import re
import sys

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

MODEL_ID = "meta-llama/Llama-3.2-1B-Instruct"
ADAPTER_PATH = "./results"
INSTRUCTION = "Analyze this endpoint finding and return a JSON object with 'explanation', 'proposed_rule', and 'mitre_tag'."
MAX_NEW_TOKENS = 150
TEMPERATURE = 0.1


def strip_and_parse(text):
    """Strip markdown code fences and parse the model output as JSON.

    Returns the parsed object, or None if the output is not valid JSON.
    """
    text = text.strip()
    text = re.sub(r"^```[a-zA-Z]*\s*", "", text)
    text = re.sub(r"\s*```\s*$", "", text)
    text = text.strip()
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        pass
    # Fallback: extract the outermost {...} if extra prose surrounds it.
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except (json.JSONDecodeError, ValueError):
            pass
    return None


def normalize_keys(obj):
    """Map common model abbreviations to the training-schema key names.

    The model is fine-tuned to emit `{"explanation": ..., "proposed_rule": ...,
    "mitre_tag": ...}` but occasionally shortens keys or omits the MITRE tag.
    Normalize aliases and default a missing `mitre_tag` to "Unknown" instead of
    crashing.
    """
    if not isinstance(obj, dict):
        return obj
    if "proposed_rule" not in obj:
        for alias in ("rule", "detection_rule", "proposedRule"):
            if alias in obj:
                obj["proposed_rule"] = obj.pop(alias)
                break
    if "mitre_tag" not in obj:
        for alias in ("mitre", "mitre_id", "attack_technique", "technique"):
            if alias in obj:
                obj["mitre_tag"] = obj.pop(alias)
                break
    if "mitre_tag" not in obj:
        obj["mitre_tag"] = "Unknown"
    return obj


def parse_finding(raw):
    """Parse the finding argument, tolerating Python-style single quotes.

    Returns the parsed value, or None if it is neither valid JSON nor a valid
    Python literal (e.g. ``{'check': 'A'}``).
    """
    raw = raw.strip()
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        val = ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return None
    # cmd.exe passes ' literally, so '{"a":"b"}' arrives with the quotes still
    # attached; ast.literal_eval turns that into the inner string — retry on it.
    if isinstance(val, str) and val.strip() != raw:
        return parse_finding(val)
    return val


def load_model():
    use_cuda = torch.cuda.is_available()
    device = "cuda" if use_cuda else "cpu"

    common = dict(attn_implementation="eager", local_files_only=True)

    if use_cuda:
        try:
            from transformers import BitsAndBytesConfig

            bnb = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_compute_dtype=torch.bfloat16,
                bnb_4bit_use_double_quant=True,
            )
            base = AutoModelForCausalLM.from_pretrained(
                MODEL_ID, quantization_config=bnb, device_map="auto", **common
            )
        except Exception as exc:  # bitsandbytes/4-bit unavailable -> fp16 fallback
            print(f"[warn] 4-bit load failed ({exc}); falling back to fp16", file=sys.stderr)
            base = AutoModelForCausalLM.from_pretrained(
                MODEL_ID, dtype=torch.float16, device_map="auto", **common
            )
    else:
        print("[warn] CUDA not available; using CPU (fp32)", file=sys.stderr)
        base = AutoModelForCausalLM.from_pretrained(
            MODEL_ID, dtype=torch.float32, **common
        )

    model = PeftModel.from_pretrained(base, ADAPTER_PATH)
    model.eval()
    return model, device


def main():
    if len(sys.argv) < 2:
        print("Usage: python run_inference.py '<finding-json>'", file=sys.stderr)
        sys.exit(2)

    finding_raw = sys.argv[1].strip()
    finding = parse_finding(finding_raw)
    if not isinstance(finding, dict):
        print(
            "Error: could not parse the finding argument as a JSON object.\n"
            f"  Received: {finding_raw!r}\n"
            '  Use double-quoted JSON: python run_inference.py \'{"check":"A","process_name":"kworker","port":45001}\'\n'
            "  (single-quoted Python-dict style is also accepted)",
            file=sys.stderr,
        )
        sys.exit(2)
    # Re-serialize to canonical JSON so the prompt matches the training format.
    finding_raw = json.dumps(finding)

    tokenizer = AutoTokenizer.from_pretrained(ADAPTER_PATH, clean_up_tokenization_spaces=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model, device = load_model()

    messages = [{"role": "user", "content": INSTRUCTION + "\n\n" + finding_raw}]
    prompt = tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True
    )

    inputs = tokenizer(prompt, return_tensors="pt").to(device)

    gen_kwargs = dict(
        max_new_tokens=MAX_NEW_TOKENS,
        do_sample=True,
        temperature=TEMPERATURE,
        eos_token_id=tokenizer.eos_token_id,
    )
    if tokenizer.pad_token_id is not None:
        gen_kwargs["pad_token_id"] = tokenizer.pad_token_id

    torch.manual_seed(0)
    with torch.no_grad():
        outputs = model.generate(**inputs, **gen_kwargs)

    new_tokens = outputs[0][inputs["input_ids"].shape[1]:]
    raw = tokenizer.decode(new_tokens, skip_special_tokens=True).strip()

    result = strip_and_parse(raw)
    if result is None:
        print(f"Error: model output is not valid JSON. Raw output:\n{raw}", file=sys.stderr)
        sys.exit(1)

    result = normalize_keys(result)
    if not isinstance(result, dict) or "explanation" not in result or "proposed_rule" not in result:
        print("[warn] output JSON is missing 'explanation'/'proposed_rule' keys", file=sys.stderr)

    # Highlight the MITRE tag on its own line, then emit the JSON to stdout.
    print(f"MITRE ATT&CK: {result.get('mitre_tag', 'Unknown')}", file=sys.stderr)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
