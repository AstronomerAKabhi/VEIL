#!/usr/bin/env python3
"""Fine-tune Qwen2.5-7B-Instruct as the VEIL mentor (standard PEFT + bitsandbytes QLoRA).

Memory-safe for an 8 GB VRAM / 16 GB RAM laptop (RTX 50-series):
  - 4-bit NF4 base model via bitsandbytes (loads from the local folder, no network)
  - LoRA r=16 on q/k/v/o + gate/up/down
  - per_device_train_batch_size=1 x gradient_accumulation_steps=8 (effective 8)
  - max_seq_length=512 + gradient checkpointing
  - paged 8-bit AdamW (optimizer state offloaded to system RAM)

Loads the base model from ``models/qwen2.5-7b-instruct/``.

Usage:
    .venv/Scripts/python.exe train_mentor_7b.py
"""

import os

import torch
from datasets import load_dataset
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from trl import SFTConfig, SFTTrainer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models", "qwen2.5-7b-instruct")
DATASET_PATH = os.path.join(BASE_DIR, "mentor_dataset.json")
OUTPUT_DIR = os.path.join(BASE_DIR, "results-mentor-7b")
MAX_SEQ_LENGTH = 512

# Byte-identical to mentor_brain.py so inference matches training.
SYSTEM_PROMPT = (
    "You are VEIL, a friendly cybersecurity mentor teaching a student. "
    "Answer the exact question asked: define terms when asked 'what is X', "
    "give an analogy when asked for one, and explain reasoning when asked "
    "why or how. Use plain language and concrete examples. Keep answers "
    "under 3 sentences."
)


def main():
    print(f"CUDA available: {torch.cuda.is_available()}")
    if torch.cuda.is_available():
        print(
            f"Device: {torch.cuda.get_device_name(0)} "
            f"(compute capability {torch.cuda.get_device_capability(0)})"
        )

    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
        bnb_4bit_use_double_quant=True,
    )

    tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    model = AutoModelForCausalLM.from_pretrained(
        MODEL_DIR,
        quantization_config=bnb,
        device_map="auto",
        attn_implementation="eager",
    )

    # Enable gradient checkpointing + input grads (required for PEFT on a 4-bit base).
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)

    model = get_peft_model(
        model,
        LoraConfig(
            r=16,
            lora_alpha=32,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=[
                "q_proj", "k_proj", "v_proj", "o_proj",
                "gate_proj", "up_proj", "down_proj",
            ],
        ),
    )
    model.print_trainable_parameters()

    def formatting_func(example):
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": example["instruction"]},
            {"role": "assistant", "content": example["output"]},
        ]
        return tokenizer.apply_chat_template(messages, tokenize=False)

    dataset = load_dataset("json", data_files=DATASET_PATH, split="train")
    print(f"Loaded {len(dataset)} mentor examples from {DATASET_PATH}")

    args = SFTConfig(
        output_dir=OUTPUT_DIR,
        max_length=MAX_SEQ_LENGTH,
        per_device_train_batch_size=1,
        gradient_accumulation_steps=8,  # effective batch size 8
        num_train_epochs=3,
        learning_rate=2e-4,
        warmup_steps=10,
        logging_steps=1,
        save_strategy="epoch",
        save_total_limit=2,  # keep only the last 2 checkpoints
        report_to="none",
        optim="adamw_torch",  # plain fp32 AdamW (LoRA optimizer state is tiny)
        weight_decay=0.01,
        save_only_model=True,  # skip optimizer state in checkpoints
        lr_scheduler_type="linear",
        seed=42,
        bf16=True,
        fp16=False,
    )

    trainer = SFTTrainer(
        model=model,
        args=args,
        train_dataset=dataset,
        processing_class=tokenizer,
        formatting_func=formatting_func,
    )
    # Only resume when a real checkpoint exists — resuming with none raises
    # "Can't find a valid checkpoint at ..." and kills a fresh run.
    checkpoints = []
    if os.path.isdir(OUTPUT_DIR):
        checkpoints = sorted(
            d for d in os.listdir(OUTPUT_DIR)
            if d.startswith("checkpoint-") and os.path.isdir(os.path.join(OUTPUT_DIR, d))
        )
    if checkpoints:
        print(f"Resuming from checkpoint: {checkpoints[-1]}")
        trainer.train(resume_from_checkpoint=os.path.join(OUTPUT_DIR, checkpoints[-1]))
    else:
        print("No checkpoint found — starting a fresh run.")
        trainer.train()

    # Save the LoRA adapter (small) + tokenizer — NOT the 15 GB base model.
    trainer.save_model(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)
    print(f"Training complete. Adapter + tokenizer saved to {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
