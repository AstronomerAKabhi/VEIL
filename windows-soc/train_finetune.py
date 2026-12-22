#!/usr/bin/env python3
"""QLoRA fine-tune an instruct LLM on the detector-findings dataset.

Runs LOCALLY on Windows with an NVIDIA GPU (target: RTX 5060, 8GB VRAM).

Fine-tunes `meta-llama/Llama-3.2-1B-Instruct` (gated) with 4-bit NF4
quantization (bitsandbytes) + PEFT/LoRA, saves only the LoRA adapter and the
tokenizer to ./results.

Requirements (Windows):
    - Python 3.10+ with a CUDA-enabled PyTorch build (RTX 50-series needs a
      recent torch, e.g. cu126+).
    - bitsandbytes >= 0.45 with Windows/Blackwell (sm_120) support:
          pip install bitsandbytes>=0.45
    - Hugging Face login for the gated Llama-3.2-1B model (accept the license
      at huggingface.co/meta-llama/Llama-3.2-1B-Instruct first):
          huggingface-cli login

Usage:
    python train_finetune.py
"""
import json
import os

import torch
from datasets import Dataset
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    BitsAndBytesConfig,
)
from peft import LoraConfig, TaskType, get_peft_model
from trl import SFTConfig, SFTTrainer

# Gated (requires HF token + accepted license).
MODEL_ID = "meta-llama/Llama-3.2-1B-Instruct"

DATASET_PATH = "dataset.json"
OUTPUT_DIR = "./results"
MAX_SEQ_LENGTH = 512


def main():
    print(f"CUDA available: {torch.cuda.is_available()}")
    if torch.cuda.is_available():
        print(f"Device: {torch.cuda.get_device_name(0)} "
              f"(compute capability {torch.cuda.get_device_capability(0)})")

    # 4-bit NF4 quantization (QLoRA) via bitsandbytes.
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
        bnb_4bit_use_double_quant=True,
    )


    token = os.environ.get("HF_TOKEN")

    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, use_fast=True, token=token)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        quantization_config=bnb_config,
        device_map="auto",
        token=token,
        # "eager" = standard PyTorch attention; no FlashAttention on Windows.
        attn_implementation="eager",
    )

    lora_config = LoraConfig(
        r=16,
        lora_alpha=32,
        lora_dropout=0.05,
        bias="none",
        task_type=TaskType.CAUSAL_LM,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        records = json.load(f)
    dataset = Dataset.from_list(records)
    print(f"Loaded {len(dataset)} examples from {DATASET_PATH}")

    def formatting_func(example):
        messages = [
            {
                "role": "user",
                "content": example["instruction"] + "\n\n" + example["input"],
            },
            {"role": "assistant", "content": example["output"]},
        ]
        return tokenizer.apply_chat_template(messages, tokenize=False)

    training_args = SFTConfig(
        output_dir=OUTPUT_DIR,
        max_length=MAX_SEQ_LENGTH,
        per_device_train_batch_size=4,
        gradient_accumulation_steps=4,
        num_train_epochs=15,
        learning_rate=2e-4,
        bf16=True,
        fp16=False,  # bf16/fp32 only; avoids CPU fallback issues on Windows
        logging_steps=10,
        save_strategy="epoch",
        save_total_limit=2,  # keep only the last 2 checkpoints to avoid disk bloat
        report_to="none",
    )

    trainer = SFTTrainer(
        model=model,
        args=training_args,
        train_dataset=dataset,
        processing_class=tokenizer,
        formatting_func=formatting_func,
    )
    trainer.train()

    # Save the LoRA adapter (not the base model) plus the tokenizer.
    trainer.save_model(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)

    print("Training complete. Adapter saved to ./results")


if __name__ == "__main__":
    main()
