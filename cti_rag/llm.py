"""Fournisseurs LLM interchangeables : Ollama (local), API compatible OpenAI, ou extractif (sans LLM)."""
from __future__ import annotations

import os
import re

import requests


class OllamaLLM:
    def __init__(self, model: str, base_url: str = "http://localhost:11434", temperature: float = 0.1, max_tokens: int = 700,
                 seed: int | None = None, **_):
        self.model, self.base_url, self.temperature, self.max_tokens = model, base_url.rstrip("/"), temperature, max_tokens
        self.seed = seed

    def generate(self, system: str, user: str) -> str:
        r = requests.post(f"{self.base_url}/api/chat", timeout=300, json={
            "model": self.model,
            "stream": False,
            "options": {"temperature": self.temperature, "num_predict": self.max_tokens,
                        **({"seed": self.seed} if self.seed is not None else {})},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        r.raise_for_status()
        return r.json()["message"]["content"]


class OpenAICompatibleLLM:
    """OpenAI, Groq, Together, Mistral, LM Studio... tout endpoint /chat/completions."""

    def __init__(self, model: str, base_url: str | None = None, api_key_env: str = "OPENAI_API_KEY",
                 temperature: float = 0.1, max_tokens: int = 700, seed: int | None = None, **_):
        from openai import OpenAI
        self.seed = seed
        self.client = OpenAI(base_url=base_url or None, api_key=os.environ.get(api_key_env, "not-set"))
        self.model, self.temperature, self.max_tokens = model, temperature, max_tokens

    def generate(self, system: str, user: str) -> str:
        r = self.client.chat.completions.create(
            model=self.model, temperature=self.temperature, max_tokens=self.max_tokens,
            **({"seed": self.seed} if self.seed is not None else {}),
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        )
        return r.choices[0].message.content


class ExtractiveLLM:
    """Pas de génération : renvoie les phrases des sources les plus proches de la question, citées.
    Sert de référence (baseline) et permet de tester le pipeline sans modèle."""

    def __init__(self, **_):
        pass

    _W = re.compile(r"[a-z0-9][a-z0-9\-\.]{2,}")
    _STOP = set("the and for with that this from are les des une est pour dans par sur qui que quel quelle "
                "quelles quels comment avec faut-il".split())

    def generate(self, system: str, user: str) -> str:
        body_part, _, question = user.rpartition("QUESTION:")
        q_words = {w.strip(".") for w in self._W.findall(question.lower())} - self._STOP
        scored = []
        for m in re.finditer(r"\[S(\d+)\][^\n]*\n(.*?)(?=\n\[S\d+\]|\Z)", body_part, re.S):
            sid = m.group(1)
            body = re.sub(r"</?source>|&lt;/?\w+", "", m.group(2))
            lines = body.strip().split("\n")[1:] or [body]          # ignore la ligne-titre répétée
            for sent in re.split(r"(?<=[.!?])\s+|\n", " \n".join(lines)):
                words = {w.strip(".") for w in self._W.findall(sent.lower())}
                s = len(q_words & words)
                if s:
                    scored.append((s + 0.01 * int(sid == "1"), int(sid), sent.strip()))
        scored.sort(key=lambda x: (-x[0], x[1]))
        out = [f"{t} [S{sid}]" for _, sid, t in scored[:3]]
        return "\n".join(out) or "Je ne sais pas d'après les sources fournies."


def get_llm(cfg: dict):
    provider = cfg.get("provider", "ollama")
    kwargs = {k: v for k, v in cfg.items() if k != "provider"}
    if provider == "ollama":
        return OllamaLLM(**kwargs)
    if provider == "openai":
        return OpenAICompatibleLLM(**kwargs)
    return ExtractiveLLM()
