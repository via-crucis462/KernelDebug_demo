"""Minimal OpenAI-compatible LLM client (DeepSeek default) with .env loading and mock mode."""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import paths


def load_dotenv(env_path: Path | None = None) -> dict[str, str]:
    env_path = env_path or (paths.ROOT / ".env")
    vals: dict[str, str] = {}
    if not env_path.exists():
        return vals
    for raw in env_path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


@dataclass
class LLMConfig:
    api_key: str
    base_url: str = "https://api.deepseek.com/v1"
    model: str = "deepseek-chat"
    temperature: float = 0.2
    max_tokens: int = 2048
    timeout: int = 90
    retries: int = 3

    @classmethod
    def from_env(cls) -> "LLMConfig":
        file_env = load_dotenv()

        def get(key: str, default: str = "") -> str:
            return os.environ.get(key) or file_env.get(key) or default

        base_url = get("LLM_BASE_URL", "https://api.deepseek.com/v1").rstrip("/")
        return cls(
            api_key=get("LLM_API_KEY", ""),
            base_url=base_url,
            model=get("LLM_MODEL", "deepseek-chat"),
        )


class LLMClient:
    def __init__(self, cfg: LLMConfig | None = None, cache_dir: Path | None = None):
        self.cfg = cfg or LLMConfig.from_env()
        self.cache_dir = cache_dir

    @property
    def has_key(self) -> bool:
        return bool(self.cfg.api_key)

    def chat(self, system: str, user: str, *, use_cache: bool = True) -> str:
        return self.chat_messages(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            use_cache=use_cache,
        )

    def chat_messages(self, messages: list[dict[str, str]], *, use_cache: bool = True) -> str:
        cache_file: Path | None = None
        if use_cache and self.cache_dir is not None:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(
                json.dumps([self.cfg.model, messages], ensure_ascii=False).encode()
            ).hexdigest()[:20]
            cache_file = self.cache_dir / f"{digest}.json"
            if cache_file.exists():
                return json.loads(cache_file.read_text())["content"]

        if not self.cfg.api_key:
            raise RuntimeError(
                "LLM_API_KEY is empty. Put LLM_API_KEY=<key> in .env or pass --mock for offline testing."
            )

        url = f"{self.cfg.base_url}/chat/completions"
        payload = json.dumps({
            "model": self.cfg.model,
            "messages": messages,
            "temperature": self.cfg.temperature,
            "max_tokens": self.cfg.max_tokens,
        }).encode("utf-8")

        last_err: Exception | None = None
        for attempt in range(1, self.cfg.retries + 1):
            req = urllib.request.Request(
                url,
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.cfg.api_key}",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.cfg.timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                content = body["choices"][0]["message"]["content"]
                if cache_file is not None:
                    cache_file.write_text(json.dumps({
                        "model": self.cfg.model,
                        "content": content,
                    }, ensure_ascii=False, indent=1))
                return content
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, KeyError) as exc:
                last_err = exc
                if isinstance(exc, urllib.error.HTTPError) and exc.code in (400, 401, 403):
                    raise RuntimeError(f"LLM HTTP {exc.code}: {exc.read().decode(errors='replace')}") from exc
                if attempt < self.cfg.retries:
                    time.sleep(1.5 * attempt)
        raise RuntimeError(f"LLM request failed after {self.cfg.retries} attempts: {last_err}")
