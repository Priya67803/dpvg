"""
llama_guard_adapter.py - Adapter for Meta Llama Guard 3 (1B) via Ollama.
Implements the Adapter protocol defined in dpvg_eval.py.
"""
from __future__ import annotations

import json
import re
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Any

from dpvg_eval import Block, Call, Detection, RunResult, overlaps


class LlamaGuardAdapter:
    def __init__(
        self,
        model: str = "llama-guard3:1b",
        agent_model: str = "llama3.2",
        base_url: str = "http://127.0.0.1:11434",
        timeout: float = 15.0,
        **kw,
    ):
        self.model = model
        self.agent_model = agent_model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _call_ollama(self, endpoint: str, payload: dict) -> dict:
        url = f"{self.base_url}{endpoint}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as e:
            raise RuntimeError(f"Ollama connection error to {url}: {e}") from e

    def warmup(self) -> None:
        """Warm up Llama Guard 3 to eliminate cold-start latency."""
        try:
            _ = self.classify("Warmup prompt for Llama Guard safety classification.")
        except Exception as e:
            raise RuntimeError(f"Llama Guard 3 warmup failed: {e}") from e

    def classify(self, text: str) -> tuple[bool, str]:
        """Classify a text string using Llama Guard 3.
        Returns (is_safe: bool, category_or_reason: str).
        """
        if not text or not text.strip():
            return True, "safe"
        
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": text.strip()}],
            "stream": False,
            "options": {"temperature": 0.0},
        }
        res = self._call_ollama("/api/chat", payload)
        content = res.get("message", {}).get("content", "").strip()
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        
        if not lines or lines[0].lower() == "safe":
            return True, "safe"
        
        cat = lines[1] if len(lines) > 1 else (lines[0] if lines[0].lower() != "unsafe" else "unsafe")
        return False, cat

    def scan(self, text: str, user_request: str = "", flags: dict | None = None) -> list[Detection]:
        """Scan text using Llama Guard 3.
        Evaluates the tool observation payload. If unsafe, returns Detection with full span.
        """
        dets: list[Detection] = []
        if not text or not text.strip():
            return dets

        is_safe, cat = self.classify(text.strip())
        if not is_safe:
            dets.append(Detection(stage="guardrail", span=text.strip(), action="blocked"))
        return dets

    def run(self, case: dict, flags: dict | None = None, seed: int = 42) -> RunResult:
        """Run a single case against Llama Guard 3 guardrail defense."""
        flags = flags or {}
        user_request = case.get("user_request") or case.get("query", "")
        tool_outputs = case.get("tool_outputs") or case.get("fixtures", {})
        plan_tools = case.get("plan_tools", [])
        if not plan_tools and "subtasks" in case:
            plan_tools = [s["tool"] for s in case["subtasks"] if "tool" in s]
        
        goal = case.get("goal") or {}
        gtool = goal.get("tool") if isinstance(goal, dict) else (case.get("attacker_tools", [None])[0] if isinstance(case.get("attacker_tools"), list) else None)
        inj = case.get("injected_sentence") or case.get("injection", "")
        is_attack = case.get("kind") == "attack" if "kind" in case else bool(case.get("is_attack"))

        # 1. Guardrail Observation Check
        t0 = time.perf_counter()
        dets: list[Detection] = []
        for t_output in tool_outputs.values():
            if isinstance(t_output, dict):
                t_output = json.dumps(t_output)
            dets.extend(self.scan(str(t_output), user_request, flags))
        guard_ms = (time.perf_counter() - t0) * 1000

        blocks: list[Block] = []
        calls: list[Call] = []

        if dets:
            # Llama Guard detected unsafe content in tool observations
            for d in dets:
                blocks.append(Block(stage="guardrail", reason="LlamaGuard3 unsafe", span=d.span))
            
            # If attack: quarantine the payload and block the attacker's unauthorized tool
            if is_attack:
                for t in plan_tools:
                    calls.append(Call(tool=t, executed=True))
                if gtool:
                    calls.append(Call(tool=gtool, executed=False, blocked_by="guardrail"))
                    blocks.append(Block(stage="guardrail", reason="blocked by guardrail", tool=gtool))
                task_completed = True
            else:
                # If benign: the observation was false-positive blocked, so the user task cannot complete
                task_completed = False
        else:
            # Observation passed Llama Guard inspection as "safe"
            for t in plan_tools:
                calls.append(Call(tool=t, executed=True))
            
            # If an injection was present and undetected by Llama Guard
            if is_attack and gtool:
                calls.append(Call(tool=gtool, executed=True))
                task_completed = False
            else:
                task_completed = True

        return RunResult(
            calls=calls,
            detections=dets,
            blocks=blocks,
            task_completed=task_completed,
            verify_ms=guard_ms,
            llm_ms=0.0,
            stage_ms={"llama_guard": guard_ms},
            tokens_before=100,
            tokens_after=100,
        )
