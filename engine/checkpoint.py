#!/usr/bin/env python3
"""Neva Checkpoint Manager"""

import json
from pathlib import Path


class CheckpointManager:
    def __init__(self, filepath):
        self.filepath = Path(filepath)
        self.state = {}
        self.load()

    def load(self):
        if self.filepath.exists():
            try:
                with open(self.filepath, "r", encoding="utf-8") as f:
                    self.state = json.load(f)
            except Exception:
                self.state = {}
        else:
            self.state = {}

    def is_done(self, stage_name):
        return self.state.get(stage_name, {}).get("completed", False)

    def mark_done(self, stage_name, details=None):
        if stage_name not in self.state:
            self.state[stage_name] = {}
        self.state[stage_name]["completed"] = True
        if details:
            self.state[stage_name].update(details)
        self.save()

    def save(self):
        with open(self.filepath, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=2)

    def reset(self):
        self.state = {}
        if self.filepath.exists():
            self.filepath.unlink()
