# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Reports a setup section's progress: its stage (stages.yml) and the task at
work, one line each time a task starts.

Ansible's own output hides unchanged tasks, so it names a task only once it
has ended. These lines name it as it starts. They go to the screen only, never
to the setup log, and only when FUNHAU5_PROGRESS names the section: the
Midway's root runner sets it; a run from a shell stays as it was.
"""

import json
import os
import re
import time

import yaml
from ansible.plugins.callback import CallbackBase

DOCUMENTATION = """
name: funhau5_progress
type: notification
short_description: Reports a setup section's stage and task
description:
  - Prints a line for the Midway's root runner each time a task starts.
requirements:
  - The environment variable FUNHAU5_PROGRESS, naming the section.
"""

# How a report starts (the runner looks for it).
MARK = "funhau5-progress "
STAGES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "stages.yml")
_TASK_FILE = re.compile(r"/roles/([^/]+)/tasks/(.+)\.ya?ml(?::\d+)?$")


def load_stages(path, section):
    """The section's stages, in order: [(task file, name)]."""
    with open(path, encoding="utf-8") as f:
        groups = (yaml.safe_load(f) or {}).get(section) or []
    return [(where, name) for group in groups for where, names in group.items() for name in names]


def task_file(path):
    """A task's file as stages.yml writes it: firewall/main."""
    found = _TASK_FILE.search((path or "").replace("\\", "/"))
    return f"{found.group(1)}/{found.group(2)}" if found else ""


def names(stage, task):
    """True if the stage's name is the task's, or all of it before " (...)"."""
    return task == stage or task.startswith(f"{stage} (")


class Tracker:
    """Where a section stands. It only ever moves forward: a stage whose task
    never comes (nothing to build) is passed when a later one starts."""

    def __init__(self, stages):
        self.stages = stages
        self.stage = 0  # 1 for the first; 0 before it
        self.since = None

    def start(self, where, task, now):
        for number, (stage_file, name) in enumerate(self.stages[self.stage :], self.stage + 1):
            if stage_file == where and names(name, task):
                self.stage, self.since = number, now
                break
        if self.since is None:
            self.since = now
        return {
            "stage": self.stage,
            "stages": len(self.stages),
            "name": self.stages[self.stage - 1][1] if self.stage else "Getting ready",
            "since": round(self.since, 1),
            "task": task[:200],
        }


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "notification"
    CALLBACK_NAME = "funhau5_progress"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self):
        super().__init__()
        section = os.environ.get("FUNHAU5_PROGRESS")
        self.disabled = not section
        self._tracker = Tracker(load_stages(STAGES, section)) if section else None

    def v2_playbook_on_task_start(self, task, is_conditional):
        # Ansible stops the whole run at a plugin's error: without its reports,
        # setup must still go on.
        try:
            report = self._tracker.start(
                task_file(task.get_path()), (task.name or task.action or "").strip(), time.time()
            )
            self._display.display(MARK + json.dumps(report), screen_only=True)
        except Exception:
            self.disabled = True

    def v2_playbook_on_handler_task_start(self, task):
        self.v2_playbook_on_task_start(task, False)
