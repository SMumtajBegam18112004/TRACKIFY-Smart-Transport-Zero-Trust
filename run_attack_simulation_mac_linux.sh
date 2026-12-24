#!/usr/bin/env bash
.venv/bin/python -m uvicorn attack_console.main:app --reload --port 8081
