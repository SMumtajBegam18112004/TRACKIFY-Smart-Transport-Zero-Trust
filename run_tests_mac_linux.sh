#!/usr/bin/env sh
set -eu
python -m pytest -q
python run_evaluation.py
