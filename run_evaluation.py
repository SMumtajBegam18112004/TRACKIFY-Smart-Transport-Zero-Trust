from __future__ import annotations

import json

from app.main import run_evaluation_suite, seed_database, ensure_service_keys, train_isolation_forest

if __name__ == '__main__':
    ensure_service_keys()
    seed_database()
    train_isolation_forest()
    report = run_evaluation_suite()
    print(json.dumps(report, indent=2))
