from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.main import app, issue_service_token

client = TestClient(app)


def admin_headers() -> dict[str, str]:
    response = client.post('/api/login', json={'email': 'admin@trackify.in', 'password': 'admin123'})
    assert response.status_code == 200
    return {'Authorization': f"Bearer {response.json()['token']}"}


def test_health() -> None:
    response = client.get('/health')
    assert response.status_code == 200
    assert response.json()['status'] == 'ok'


def test_admin_login() -> None:
    response = client.post('/api/login', json={'email': 'admin@trackify.in', 'password': 'admin123'})
    assert response.status_code == 200
    assert response.json()['user']['role'] == 'admin'


def test_invalid_login_rejected() -> None:
    response = client.post('/api/login', json={'email': 'admin@trackify.in', 'password': 'wrong'})
    assert response.status_code == 401


def test_valid_service_request_allowed() -> None:
    headers = admin_headers()
    request_id = f'test-{uuid.uuid4().hex}'
    token = issue_service_token('driver-service', 'gps-service', 'update_location', request_id)
    response = client.post('/api/security/gateway', headers={**headers, 'X-Service-Token': token}, json={'target_service': 'gps-service', 'action': 'update_location', 'request_id': request_id, 'payload_size': 128})
    assert response.status_code == 200
    assert response.json()['decision'] == 'ALLOWED'


def test_lateral_movement_blocked() -> None:
    headers = admin_headers()
    request_id = f'test-{uuid.uuid4().hex}'
    token = issue_service_token('gps-service', 'payment-service', 'export_payments', request_id)
    response = client.post('/api/security/gateway', headers={**headers, 'X-Service-Token': token}, json={'target_service': 'payment-service', 'action': 'export_payments', 'request_id': request_id, 'payload_size': 128})
    assert response.status_code == 403
    body = response.json()['detail']
    assert body['decision'] == 'BLOCKED'
    assert body['lateral_movement'] is True


def test_replay_is_rejected() -> None:
    headers = admin_headers()
    request_id = f'test-{uuid.uuid4().hex}'
    token = issue_service_token('driver-service', 'gps-service', 'update_location', request_id)
    payload = {'target_service': 'gps-service', 'action': 'update_location', 'request_id': request_id, 'payload_size': 128}
    first = client.post('/api/security/gateway', headers={**headers, 'X-Service-Token': token}, json=payload)
    second = client.post('/api/security/gateway', headers={**headers, 'X-Service-Token': token}, json=payload)
    assert first.json()['decision'] == 'ALLOWED'
    assert second.status_code == 403
    assert second.json()['detail']['decision'] == 'BLOCKED'
    assert 'Replay' in second.json()['detail']['reason']


def test_real_ml_prediction() -> None:
    headers = admin_headers()
    response = client.post('/api/ml/analyze', headers=headers, json={'source_service': 'gps-service', 'target_service': 'payment-service', 'action': 'export_payments', 'request_rate': 1200, 'payload_kb': 12000, 'hour_of_day': 2, 'failed_attempts': 30, 'device_trust': 0.1, 'token_age_seconds': 5000})
    assert response.status_code == 200
    body = response.json()
    assert body['model'] == 'Isolation Forest'
    assert body['prediction'] == 'ANOMALY'
    assert body['risk_level'] == 'CRITICAL'


def test_evaluation_suite_meets_latency_target() -> None:
    headers = admin_headers()
    response = client.post('/api/evaluation/run', headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body['performance']['p95_ms'] <= 15
    assert body['zero_trust']['lateral_movement']['rate'] == 1
    assert body['evidence']['valid'] is True
