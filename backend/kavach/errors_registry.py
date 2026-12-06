"""Generated from backend/errors.json by backend/scripts/gen_errors.py. Do not edit."""

from typing import Any, Literal

ErrorCode = Literal["VALIDATION_FAILED", "NOT_FOUND", "METHOD_NOT_ALLOWED", "CONFLICT", "PAYLOAD_TOO_LARGE", "RATE_LIMITED", "UPSTREAM_FAILED", "SERVICE_UNAVAILABLE", "NOT_IMPLEMENTED", "INTERNAL", "LOCAL_TOKEN_INVALID", "PROJECT_NOT_FOUND", "ENDPOINT_NOT_FOUND", "FINDING_NOT_FOUND", "FIX_NOT_FOUND", "BASELINE_NOT_FOUND", "UNSUPPORTED_LANGUAGE", "PARSE_FAILED", "INVALID_POLICY", "NO_TEMPLATE_FOR_RULE", "ILLEGAL_TRANSITION", "GUARD_FAILED", "PATCH_NOT_APPLICABLE", "PATCH_CONFLICT", "STALE_BASE", "BASELINE_NOT_READY", "WATCH_ALREADY_RUNNING", "WATCH_NOT_RUNNING", "PROXY_ALREADY_RUNNING", "PROXY_NOT_RUNNING"]

REGISTRY: dict[str, dict[str, Any]] = {'VALIDATION_FAILED': {'status': 422, 'message': 'Request validation failed'},
 'NOT_FOUND': {'status': 404, 'message': 'Resource not found'},
 'METHOD_NOT_ALLOWED': {'status': 405, 'message': 'Method not allowed'},
 'CONFLICT': {'status': 409, 'message': 'Resource already exists or state conflict'},
 'PAYLOAD_TOO_LARGE': {'status': 413, 'message': 'Payload exceeds the configured size limit'},
 'RATE_LIMITED': {'status': 429, 'message': 'Too many requests', 'retryable': True},
 'UPSTREAM_FAILED': {'status': 502, 'message': 'The proxied upstream failed', 'retryable': True},
 'SERVICE_UNAVAILABLE': {'status': 503,
                         'message': 'Service temporarily unavailable',
                         'retryable': True},
 'NOT_IMPLEMENTED': {'status': 501, 'message': 'Endpoint not implemented yet'},
 'INTERNAL': {'status': 500, 'message': 'Unexpected error'},
 'LOCAL_TOKEN_INVALID': {'status': 401, 'message': 'Missing or invalid local control token'},
 'PROJECT_NOT_FOUND': {'status': 404, 'message': 'Project not found'},
 'ENDPOINT_NOT_FOUND': {'status': 404, 'message': 'Endpoint not found'},
 'FINDING_NOT_FOUND': {'status': 404, 'message': 'Finding not found'},
 'FIX_NOT_FOUND': {'status': 404, 'message': 'No fix suggestion available for this finding'},
 'BASELINE_NOT_FOUND': {'status': 404, 'message': 'No baseline for this endpoint yet'},
 'UNSUPPORTED_LANGUAGE': {'status': 422, 'message': 'Only TypeScript and Python are supported'},
 'PARSE_FAILED': {'status': 422, 'message': 'Source file could not be parsed'},
 'INVALID_POLICY': {'status': 422, 'message': 'Policy file is invalid'},
 'NO_TEMPLATE_FOR_RULE': {'status': 422, 'message': 'No fix template exists for this rule'},
 'ILLEGAL_TRANSITION': {'status': 409, 'message': 'That state change is not allowed'},
 'GUARD_FAILED': {'status': 409, 'message': 'A precondition for this state change is not met'},
 'PATCH_NOT_APPLICABLE': {'status': 409, 'message': 'The fix template does not apply to this code'},
 'PATCH_CONFLICT': {'status': 409, 'message': 'The patch no longer applies cleanly'},
 'STALE_BASE': {'status': 409, 'message': 'The file changed since the fix was generated'},
 'BASELINE_NOT_READY': {'status': 409, 'message': 'Baseline is still learning'},
 'WATCH_ALREADY_RUNNING': {'status': 409,
                           'message': 'A watcher is already running for this project'},
 'WATCH_NOT_RUNNING': {'status': 409, 'message': 'No watcher is running for this project'},
 'PROXY_ALREADY_RUNNING': {'status': 409, 'message': 'The proxy is already running'},
 'PROXY_NOT_RUNNING': {'status': 409, 'message': 'The proxy is not running'}}
