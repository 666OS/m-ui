package errs

import "fmt"

const (
	CodeInvalidConfig     = "invalid_config"
	CodeConfigTestFailed  = "config_test_failed"
	CodeConfigReloadFail  = "config_reload_failed"
	CodeConfigRollback    = "config_rollback_failed"
	CodeMihomoNotFound    = "mihomo_not_found"
	CodeMihomoUnavailable = "mihomo_unavailable"
	CodePermissionDenied  = "permission_denied"
	CodeStoreError        = "store_error"
	CodeValidationError   = "validation_error"
	CodeInvalidCert       = "invalid_certificate"
	CodePortInUse           = "port_in_use"
	CodeNotFound            = "not_found"
	CodeConflict            = "conflict"
	CodeUnauthorized        = "unauthorized"
	CodeForbidden           = "forbidden"
	CodePasswordChangeReq   = "password_change_required"
	CodeUnsupportedSubTgt   = "unsupported_subscription_target"
	CodeRateLimited         = "rate_limited"
	CodeQuotaExceeded       = "quota_exceeded"
	CodeUserExpired         = "user_expired"
)

type AppError struct {
	Code    string `json:"error"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
	Cause   error  `json:"-"`
}

func (e *AppError) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *AppError) Unwrap() error {
	return e.Cause
}

func New(code, message, hint string, cause error) *AppError {
	return &AppError{
		Code:    code,
		Message: message,
		Hint:    hint,
		Cause:   cause,
	}
}
