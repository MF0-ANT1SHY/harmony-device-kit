from __future__ import annotations

from enum import Enum


class ContractErrorCode(str, Enum):
    UNSUPPORTED_CAPABILITY = "unsupported_capability"
    UNKNOWN_OUTCOME = "unknown_outcome"
    TIMEOUT = "timeout"
    CONNECTION_FAILED = "connection_failed"
    INVALID_STATE = "invalid_state"
    PRECONDITION_FAILED = "precondition_failed"
    RESOURCE_UNAVAILABLE = "resource_unavailable"
    OPERATION_FAILED = "operation_failed"


class ContractError(RuntimeError):
    def __init__(
        self,
        code: ContractErrorCode,
        operation: str,
        detail: str = "",
        *,
        cause: BaseException | None = None,
        cleanup_error: BaseException | None = None,
    ) -> None:
        self.code = code
        self.operation = operation
        self.detail = detail
        self.cause = cause
        self.cleanup_error = cleanup_error
        msg = f"{code.value} during {operation}"
        if detail:
            msg = f"{msg}: {detail}"
        if cleanup_error is not None:
            msg = f"{msg} (cleanup error: {cleanup_error})"
        super().__init__(msg)
        if cause is not None:
            self.__cause__ = cause

    def with_cleanup_error(self, cleanup_error: BaseException) -> ContractError:
        self.cleanup_error = cleanup_error
        return self


class UnsupportedCapabilityError(ContractError):
    def __init__(
        self,
        capability: str,
        operation: str,
        detail: str = "",
        *,
        cause: BaseException | None = None,
    ) -> None:
        self.capability = capability
        super().__init__(
            ContractErrorCode.UNSUPPORTED_CAPABILITY,
            operation,
            detail or f"capability {capability} is not supported",
            cause=cause,
        )


class UnknownOutcomeError(ContractError):
    outcome_unknown: bool = True

    def __init__(
        self,
        operation: str,
        detail: str = "",
        *,
        code: ContractErrorCode = ContractErrorCode.UNKNOWN_OUTCOME,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(code, operation, detail, cause=cause)


class OperationTimeoutError(UnknownOutcomeError):
    def __init__(
        self,
        operation: str,
        timeout_s: float,
        detail: str = "",
        *,
        cause: BaseException | None = None,
    ) -> None:
        self.timeout_s = timeout_s
        msg = f"timed out after {timeout_s:.2f}s"
        if detail:
            msg = f"{msg}: {detail}"
        super().__init__(
            operation,
            msg,
            code=ContractErrorCode.TIMEOUT,
            cause=cause,
        )


class ConnectionFailedError(ContractError):
    def __init__(
        self,
        operation: str,
        detail: str = "",
        *,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(ContractErrorCode.CONNECTION_FAILED, operation, detail, cause=cause)


class InvalidStateError(ContractError):
    def __init__(
        self,
        operation: str,
        current_state: str,
        required_states: tuple[str, ...],
    ) -> None:
        self.current_state = current_state
        self.required_states = required_states
        super().__init__(
            ContractErrorCode.INVALID_STATE,
            operation,
            f"state {current_state!r} not in {required_states!r}",
        )


class PreconditionError(ContractError):
    def __init__(self, operation: str, detail: str) -> None:
        super().__init__(ContractErrorCode.PRECONDITION_FAILED, operation, detail)


class ResourceUnavailableError(ContractError):
    def __init__(
        self,
        operation: str,
        detail: str = "",
        *,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(ContractErrorCode.RESOURCE_UNAVAILABLE, operation, detail, cause=cause)


class OperationFailedError(ContractError):
    def __init__(
        self,
        operation: str,
        detail: str = "",
        *,
        exit_code: int | None = None,
        output: str = "",
        cause: BaseException | None = None,
    ) -> None:
        self.exit_code = exit_code
        self.output = output
        super().__init__(ContractErrorCode.OPERATION_FAILED, operation, detail, cause=cause)
