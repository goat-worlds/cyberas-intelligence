package com.cyberas.common;

public class BusinessException extends RuntimeException {

    private final int status;
    private final String code;

    public BusinessException(int status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public static BusinessException notFound(String message) {
        return new BusinessException(404, "NOT_FOUND", message);
    }

    public static BusinessException badRequest(String message) {
        return new BusinessException(400, "BAD_REQUEST", message);
    }

    public static BusinessException forbidden(String message) {
        return new BusinessException(403, "FORBIDDEN", message);
    }

    public static BusinessException conflict(String message) {
        return new BusinessException(409, "CONFLICT", message);
    }

    public static BusinessException unavailable(String message) {
        return new BusinessException(503, "INTEGRATION_UNAVAILABLE", message);
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }
}
