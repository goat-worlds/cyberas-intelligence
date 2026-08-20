package com.cyberas.common;

public class ErrorResponse {
    public String message;
    public String code;

    public ErrorResponse() {
    }

    public ErrorResponse(String message) {
        this.message = message;
    }

    public ErrorResponse(String message, String code) {
        this.message = message;
        this.code = code;
    }
}
