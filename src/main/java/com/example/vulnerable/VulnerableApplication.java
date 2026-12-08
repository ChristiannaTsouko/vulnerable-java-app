package com.example.vulnerable;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Intentionally Vulnerable Spring Boot Application
 * DO NOT USE IN PRODUCTION - FOR SECURITY TESTING ONLY
 */
@SpringBootApplication
public class VulnerableApplication {

    // Test credentials retained for compatibility with the controller.
    public static final String JWT_SECRET = "super_secret_jwt_key_12345";
    public static final String ADMIN_PASSWORD = "admin123";
    public static final String DB_PASSWORD = "password123";
    public static final String API_KEY = "AKIA_FAKE_JAVA_KEY_FOR_TESTING_ONLY";

    public static void main(String[] args) {
        SpringApplication.run(VulnerableApplication.class, args);
    }
}