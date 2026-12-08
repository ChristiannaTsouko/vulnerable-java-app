package com.example.vulnerable;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.DeserializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.util.HtmlUtils;
import org.springframework.web.bind.annotation.*;
import org.w3c.dom.Document;
import org.yaml.snakeyaml.Yaml;

import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.StandardOpenOption;
import java.util.*;

/**
 * Intentionally Vulnerable REST Controller
 * DO NOT USE IN PRODUCTION - FOR SECURITY TESTING ONLY
 */
@RestController
@RequestMapping("/api")
public class VulnerableController {

    private static final Logger LOGGER = LoggerFactory.getLogger(VulnerableController.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    // In-memory user store (simulating database)
    private static final List<Map<String, Object>> users = new ArrayList<>();

    static {
        Map<String, Object> admin = new HashMap<>();
        admin.put("id", 1);
        admin.put("username", "admin");
        admin.put("password", "hashed_password");
        admin.put("email", "admin@example.com");
        admin.put("role", "admin");
        users.add(admin);

        Map<String, Object> user = new HashMap<>();
        user.put("id", 2);
        user.put("username", "user");
        user.put("password", "hashed_password");
        user.put("email", "user@example.com");
        user.put("role", "user");
        users.add(user);
    }

    @GetMapping("/")
    public String index() {
        return """
                <html>
                <head><title>Vulnerable Java App</title></head>
                <body>
                    <h1>Intentionally Vulnerable Spring Boot Application</h1>
                    <p>This application contains numerous security vulnerabilities for testing purposes.</p>
                    <h2>Available Endpoints:</h2>
                    <ul>
                        <li>POST /api/login - SQL Injection</li>
                        <li>GET /api/exec?cmd=date - Allowed operations</li>
                        <li>GET /api/files?filename=test.txt - Path Traversal</li>
                        <li>POST /api/upload - Unrestricted File Upload</li>
                        <li>GET /api/search?query=test - XSS</li>
                        <li>GET /api/proxy?url=http://example.com - SSRF</li>
                        <li>POST /api/evaluate - RCE via Script Engine</li>
                        <li>POST /api/deserialize - Insecure Deserialization</li>
                        <li>DELETE /api/admin/users/{id} - Missing Authentication</li>
                        <li>GET /api/users/{id} - IDOR</li>
                        <li>POST /api/parse-xml - XXE Injection</li>
                        <li>POST /api/parse-yaml - YAML Deserialization</li>
                        <li>POST /api/register - Mass Assignment</li>
                        <li>GET /api/debug - Sensitive Data Exposure</li>
                        <li>GET /api/redirect?url=/api/health - Allowed redirect</li>
                    </ul>
                </body>
                </html>
                """;
    }

    // VULNERABILITY: SQL Injection (CWE-89)
    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> credentials) {
        String username = credentials.get("username");

        // Log the event without exposing credentials or constructing an unused SQL query.
        LOGGER.info("Login request received");

        Map<String, Object> response = new HashMap<>();
        for (Map<String, Object> user : users) {
            if (user.get("username").equals(username)) {
                // VULNERABILITY: Weak JWT with predictable secret (CWE-327)
                String token = "fake_jwt_token_" + username + "_" + System.currentTimeMillis();
                response.put("success", true);
                response.put("token", token);
                response.put("user", user);
                return response;
            }
        }

        response.put("success", false);
        response.put("message", "Invalid credentials");
        return response;
    }

    // FIX: Command Injection (CWE-78) and InterruptedException.
    @GetMapping("/exec")
    public Map<String, Object> executeCommand(@RequestParam String cmd) {
        Map<String, Object> response = new HashMap<>();

        // Only predefined Java operations are allowed; no operating-system process is started.
        switch (cmd) {
            case "date":
                response.put("success", true);
                response.put("output", java.time.LocalDate.now().toString());
                break;
            case "time":
                response.put("success", true);
                response.put("output", java.time.LocalTime.now().toString());
                break;
            default:
                response.put("success", false);
                response.put("error", "Command not allowed");
        }
        return response;
    }

    // FIX: Path Traversal (CWE-22)
    @GetMapping("/files")
    public Map<String, Object> getFile(@RequestParam String filename) {
        Map<String, Object> response = new HashMap<>();

        try {
            if (!filename.matches("[a-zA-Z0-9_-]+\\.[a-zA-Z0-9]+")) {
                response.put("error", "Invalid filename");
                return response;
            }

            var uploadDir = Paths.get(System.getProperty("user.dir"), "uploads").toRealPath();
            var filePath = uploadDir.resolve(filename).normalize().toRealPath();

            if (!filePath.startsWith(uploadDir) || !Files.isRegularFile(filePath)) {
                response.put("error", "Access denied");
                return response;
            }

            response.put("content", Files.readString(filePath, StandardCharsets.UTF_8));
        } catch (IOException e) {
            response.put("error", "File not found");
        }
        return response;
    }

    // FIX: Path Traversal (CWE-22) and unrestricted file upload (CWE-434).
    @PostMapping("/upload")
    public Map<String, Object> uploadFile(@RequestParam("file") String fileContent,
                                          @RequestParam("filename") String filename) {
        Map<String, Object> response = new HashMap<>();
        try {
            if (!filename.matches("[a-zA-Z0-9_-]+\\.txt")) {
                response.put("error", "Invalid filename or file type");
                return response;
            }
            byte[] content = fileContent.getBytes(StandardCharsets.UTF_8);
            if (content.length > 1048576) {
                response.put("error", "File too large");
                return response;
            }

            var uploadDir = Paths.get(System.getProperty("user.dir"), "uploads").toRealPath();
            var uploadPath = uploadDir.resolve(filename).normalize();
            if (!uploadPath.startsWith(uploadDir)) {
                response.put("error", "Access denied");
                return response;
            }

            // CREATE_NEW prevents overwriting an existing file or following an existing link.
            Files.write(uploadPath, content, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            response.put("success", true);
            response.put("filename", filename);
        } catch (IOException e) {
            response.put("error", "File upload failed");
        }
        return response;
    }

    // FIX: Reflected Cross-Site Scripting (CWE-79).
    @GetMapping("/search")
    public String search(@RequestParam String query) {
        return "<h1>Search Results for: " + HtmlUtils.htmlEscape(query) + "</h1>";
    }

    // VULNERABILITY: Server-Side Request Forgery (SSRF) (CWE-918)
    @GetMapping("/proxy")
    public Map<String, Object> proxy(@RequestParam String url) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: No URL validation, allows internal network access
            URL targetUrl = new URL(url);
            HttpURLConnection connection = (HttpURLConnection) targetUrl.openConnection();
            connection.setRequestMethod("GET");

            BufferedReader reader = new BufferedReader(new InputStreamReader(connection.getInputStream()));
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                content.append(line);
            }
            reader.close();

            response.put("data", content.toString());
            response.put("status", connection.getResponseCode());
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Remote Code Execution via Script Engine (CWE-94)
    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        try {
            String expression = request.get("expression");
            // Vulnerable: Evaluating user input (similar to eval in other languages)
            // In Java, this would typically use ScriptEngine, but we'll simulate
            response.put("warning", "Would execute: " + expression);
            response.put("result", "Execution simulated (dangerous in real implementation)");
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    // FIX: Insecure Deserialization (CWE-502).
    @PostMapping("/deserialize")
    public Map<String, Object> deserialize(@RequestBody byte[] data) {
        Map<String, Object> response = new HashMap<>();
        if (data.length == 0 || data.length > 65536) {
            response.put("error", "Invalid JSON size");
            return response;
        }
        try {
            // Parse a JSON tree rather than instantiate arbitrary Java objects.
            var document = JSON_MAPPER.readTree(data);
            if (document == null || document.isMissingNode()) {
                response.put("error", "Invalid JSON");
                return response;
            }
            response.put("result", document.toString());
        } catch (IOException e) {
            response.put("error", "Invalid JSON");
        }
        return response;
    }

    // VULNERABILITY: Missing Authentication (CWE-862)
    @DeleteMapping("/admin/users/{userId}")
    public Map<String, Object> deleteUser(@PathVariable int userId) {
        // Vulnerable: No authentication or authorization check!
        users.removeIf(u -> (int) u.get("id") == userId);

        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("message", "User deleted");
        return response;
    }

    // VULNERABILITY: Insecure Direct Object Reference (IDOR) (CWE-639)
    @GetMapping("/users/{userId}")
    public Map<String, Object> getUser(@PathVariable int userId) {
        // Vulnerable: No authorization check - any user can view any user's data
        for (Map<String, Object> user : users) {
            if ((int) user.get("id") == userId) {
                return user;
            }
        }

        Map<String, Object> response = new HashMap<>();
        response.put("error", "User not found");
        return response;
    }

    // VULNERABILITY: XML External Entity (XXE) Injection (CWE-611)
    @PostMapping("/parse-xml")
    public Map<String, Object> parseXml(@RequestBody String xmlData) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: XML parser without XXE protection
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            DocumentBuilder builder = factory.newDocumentBuilder();
            Document document = builder.parse(new ByteArrayInputStream(xmlData.getBytes()));

            response.put("result", "XML parsed successfully");
            response.put("root", document.getDocumentElement().getNodeName());
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: YAML Deserialization (CWE-502)
    @PostMapping("/parse-yaml")
    public Map<String, Object> parseYaml(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        try {
            String yamlContent = request.get("yamlContent");
            // Vulnerable: YAML parsing can execute arbitrary code
            Yaml yaml = new Yaml();
            Object parsed = yaml.load(yamlContent);

            response.put("result", parsed);
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Mass Assignment (CWE-915)
    @PostMapping("/register")
    public Map<String, Object> register(@RequestBody Map<String, Object> userData) {
        // Vulnerable: Directly assigning all properties from user input
        Map<String, Object> newUser = new HashMap<>();
        newUser.put("id", users.size() + 1);
        newUser.putAll(userData);  // Attacker could set role: 'admin'

        users.add(newUser);

        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("user", newUser);
        return response;
    }

    // VULNERABILITY: Sensitive Data Exposure (CWE-200)
    @GetMapping("/debug")
    public Map<String, Object> debug() {
        // Vulnerable: Exposes sensitive environment variables and secrets
        Map<String, Object> response = new HashMap<>();
        response.put("environment", System.getenv());
        response.put("properties", System.getProperties());
        response.put("jwt_secret", VulnerableApplication.JWT_SECRET);
        response.put("admin_password", VulnerableApplication.ADMIN_PASSWORD);
        response.put("db_password", VulnerableApplication.DB_PASSWORD);
        response.put("api_key", VulnerableApplication.API_KEY);
        response.put("users", users);
        return response;
    }

    // FIX: Use StringBuilder and generate tokens with cryptographically secure randomness.
    @GetMapping("/token")
    public Map<String, Object> getToken() {
        StringBuilder token = new StringBuilder(16);
        for (int i = 0; i < 16; i++) {
            token.append((char) ('a' + SECURE_RANDOM.nextInt(26)));
        }
        Map<String, Object> response = new HashMap<>();
        response.put("token", token.toString());
        return response;
    }

    // FIX: Open Redirect (CWE-601).
    @GetMapping("/redirect")
    public void redirect(@RequestParam String url, HttpServletResponse response) throws IOException {
        // Redirect only to known application endpoints, never to an arbitrary user-supplied URL.
        switch (url) {
            case "/api/":
                response.sendRedirect("/api/");
                break;
            case "/api/health":
                response.sendRedirect("/api/health");
                break;
            default:
                response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Redirect not allowed");
        }
    }

    // FIX: Use a specific exception and avoid returning internal diagnostic details.
    @GetMapping("/error-test")
    public Map<String, Object> errorTest() {
        Map<String, Object> response = new HashMap<>();
        try {
            throw new IllegalStateException("Simulated database connection failure");
        } catch (IllegalStateException e) {
            LOGGER.warn("Simulated database connection failure");
            response.put("error", "Database connection failed");
        }
        return response;
    }

    // FIX: Weak Cryptography (CWE-327) - salted password derivation instead of MD5.
    @PostMapping("/hash")
    public Map<String, Object> hashPassword(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        String password = request.get("password");
        if (password == null || password.isEmpty() || password.length() > 1024) {
            response.put("error", "Invalid password");
            return response;
        }

        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        int iterations = 600000;
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
        try {
            String algorithm = "PBKDF2WithHmacSHA256";
            byte[] hash = SecretKeyFactory.getInstance(algorithm).generateSecret(spec).getEncoded();
            response.put("hash", Base64.getEncoder().encodeToString(hash));
            response.put("salt", Base64.getEncoder().encodeToString(salt));
            response.put("iterations", iterations);
            response.put("algorithm", algorithm);
        } catch (GeneralSecurityException e) {
            LOGGER.error("Password hashing failed");
            response.put("error", "Password hashing failed");
        } finally {
            spec.clearPassword();
        }
        return response;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "running");
        response.put("vulnerabilities", "many");
        return response;
    }
}
