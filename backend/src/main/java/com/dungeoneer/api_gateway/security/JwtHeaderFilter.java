package com.dungeoneer.api_gateway.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class JwtHeaderFilter extends OncePerRequestFilter {

    public static final String AUTH_COOKIE_NAME = "dungeoneer_auth_token";
    public static final String LEGACY_AUTH_COOKIE_NAME = "dungeoneer_token";

    private static final String HEADER_X_USER_ID = "X-User-Id";
    private static final String HEADER_X_USER_ROLES = "X-User-Roles";
    private static final String HEADER_X_INTERNAL_SECRET = "X-Internal-Secret";
    private static final String HEADER_AUTHORIZATION = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";

    private final JWSVerifier macVerifier;
    private final Set<String> allowedOrigins;
    private final String internalGatewaySecret;
    private final ObjectMapper objectMapper;

    @org.springframework.beans.factory.annotation.Autowired
    public JwtHeaderFilter(
            @Value("${jwt.secret}") String jwtSecret,
            @Value("${cors.allowed-origins:http://localhost:3000,http://127.0.0.1:3000}") String allowedOriginsConfig,
            @Value("${internal.gateway.secret:${INTERNAL_GATEWAY_SECRET:}}") String internalGatewaySecret) {
        Objects.requireNonNull(jwtSecret, "jwt.secret must not be null");
        byte[] secretKeyBytes = jwtSecret.getBytes(StandardCharsets.UTF_8);
        if (secretKeyBytes.length < 32) {
            throw new IllegalStateException("JWT_SECRET must be at least 256 bits (32 bytes)");
        }
        try {
            this.macVerifier = new MACVerifier(secretKeyBytes);
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed to initialize JWT verifier", ex);
        }

        Set<String> origins = new HashSet<>();
        if (allowedOriginsConfig != null) {
            Arrays.stream(allowedOriginsConfig.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .forEach(origins::add);
        }
        this.allowedOrigins = Collections.unmodifiableSet(origins);
        this.internalGatewaySecret = internalGatewaySecret != null ? internalGatewaySecret.trim() : "";
        this.objectMapper = new ObjectMapper();
    }

    public JwtHeaderFilter(String jwtSecret, String allowedOriginsConfig) {
        this(jwtSecret, allowedOriginsConfig, "");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path != null && path.startsWith("/actuator/");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        applySecurityHeaders(response);

        // Allow preflight OPTIONS requests to proceed directly for CORS handling
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            applyCorsHeaders(request, response);
            filterChain.doFilter(request, response);
            return;
        }

        String path = request.getRequestURI();
        String method = request.getMethod();

        boolean isCharacterProtected = isCharacterRoute(path);
        boolean isTavernProtected = isTavernRoute(path);
        boolean isReferenceMutation = isReferenceMutationRoute(path, method);
        boolean isAuthProtected = isAuthProtectedRoute(path);
        boolean isProtected = isCharacterProtected || isTavernProtected || isReferenceMutation || isAuthProtected;

        UUID verifiedUserId = null;
        List<String> verifiedRoles = null;

        String rawToken = extractToken(request);
        boolean hasToken = rawToken != null && !rawToken.isBlank();

        if (isProtected || hasToken) {
            if (isProtected && !hasToken) {
                sendUnauthorized(request, response, path, "Missing or invalid Authorization header");
                return;
            }

            if (hasToken) {
                try {
                    SignedJWT signedJWT = SignedJWT.parse(rawToken);

                    if (!signedJWT.verify(this.macVerifier)) {
                        if (isProtected) {
                            sendUnauthorized(request, response, path, "Invalid token signature");
                            return;
                        }
                    } else {
                        Date exp = signedJWT.getJWTClaimsSet().getExpirationTime();
                        if (exp == null || exp.before(new Date())) {
                            if (isProtected) {
                                sendUnauthorized(request, response, path, "Token has expired");
                                return;
                            }
                        } else {
                            String sub = signedJWT.getJWTClaimsSet().getSubject();
                            if (sub == null || sub.isBlank()) {
                                if (isProtected) {
                                    sendUnauthorized(request, response, path, "Token missing subject claim");
                                    return;
                                }
                            } else {
                                verifiedUserId = UUID.fromString(sub);
                                List<String> rolesClaim = signedJWT.getJWTClaimsSet().getStringListClaim("roles");
                                if (rolesClaim != null) {
                                    verifiedRoles = rolesClaim;
                                }
                            }
                        }
                    }
                } catch (Exception ex) {
                    if (isProtected) {
                        sendUnauthorized(request, response, path, "Invalid or malformed token");
                        return;
                    }
                }
            }
        }

        // Enforce DUNGEON_MASTER role on reference mutations
        if (isReferenceMutation) {
            if (verifiedUserId == null) {
                sendUnauthorized(request, response, path, "Authentication required for reference creation");
                return;
            }
            if (verifiedRoles == null || !verifiedRoles.contains("DUNGEON_MASTER")) {
                sendForbidden(request, response, path, "Only users with DUNGEON_MASTER role can create reference content");
                return;
            }
        }

        // Unconditionally strip client-supplied X-User-Id / X-User-Roles and only inject verified perimeter headers
        HeaderModifyingRequestWrapper wrappedRequest = new HeaderModifyingRequestWrapper(request, verifiedUserId, verifiedRoles, this.internalGatewaySecret);
        filterChain.doFilter(wrappedRequest, response);
    }

    private void applySecurityHeaders(HttpServletResponse response) {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
        response.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
    }

    private String extractToken(HttpServletRequest request) {
        String authHeader = request.getHeader(HEADER_AUTHORIZATION);
        if (authHeader != null && authHeader.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            String token = authHeader.substring(BEARER_PREFIX.length()).trim();
            while (token.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
                token = token.substring(BEARER_PREFIX.length()).trim();
            }
            if (!token.isBlank()) {
                return token;
            }
        }

        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if (AUTH_COOKIE_NAME.equals(cookie.getName()) || LEGACY_AUTH_COOKIE_NAME.equals(cookie.getName())) {
                    if (cookie.getValue() != null && !cookie.getValue().isBlank()) {
                        return cookie.getValue().trim();
                    }
                }
            }
        }

        return null;
    }

    private boolean isCharacterRoute(String path) {
        return path != null && path.startsWith("/api/characters");
    }

    private boolean isTavernRoute(String path) {
        return path != null && path.startsWith("/api/taverns");
    }

    private boolean isAuthProtectedRoute(String path) {
        if (path == null) {
            return false;
        }
        if (path.startsWith("/api/auth/login") ||
                path.startsWith("/api/auth/register") ||
                path.startsWith("/api/auth/public-key") ||
                path.startsWith("/api/auth/logout")) {
            return false;
        }
        return path.startsWith("/api/auth/");
    }

    private boolean isReferenceMutationRoute(String path, String method) {
        if (path == null || !path.startsWith("/api/reference")) {
            return false;
        }
        return "POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method) || "DELETE".equalsIgnoreCase(method) || "PATCH".equalsIgnoreCase(method);
    }

    private void applyCorsHeaders(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null && this.allowedOrigins.contains(origin)) {
            response.setHeader("Access-Control-Allow-Origin", origin);
            response.setHeader("Access-Control-Allow-Credentials", "true");
            response.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,PATCH,OPTIONS");
            response.setHeader("Access-Control-Allow-Headers", "Authorization,Content-Type,X-User-Id,Accept,Origin");
            response.setHeader("Access-Control-Max-Age", "3600");
            response.setHeader("Vary", "Origin");
        }
    }

    private void sendUnauthorized(HttpServletRequest request, HttpServletResponse response, String instance, String detail) throws IOException {
        sendProblemResponse(request, response, HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized", detail, instance);
    }

    private void sendForbidden(HttpServletRequest request, HttpServletResponse response, String instance, String detail) throws IOException {
        sendProblemResponse(request, response, HttpServletResponse.SC_FORBIDDEN, "Forbidden", detail, instance);
    }

    private void sendProblemResponse(
            HttpServletRequest request,
            HttpServletResponse response,
            int status,
            String title,
            String detail,
            String instance) throws IOException {
        applyCorsHeaders(request, response);
        response.setStatus(status);
        response.setContentType("application/problem+json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", "about:blank");
        body.put("title", title);
        body.put("status", status);
        body.put("detail", detail);
        body.put("instance", instance != null ? instance : "/api");
        response.getWriter().write(objectMapper.writeValueAsString(body));
    }

    /**
     * Request wrapper that strips client-supplied X-User-Id and X-User-Roles,
     * and only injects perimeter-verified values.
     */
    static class HeaderModifyingRequestWrapper extends HttpServletRequestWrapper {

        private final Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

        HeaderModifyingRequestWrapper(HttpServletRequest request, UUID verifiedUserId, List<String> verifiedRoles, String internalGatewaySecret) {
            super(request);

            Enumeration<String> headerNames = request.getHeaderNames();
            if (headerNames != null) {
                while (headerNames.hasMoreElements()) {
                    String name = headerNames.nextElement();
                    // Strip incoming X-User-Id, X-User-Roles, and client-forged X-Internal-Secret
                    if (!HEADER_X_USER_ID.equalsIgnoreCase(name)
                            && !HEADER_X_USER_ROLES.equalsIgnoreCase(name)
                            && !HEADER_X_INTERNAL_SECRET.equalsIgnoreCase(name)) {
                        List<String> values = Collections.list(request.getHeaders(name));
                        this.headers.put(name, values);
                    }
                }
            }

            // Inject verified X-User-Id only if authenticated
            if (verifiedUserId != null) {
                this.headers.put(HEADER_X_USER_ID, List.of(verifiedUserId.toString()));
            }

            // Inject verified X-User-Roles only if authenticated
            if (verifiedRoles != null && !verifiedRoles.isEmpty()) {
                this.headers.put(HEADER_X_USER_ROLES, List.of(String.join(",", verifiedRoles)));
            }

            // Inject verified perimeter secret if configured
            if (internalGatewaySecret != null && !internalGatewaySecret.isBlank()) {
                this.headers.put(HEADER_X_INTERNAL_SECRET, List.of(internalGatewaySecret));
            }
        }

        HeaderModifyingRequestWrapper(HttpServletRequest request, UUID verifiedUserId, List<String> verifiedRoles) {
            this(request, verifiedUserId, verifiedRoles, "");
        }

        @Override
        public String getHeader(String name) {
            List<String> values = this.headers.get(name);
            return (values != null && !values.isEmpty()) ? values.get(0) : null;
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            List<String> values = this.headers.get(name);
            return values != null ? Collections.enumeration(values) : Collections.emptyEnumeration();
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            return Collections.enumeration(this.headers.keySet());
        }
    }
}
