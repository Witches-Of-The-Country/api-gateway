package com.dungeoneer.api_gateway.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class TavernGatewaySecurityTest {

    private static final String TEST_SECRET = "0123456789012345678901234567890123456789";

    private JwtHeaderFilter filter;

    @BeforeEach
    void setUp() {
        filter = new JwtHeaderFilter(TEST_SECRET, "http://localhost:3000", "internal-secret");
    }

    private String generateToken(UUID userId, List<String> roles) throws Exception {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .subject(userId.toString())
                .expirationTime(new Date(System.currentTimeMillis() + 60_000))
                .issueTime(new Date());
        if (roles != null) {
            builder.claim("roles", roles);
        }
        SignedJWT signedJWT = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), builder.build());
        signedJWT.sign(new MACSigner(TEST_SECRET.getBytes(StandardCharsets.UTF_8)));
        return signedJWT.serialize();
    }

    @Test
    @DisplayName("Protected /api/taverns route without token returns 401")
    void tavernRouteWithoutTokenReturns401() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/taverns");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentType()).contains("application/problem+json");
    }

    @Test
    @DisplayName("TE-02: /api/taverns strips spoofed X-User-Roles and forwards verified roles")
    void tavernRouteStripsSpoofedRolesAndForwardsVerifiedRoles() throws Exception {
        UUID realUserId = UUID.randomUUID();
        String validToken = generateToken(realUserId, List.of("PLAYER"));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/taverns");
        request.addHeader("Authorization", "Bearer " + validToken);
        request.addHeader("X-User-Roles", "DUNGEON_MASTER");
        request.addHeader("X-User-Id", UUID.randomUUID().toString());

        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicReference<HttpServletRequest> forwardedRequest = new AtomicReference<>();
        FilterChain chain = (req, res) -> forwardedRequest.set((HttpServletRequest) req);

        filter.doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(forwardedRequest.get()).isNotNull();
        assertThat(forwardedRequest.get().getHeader("X-User-Id")).isEqualTo(realUserId.toString());
        assertThat(forwardedRequest.get().getHeader("X-User-Roles")).isEqualTo("PLAYER");
        assertThat(forwardedRequest.get().getHeader("X-User-Roles")).doesNotContain("DUNGEON_MASTER");
        assertThat(forwardedRequest.get().getHeader("X-Internal-Secret")).isEqualTo("internal-secret");
    }

    @Test
    @DisplayName("/api/taverns forwards multiple verified roles including DUNGEON_MASTER")
    void tavernRouteForwardsMultipleVerifiedRoles() throws Exception {
        UUID realUserId = UUID.randomUUID();
        String validToken = generateToken(realUserId, List.of("PLAYER", "DUNGEON_MASTER"));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/taverns");
        request.addHeader("Authorization", "Bearer " + validToken);

        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicReference<HttpServletRequest> forwardedRequest = new AtomicReference<>();
        FilterChain chain = (req, res) -> forwardedRequest.set((HttpServletRequest) req);

        filter.doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(forwardedRequest.get()).isNotNull();
        assertThat(forwardedRequest.get().getHeader("X-User-Roles")).isEqualTo("PLAYER,DUNGEON_MASTER");
    }
}
