package com.dungeoneer.api_gateway.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.filter.CorsFilter;

import static org.assertj.core.api.Assertions.assertThat;

class CorsConfigTest {

    @Test
    @DisplayName("CORS preflight response includes configured Access-Control-Max-Age")
    void preflightIncludesMaxAge() throws Exception {
        CorsConfig corsConfig = new CorsConfig();
        FilterRegistrationBean<CorsFilter> registration = corsConfig.corsFilterRegistration(
                "http://localhost:3000",
                "GET,POST,PUT,DELETE,PATCH,OPTIONS",
                "Authorization,Content-Type,X-User-Id,Accept,Origin",
                true,
                3600L
        );

        MockHttpServletRequest request = new MockHttpServletRequest("OPTIONS", "/api/characters");
        request.addHeader("Origin", "http://localhost:3000");
        request.addHeader("Access-Control-Request-Method", "POST");
        MockHttpServletResponse response = new MockHttpServletResponse();

        registration.getFilter().doFilter(request, response, new MockFilterChain());

        assertThat(response.getHeader("Access-Control-Allow-Origin")).isEqualTo("http://localhost:3000");
        assertThat(response.getHeader("Access-Control-Max-Age")).isEqualTo("3600");
    }
}
