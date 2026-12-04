package com.dungeoneer.api_gateway.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class RequestIdFilterTest {

    private final RequestIdFilter filter = new RequestIdFilter();

    @Test
    @DisplayName("Generates X-Request-Id, binds MDC during request, and cleans up MDC afterwards")
    void generatesRequestIdAndCleansMdc() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/characters");
        MockHttpServletResponse response = new MockHttpServletResponse();

        AtomicReference<String> downstreamHeader = new AtomicReference<>();
        AtomicReference<String> mdcInside = new AtomicReference<>();
        FilterChain chain = (req, res) -> {
            downstreamHeader.set(((HttpServletRequest) req).getHeader(RequestIdFilter.HEADER_X_REQUEST_ID));
            mdcInside.set(MDC.get(RequestIdFilter.MDC_KEY));
        };

        filter.doFilter(request, response, chain);

        assertThat(downstreamHeader.get()).isNotBlank();
        assertThat(mdcInside.get()).isEqualTo(downstreamHeader.get());
        assertThat(response.getHeader(RequestIdFilter.HEADER_X_REQUEST_ID)).isEqualTo(downstreamHeader.get());
        assertThat(MDC.get(RequestIdFilter.MDC_KEY)).isNull();
    }

    @Test
    @DisplayName("Preserves incoming X-Request-Id header")
    void preservesIncomingRequestId() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/auth/me");
        request.addHeader(RequestIdFilter.HEADER_X_REQUEST_ID, "req-12345");
        MockHttpServletResponse response = new MockHttpServletResponse();

        AtomicReference<String> downstreamHeader = new AtomicReference<>();
        FilterChain chain = (req, res) ->
                downstreamHeader.set(((HttpServletRequest) req).getHeader(RequestIdFilter.HEADER_X_REQUEST_ID));

        filter.doFilter(request, response, chain);

        assertThat(downstreamHeader.get()).isEqualTo("req-12345");
        assertThat(response.getHeader(RequestIdFilter.HEADER_X_REQUEST_ID)).isEqualTo("req-12345");
        assertThat(MDC.get(RequestIdFilter.MDC_KEY)).isNull();
    }
}
