package com.dungeoneer.api_gateway.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Propagates or generates an X-Request-Id correlation header across the gateway,
 * binds it to SLF4J MDC, and logs request duration in milliseconds for API routes.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 5)
public class RequestIdFilter extends OncePerRequestFilter {

    public static final String HEADER_X_REQUEST_ID = "X-Request-Id";
    public static final String MDC_KEY = "requestId";

    private static final Logger log = LoggerFactory.getLogger(RequestIdFilter.class);

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String incoming = request.getHeader(HEADER_X_REQUEST_ID);
        String requestId = (incoming != null && !incoming.isBlank())
                ? incoming.trim()
                : UUID.randomUUID().toString();

        MDC.put(MDC_KEY, requestId);
        response.setHeader(HEADER_X_REQUEST_ID, requestId);

        long startNanos = System.nanoTime();
        try {
            HttpServletRequest wrapped = (incoming != null && !incoming.isBlank())
                    ? request
                    : new RequestIdHeaderWrapper(request, requestId);
            filterChain.doFilter(wrapped, response);
        } finally {
            String path = request.getRequestURI();
            if (path != null && path.startsWith("/api/")) {
                long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
                log.info("{} {} -> {} ({} ms)", request.getMethod(), path, response.getStatus(), durationMs);
            }
            MDC.remove(MDC_KEY);
        }
    }

    private static final class RequestIdHeaderWrapper extends HttpServletRequestWrapper {
        private final String requestId;

        private RequestIdHeaderWrapper(HttpServletRequest request, String requestId) {
            super(request);
            this.requestId = requestId;
        }

        @Override
        public String getHeader(String name) {
            if (HEADER_X_REQUEST_ID.equalsIgnoreCase(name)) {
                return requestId;
            }
            return super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            if (HEADER_X_REQUEST_ID.equalsIgnoreCase(name)) {
                return Collections.enumeration(Collections.singletonList(requestId));
            }
            return super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            Set<String> names = new LinkedHashSet<>(Collections.list(super.getHeaderNames()));
            names.add(HEADER_X_REQUEST_ID);
            return Collections.enumeration(names);
        }
    }
}
