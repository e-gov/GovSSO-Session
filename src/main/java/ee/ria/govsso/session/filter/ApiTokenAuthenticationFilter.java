package ee.ria.govsso.session.filter;

import ee.ria.govsso.session.configuration.properties.SecurityConfigurationProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.codec.digest.MessageDigestAlgorithms;
import org.apache.commons.lang3.Strings;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;


@Slf4j
public class ApiTokenAuthenticationFilter extends OncePerRequestFilter {

    private static final String PREFIX = "Bearer ";

    private final SecurityConfigurationProperties securityConfigurationProperties;

    public ApiTokenAuthenticationFilter(SecurityConfigurationProperties securityConfigurationProperties) {
        this.securityConfigurationProperties = securityConfigurationProperties;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        try {
            handleAuthentication(request);
        } catch (Exception e) {
            log.atError()
                    .setCause(e)
                    .log("Unexpected error while handling API token");
        }
        filterChain.doFilter(request, response);
    }

    private void handleAuthentication(HttpServletRequest request) {
        String apiToken = getApiToken(request);
        if (apiToken == null) {
            log.debug("Request did not contain API key");
            return;
        }
        if(!isTrusted(apiToken)) {
            log.error("Invalid API key provided.");
            return;
        }
        setAuthentication(new AuthenticationToken());
    }

    private static void setAuthentication(AuthenticationToken authentication) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
    }

    private boolean isTrusted(String apiToken) {
        byte[] apiTokenHash = hashToken(apiToken);
        List<byte[]> trustedApiKeyHashes = securityConfigurationProperties.getTrustedApiKeyHashes();
        for (byte[] trustedApiKeyHash : trustedApiKeyHashes) {
            if (MessageDigest.isEqual(apiTokenHash, trustedApiKeyHash)) {
                return true;
            }
        }
        return false;
    }

    private String getApiToken(HttpServletRequest request) {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authorization == null) {
            return null;
        }
        return Strings.CI.startsWith(authorization, PREFIX) ?
                Strings.CI.removeStart(authorization, PREFIX) :
                null;
    }

    private byte[] hashToken(String token) {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance(MessageDigestAlgorithms.SHA_256);
            return messageDigest.digest(token.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static class AuthenticationToken extends AbstractAuthenticationToken {

        public AuthenticationToken() {
            super(List.of());
            setAuthenticated(true);
        }

        @Override
        public @Nullable Object getCredentials() {
            return null;
        }

        @Override
        public @Nullable Object getPrincipal() {
            return "authenticated-with-api-token";
        }
    }


}
