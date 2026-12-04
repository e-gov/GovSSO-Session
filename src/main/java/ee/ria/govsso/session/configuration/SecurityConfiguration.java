package ee.ria.govsso.session.configuration;

import ee.ria.govsso.session.configuration.properties.SecurityConfigurationProperties;
import ee.ria.govsso.session.filter.ApiTokenAuthenticationFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestHandler;
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import org.springframework.security.web.header.HeaderWriter;
import org.springframework.security.web.header.writers.XXssProtectionHeaderWriter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.time.Duration;
import java.time.temporal.ChronoUnit;

import static ee.ria.govsso.session.controller.ConsentInitController.CONSENT_INIT_REQUEST_MAPPING;
import static ee.ria.govsso.session.controller.LoginInitController.LOGIN_INIT_REQUEST_MAPPING;
import static org.springframework.http.HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS;
import static org.springframework.http.HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN;
import static org.springframework.http.HttpHeaders.ORIGIN;

@EnableWebSecurity
@Configuration
@RequiredArgsConstructor
public class SecurityConfiguration {

    public static final String COOKIE_NAME_XSRF_TOKEN = "__Host-XSRF-TOKEN";
    private static final String ADMIN_REQUEST_PATTERN = "/admin/**";
    private static final int DEFAULT_FILTER_CHAIN_ORDER = 0;
    private static final int ADMIN_FILTER_CHAIN_ORDER = DEFAULT_FILTER_CHAIN_ORDER - 1;
    private final SecurityConfigurationProperties securityConfigurationProperties;

    @Bean
    @Order(ADMIN_FILTER_CHAIN_ORDER)
    public SecurityFilterChain adminFilterChain(
            HttpSecurity httpSecurity, SecurityConfigurationProperties securityConfigurationProperties) {
        ApiTokenAuthenticationFilter apiTokenAuthenticationFilter =
                new ApiTokenAuthenticationFilter(securityConfigurationProperties);
        withCommonSettings(httpSecurity)
                .securityMatcher(PathPatternRequestMatcher.pathPattern(ADMIN_REQUEST_PATTERN))
                .addFilterBefore(apiTokenAuthenticationFilter, AuthenticationFilter.class)
                .exceptionHandling(exceptionHandling -> exceptionHandling
                        .authenticationEntryPoint(adminAuthenticationEntrypoint()))
                .authorizeHttpRequests(authorizationManagerRequest -> authorizationManagerRequest
                        .anyRequest().authenticated())
                .sessionManagement(sessionManagement -> sessionManagement
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(AbstractHttpConfigurer::disable)
                .csrf(AbstractHttpConfigurer::disable);
        return httpSecurity.build();
    }

    @Bean
    @Order(DEFAULT_FILTER_CHAIN_ORDER)
    public SecurityFilterChain filterChain(HttpSecurity httpSecurity) {
        withCommonSettings(httpSecurity)
                .sessionManagement(AbstractHttpConfigurer::disable)
                .csrf(csrf -> csrf
                        .csrfTokenRepository(csrfTokenRepository())
                        .csrfTokenRequestHandler(csrfRequestHandler()));

        return httpSecurity.build();
    }

    private AuthenticationEntryPoint adminAuthenticationEntrypoint() {
        return  (request, response, authException) -> {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
        };

    }

    private HttpSecurity withCommonSettings(HttpSecurity httpSecurity) {
        return httpSecurity
                .securityContext(AbstractHttpConfigurer::disable)
                .anonymous(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .rememberMe(AbstractHttpConfigurer::disable)
                .servletApi(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .headers(headersConfigurer -> headersConfigurer
                        .addHeaderWriter(relaxedCorsHeaderWriter())
                        .xssProtection(xssConfig -> xssConfig
                                .headerValue(XXssProtectionHeaderWriter.HeaderValue.DISABLED))
                        .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                        .contentSecurityPolicy(policyConfig -> policyConfig
                                .policyDirectives(securityConfigurationProperties.getContentSecurityPolicy()))
                        .httpStrictTransportSecurity(hstsConfig -> hstsConfig
                                .includeSubDomains(true)
                                .maxAgeInSeconds(Duration.of(186, ChronoUnit.DAYS).toSeconds())));
    }

    private CsrfTokenRepository csrfTokenRepository() {
        CookieCsrfTokenRepository repository = new CookieCsrfTokenRepository();
        repository.setCookieName(COOKIE_NAME_XSRF_TOKEN);
        repository.setCookieCustomizer(cookieBuilder -> cookieBuilder
                .secure(true)
                .maxAge(securityConfigurationProperties.getCookieMaxAgeSeconds()));
        repository.setCookiePath("/");
        return repository;
    }

    private CsrfTokenRequestHandler csrfRequestHandler() {
        // Use XorCsrfTokenRequestAttributeHandler for BREACH protection (default in Spring Security 6)
        XorCsrfTokenRequestAttributeHandler requestHandler = new XorCsrfTokenRequestAttributeHandler();
        /* Opt-out of Deferred CSRF Tokens as described in
         * https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html#deferred-csrf-token.
         * Using deferred CSRF token would sometimes cause setting the CSRF token cookie to be skipped, as by the time
         * setting the CSRF token cookie was triggered, the HttpServletResponse was already committed and thus setting
         * the `Set-Cookie` header would be impossible. */
        requestHandler.setCsrfRequestAttributeName(null);
        return requestHandler;
    }

    private HeaderWriter relaxedCorsHeaderWriter() {
        return (request, response) -> {
            if (request.getRequestURI().equals(LOGIN_INIT_REQUEST_MAPPING) ||
                    request.getRequestURI().equals(CONSENT_INIT_REQUEST_MAPPING)) {

                String origin = request.getHeader(ORIGIN);
                if (origin != null && !origin.isBlank() && !origin.equals("null")
                        && !response.containsHeader(ACCESS_CONTROL_ALLOW_ORIGIN)) {
                    response.addHeader(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
                    response.addHeader(ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
                }
            }
        };
    }
}
