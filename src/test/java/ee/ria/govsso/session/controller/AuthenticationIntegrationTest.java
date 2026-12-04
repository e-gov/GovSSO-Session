package ee.ria.govsso.session.controller;

import ee.ria.govsso.session.BaseTest;
import io.restassured.response.Response;
import lombok.SneakyThrows;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.impl.bootstrap.HttpRequester;
import org.apache.hc.core5.http.impl.bootstrap.RequesterBootstrap;
import org.apache.hc.core5.http.io.HttpClientResponseHandler;
import org.apache.hc.core5.http.message.BasicClassicHttpRequest;
import org.apache.hc.core5.http.protocol.HttpCoreContext;
import org.apache.hc.core5.util.Timeout;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

import java.util.function.Consumer;
import java.util.stream.Stream;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

@Import(AuthenticationIntegrationTest.TestController.class)
public class AuthenticationIntegrationTest extends BaseTest {

    public static final String OK_RESPONSE = "OK";
    public static final String TEST_ADMIN_ENDPOINT = "/admin/test";
    public static final String TEST_PUBLIC_ENDPOINT = "/login/test";

    private static Stream<Arguments> invalidAuthorizationValues() {
        return Stream.of(
                        "",
                        "   ",
                        TEST_API_TOKEN,
                        "Basic " + TEST_API_TOKEN,
                        "Bearer ")
                .map(Arguments::of);
    }

    private static Stream<Arguments> untrustedApiKeys() {
        return Stream.of(TEST_API_TOKEN + "!",
                        TEST_API_TOKEN + " !",
                        "!" + TEST_API_TOKEN,
                        "not-a-trusted-api-key")
                .map(Arguments::of);
    }

    @Nested
    class AdminEndpoint {

        @Test
        void givenNoAuthentication_thenReturns401() {
            Response response = given()
                    .when()
                    .get(TEST_ADMIN_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.UNAUTHORIZED.value());
            assertThat(response.cookies())
                    .isEmpty();
        }

        @SuppressWarnings("DataFlowIssue")
        @Test
        void givenNoAuthentication_givenLeadingEmptyPathSegment_thenReturns4xx() {
            executeRequest(HttpMethod.GET, "//admin/path", response -> {
                HttpStatus httpStatus = HttpStatus.resolve(response.getCode());
                assertThat(httpStatus.series())
                        .isEqualTo(HttpStatus.Series.CLIENT_ERROR);
                assertThat(response.getHeaders(HttpHeaders.SET_COOKIE))
                        .isEmpty();
            });
        }

        @Test
        void givenNoAuthentication_givenPathHasEncodedCharacters_thenReturns401() {
            executeRequest(HttpMethod.GET, "/%61dmin/test", response -> {
                assertThat(response.getCode())
                        .isEqualTo(HttpStatus.UNAUTHORIZED.value());
                assertThat(response.getHeaders(HttpHeaders.SET_COOKIE))
                        .isEmpty();
            });
        }

        @SuppressWarnings("DataFlowIssue")
        @Test
        void givenNoAuthentication_givenPathNoLeadingSlash_thenReturns4xx() {
            executeRequest(HttpMethod.GET, "admin/test", response -> {
                HttpStatus httpStatus = HttpStatus.resolve(response.getCode());
                assertThat(httpStatus.series())
                        .isEqualTo(HttpStatus.Series.CLIENT_ERROR);
                assertThat(response.getHeaders(HttpHeaders.SET_COOKIE))
                        .isEmpty();
            });
        }

        @ParameterizedTest
        @MethodSource("ee.ria.govsso.session.controller.AuthenticationIntegrationTest#invalidAuthorizationValues")
        void givenInvalidAuthentication_thenReturns401(String authorizationValue) {
            Response response = given()
                    .header(HttpHeaders.AUTHORIZATION, authorizationValue)
                    .when()
                    .get(TEST_ADMIN_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.UNAUTHORIZED.value());
            assertThat(response.cookies())
                    .isEmpty();
        }

        @ParameterizedTest
        @MethodSource("ee.ria.govsso.session.controller.AuthenticationIntegrationTest#untrustedApiKeys")
        void givenUntrustedApiKey_thenReturns401(String apiKey) {
            Response response = given()
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey)
                    .when()
                    .get(TEST_ADMIN_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.UNAUTHORIZED.value());
            assertThat(response.cookies())
                    .isEmpty();
            assertErrorIsLogged("Invalid API key provided.");
        }

        @Test
        void givenValidAuthentication_thenReturnsHandlerResponse() {
            Response response = given()
                    .header(VALID_AUTHENTICATION)
                    .when()
                    .get(TEST_ADMIN_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.OK.value());
            assertThat(response.body().asString())
                    .isEqualTo(OK_RESPONSE);
            assertThat(response.cookies())
                    .isEmpty();
        }
    }

    @Nested
    class PublicEndpoint {

        @Test
        void givenNoAuthentication_thenReturnsHandlerResponse() {
            Response response = given()
                    .when()
                    .get(TEST_PUBLIC_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.OK.value());
            assertThat(response.body().asString())
                    .isEqualTo(OK_RESPONSE);
        }

        @ParameterizedTest
        @MethodSource("ee.ria.govsso.session.controller.AuthenticationIntegrationTest#invalidAuthorizationValues")
        void givenInvalidAuthentication_thenReturnsHandlerResponse(String authorizationValue) {
            Response response = given()
                    .header(HttpHeaders.AUTHORIZATION, authorizationValue)
                    .when()
                    .get(TEST_PUBLIC_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.OK.value());
            assertThat(response.body().asString())
                    .isEqualTo(OK_RESPONSE);
        }

        @ParameterizedTest
        @MethodSource("ee.ria.govsso.session.controller.AuthenticationIntegrationTest#untrustedApiKeys")
        void givenUntrustedApiKey_thenReturnsHandlerResponse(String apiKey) {
            Response response = given()
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey)
                    .when()
                    .get(TEST_PUBLIC_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.OK.value());
            assertThat(response.body().asString())
                    .isEqualTo(OK_RESPONSE);
        }

        @Test
        void givenValidAuthentication_thenReturnsHandlerResponse() {
            Response response = given()
                    .header(VALID_AUTHENTICATION)
                    .when()
                    .get(TEST_PUBLIC_ENDPOINT);

            assertThat(response.statusCode())
                    .isEqualTo(HttpStatus.OK.value());
            assertThat(response.body().asString())
                    .isEqualTo(OK_RESPONSE);
        }
    }

    /* RestAssured sometimes does odd things with request paths, so let's use something lower-level for requests that
     * need odd paths (empty segments, encoded values, missing leading slashes etc.).
     */
    @SneakyThrows
    private void executeRequest(HttpMethod httpMethod, String path, Consumer<ClassicHttpResponse> responseConsumer) {
        HttpClientResponseHandler<?> responseHandler = (response) -> {
            responseConsumer.accept(response);
            return null;
        };
        HttpHost host = new HttpHost("http", "localhost", port);
        try (HttpRequester requester = RequesterBootstrap.bootstrap().create()) {
            BasicClassicHttpRequest request = new BasicClassicHttpRequest(httpMethod.name(), host, path);
            requester.execute(host, request, Timeout.ofSeconds(5), HttpCoreContext.create(), responseHandler);
        }
    }

    @Controller
    static class TestController {

        @GetMapping(TEST_PUBLIC_ENDPOINT)
        public ResponseEntity<String> getTestPublic() {
            return ResponseEntity.ok(OK_RESPONSE);
        }

        @GetMapping(TEST_ADMIN_ENDPOINT)
        public ResponseEntity<String> getTestAdmin() {
            return ResponseEntity.ok(OK_RESPONSE);
        }

    }

}
