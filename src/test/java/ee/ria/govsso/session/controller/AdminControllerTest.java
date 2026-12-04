package ee.ria.govsso.session.controller;

import ee.ria.govsso.session.BaseTest;
import lombok.RequiredArgsConstructor;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpStatus;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.Arrays;
import java.util.stream.Stream;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.delete;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static ee.ria.govsso.session.controller.AdminController.ADMIN_SESSIONS_BY_ID_REQUEST_MAPPING;
import static ee.ria.govsso.session.controller.AdminController.ADMIN_SESSIONS_REQUEST_MAPPING;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.springframework.http.MediaType.APPLICATION_JSON_VALUE;

@RequiredArgsConstructor(onConstructor_ = @Autowired)
class AdminControllerTest extends BaseTest {
    protected static final String TEST_SUBJECT = "Isikukood1";
    protected static final String TEST_LOGIN_SESSION_ID = "00000000-0000-0000-0000-111111111111";
    private final ObjectMapper objectMapper;

    private static Stream<Arguments> invalidStatusCodes() {
        return Arrays.stream(HttpStatus.values())
                .filter(s -> s.is4xxClientError() || s.is5xxServerError())
                .map(s -> arguments((s.value())));
    }

    private static Stream<Arguments> subjectNames() {
        return Stream.of(
                Arguments.of(" ", "blank"),
                Arguments.of("x".repeat(256), "length 256")
        );
    }

    @Nested
    class GetBySubject {

        @Test
        void whenAuthenticationMissing_Returns401() {
            given()
                    .pathParam("subject", TEST_SUBJECT)
                    .when()
                    .get(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(401);
        }

        @Test
        void whenConsentSessionsFound_ReturnsSessions(@Value("classpath:__files/mock_responses/admin/admin_sessions_subject.json") Resource expectedResult) throws IOException {
            HYDRA_MOCK_SERVER.stubFor(get(urlEqualTo("/admin/oauth2/auth/sessions/consent?subject=%s&include_expired=partially_expired".formatted(TEST_SUBJECT)))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json; charset=UTF-8")
                            .withBodyFile("mock_responses/mock_sso_oidc_consents_multiple_sessions.json")));
            String expectedMinifiedJson = objectMapper.readValue(expectedResult.getFile(), JsonNode.class).toString();

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .when()
                    .get(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .contentType(APPLICATION_JSON_VALUE)
                    .statusCode(200)
                    .body(equalTo(expectedMinifiedJson));
        }

        @Test
        void whenUserAgentUnknownOrMissing_ReturnsSessionsWithoutOsAndBrowser(@Value("classpath:__files/mock_responses/admin/admin_sessions_subject_unknown_user_agent.json") Resource expectedResult) throws IOException {
            HYDRA_MOCK_SERVER.stubFor(get(urlEqualTo("/admin/oauth2/auth/sessions/consent?subject=%s&include_expired=partially_expired".formatted(TEST_SUBJECT)))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json; charset=UTF-8")
                            .withBodyFile("mock_responses/mock_sso_oidc_consents_unknown_user_agent.json")));
            String expectedMinifiedJson = objectMapper.readValue(expectedResult.getFile(), JsonNode.class).toString();

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .when()
                    .get(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .contentType(APPLICATION_JSON_VALUE)
                    .statusCode(200)
                    .body(equalTo(expectedMinifiedJson));
        }

        @ParameterizedTest(name = "{index} subject={1}")
        @MethodSource("ee.ria.govsso.session.controller.AdminControllerTest#subjectNames")
        void whenInvalidSubjectParameter_ReturnsHttp400(String subject, String subjectLengthDescription) {

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", subject)
                    .when()
                    .get(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .contentType(APPLICATION_JSON_VALUE)
                    .statusCode(400)
                    .body("error", equalTo("USER_INPUT"));

            assertErrorIsLogged("User input exception: getBySubject.subject:");
        }

        @ParameterizedTest
        @MethodSource("ee.ria.govsso.session.controller.AdminControllerTest#invalidStatusCodes")
        void whenGetConsentsReturnsInvalidHttpStatus_ReturnsHttp500(int statusCode) {
            HYDRA_MOCK_SERVER.stubFor(get(urlEqualTo("/admin/oauth2/auth/sessions/consent?subject=%s&include_expired=partially_expired".formatted(TEST_SUBJECT)))
                    .willReturn(aResponse()
                            .withStatus(statusCode)
                            .withHeader("Content-Type", "application/json; charset=UTF-8")
                            .withBodyFile("mock_responses/mock_sso_oidc_consents_multiple_sessions.json")));

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .when()
                    .get(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .contentType(APPLICATION_JSON_VALUE)
                    .statusCode(500)
                    .body("error", equalTo("TECHNICAL_GENERAL"));

            assertErrorIsLogged("SsoException: Failed to fetch Hydra consents list");
        }
    }

    @Nested
    class DeleteBySubject {

        @Test
        void whenAuthenticationMissing_Returns401() {
            given()
                    .pathParam("subject", TEST_SUBJECT)
                    .when()
                    .delete(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(401);
        }

        @Test
        void whenDeleteConsentSuccess_ReturnsHttp204() {
            HYDRA_MOCK_SERVER.stubFor(delete(urlEqualTo("/admin/oauth2/auth/sessions/consent?subject=%s&all=true&trigger_backchannel_logout=true".formatted(TEST_SUBJECT)))
                    .willReturn(aResponse()
                            .withStatus(204)));

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .when()
                    .delete(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(200);
        }

        @ParameterizedTest(name = "{index} subject={1}")
        @MethodSource("ee.ria.govsso.session.controller.AdminControllerTest#subjectNames")
        void whenInvalidSubjectParameter_ReturnsHttp400(String subject, String subjectLengthDescription) {

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", subject)
                    .when()
                    .delete(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(400);

            assertErrorIsLogged("User input exception: deleteBySubject.subject:");
        }

        @ParameterizedTest
        @MethodSource("ee.ria.govsso.session.controller.AdminControllerTest#invalidStatusCodes")
        void whenDeleteConsentsReturnsInvalidHttpStatus_ReturnsHttp500(int statusCode) {
            HYDRA_MOCK_SERVER.stubFor(delete(urlEqualTo("/admin/oauth2/auth/sessions/consent?subject=%s&all=true&trigger_backchannel_logout=true".formatted(TEST_SUBJECT)))
                    .willReturn(aResponse()
                            .withStatus(statusCode)));

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .when()
                    .delete(ADMIN_SESSIONS_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(500);

            assertErrorIsLogged("SsoException: Failed to delete Hydra consent --> %d".formatted(statusCode));
        }

    }

    @Nested
    class DeleteBySubjectSession {

        @Test
        void whenAuthenticationMissing_Returns401() {
            given()
                    .pathParam("subject", TEST_SUBJECT)
                    .pathParam("loginSessionId", TEST_LOGIN_SESSION_ID)
                    .when()
                    .delete(ADMIN_SESSIONS_BY_ID_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(401);
        }

        @Test
        void whenDeleteConsentSuccess_Returns204() {
            HYDRA_MOCK_SERVER.stubFor(delete(urlEqualTo("/admin/oauth2/auth/sessions/consent?subject=%s&login_session_id=%s&all=true&trigger_backchannel_logout=true".formatted(TEST_SUBJECT, TEST_LOGIN_SESSION_ID)))
                    .willReturn(aResponse()
                            .withStatus(204)));

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .pathParam("loginSessionId", TEST_LOGIN_SESSION_ID)
                    .when()
                    .delete(ADMIN_SESSIONS_BY_ID_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(200);
        }

        @ParameterizedTest(name = "{index} subject={1}")
        @MethodSource("ee.ria.govsso.session.controller.AdminControllerTest#subjectNames")
        void whenInvalidSubjectParameter_ReturnsHttp400(String subject, String subjectLengthDescription) {

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", subject)
                    .pathParam("loginSessionId", TEST_LOGIN_SESSION_ID)
                    .when()
                    .delete(ADMIN_SESSIONS_BY_ID_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(400);

            assertErrorIsLogged("User input exception: deleteBySubjectSession.subject:");
        }

        private static Stream<Arguments> invalidSessionIds() {
            return Stream.of(
                    "a".repeat(35),
                    "b".repeat(37),
                    "length-36-contains-invalid-chars-!!!",
                    "length-36-contains-uppercase-chars-A"
            ).map(Arguments::of);
        }

        @ParameterizedTest
        @MethodSource("invalidSessionIds")
        void whenInvalidLoginSessionIdParameter_ReturnsHttp400(String loginSessionId) {
            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .pathParam("loginSessionId", loginSessionId)
                    .when()
                    .delete(ADMIN_SESSIONS_BY_ID_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(400);

            assertErrorIsLogged("User input exception: deleteBySubjectSession.loginSessionId: must match \"^[0-9a-f-]{36}$\"");
        }

        @ParameterizedTest
        @MethodSource("ee.ria.govsso.session.controller.AdminControllerTest#invalidStatusCodes")
        void whenDeleteConsentsReturnsInvalidHttpStatus_ReturnsHttp500(int statusCode) {
            HYDRA_MOCK_SERVER.stubFor(delete(urlEqualTo("/admin/oauth2/auth/sessions/consent?subject=%s&login_session_id=%s&all=true&trigger_backchannel_logout=true".formatted(TEST_SUBJECT, TEST_LOGIN_SESSION_ID)))
                    .willReturn(aResponse()
                            .withStatus(statusCode)));

            given()
                    .header(VALID_AUTHENTICATION)
                    .pathParam("subject", TEST_SUBJECT)
                    .pathParam("loginSessionId", TEST_LOGIN_SESSION_ID)
                    .when()
                    .delete(ADMIN_SESSIONS_BY_ID_REQUEST_MAPPING)
                    .then()
                    .assertThat()
                    .statusCode(500);

            assertErrorIsLogged("SsoException: Failed to delete Hydra consent --> %d".formatted(statusCode));
        }

    }

    @Test
    void nonExistingEndpoint_ReturnsHttp404() {
        given()
                .header(VALID_AUTHENTICATION)
                .when()
                .get("/non-existing-endpoint")
                .then()
                .assertThat()
                .statusCode(404)
                .body("error", equalTo("USER_INPUT"));
    }
}
