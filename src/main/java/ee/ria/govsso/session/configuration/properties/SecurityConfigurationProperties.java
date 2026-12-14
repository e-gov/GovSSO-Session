package ee.ria.govsso.session.configuration.properties;

import ee.ria.govsso.session.logging.LogbackFieldValueMasker;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Value;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.lang3.StringUtils;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

@Slf4j
@Value
@Validated
@ConfigurationProperties(prefix = "govsso.security")
public class SecurityConfigurationProperties {
    public static final String DEFAULT_CONTENT_SECURITY_POLICY = "connect-src 'self'; " +
            "default-src 'none'; " +
            "font-src 'self'; " +
            "img-src 'self' data:; " +
            "script-src 'self'; " +
            "style-src 'self'; " +
            "base-uri 'none'; " +
            "frame-ancestors 'none'; " +
            "block-all-mixed-content";

    @Size(min = 32, message = "Cookie signing secret must be at least 256 bits (32 characters) long")
    String cookieSigningSecret;

    @NotBlank
    String contentSecurityPolicy;

    @Min(value = -1)
    int cookieMaxAgeSeconds;

    Set<String> maskedFieldNames;

    List<byte[]> trustedApiKeyHashes;

    public SecurityConfigurationProperties(
            @DefaultValue(DEFAULT_CONTENT_SECURITY_POLICY) String contentSecurityPolicy,
            String cookieSigningSecret,
            @DefaultValue("3600") int cookieMaxAgeSeconds,
            Set<String> maskedFieldNames,
            List<String> trustedApiKeyHashes) {
        this.contentSecurityPolicy = contentSecurityPolicy;
        this.cookieSigningSecret = cookieSigningSecret;
        this.cookieMaxAgeSeconds = cookieMaxAgeSeconds;

        this.maskedFieldNames = maskedFieldNames;
        this.trustedApiKeyHashes = parseTrustedApiKeyHashes(trustedApiKeyHashes);
        if (maskedFieldNames != null && !maskedFieldNames.isEmpty()) {
            LogbackFieldValueMasker.MASKED_FIELD_NAMES = maskedFieldNames;
        }
    }

    private List<byte[]> parseTrustedApiKeyHashes(List<String> configuredValue) {
        if (configuredValue == null || configuredValue.isEmpty()) {
            log.error("No trusted API key hashes configured, API endpoints will be unaccessable");
            return List.of();
        }
        List<byte[]> result = new ArrayList<>(configuredValue.size());
        for (int i = 0; i < configuredValue.size(); i++) {
            String hashHex = configuredValue.get(i);
            if (StringUtils.isBlank(hashHex)) {
                throw new IllegalArgumentException(
                        "Empty trusted API key hash at index \"%d\"string".formatted(i));
            }
            try {
                result.add(Hex.decodeHex(hashHex));
            } catch (DecoderException e) {
                throw new IllegalArgumentException(
                        "Failed to parse trusted API key hash at index \"%d\"".formatted(i), e);

            }
        }
        return result;
    }
}
