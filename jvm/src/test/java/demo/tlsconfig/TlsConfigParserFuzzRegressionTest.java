package demo.tlsconfig;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.InputStream;

import org.junit.jupiter.api.Test;

/** FUZZ-219: deeply unbalanced input must fail cleanly instead of overflowing the stack. */
class TlsConfigParserFuzzRegressionTest {

    @Test
    void unclosedCallsAreRejected() throws Exception {
        try (InputStream in = getClass().getResourceAsStream("/fuzz/tls-config/crash-5c1e9a.java")) {
            String input = new String(in.readAllBytes());
            assertThrows(TlsConfigParser.ParseException.class, () -> TlsConfigParser.parse(input));
        }
    }
}
