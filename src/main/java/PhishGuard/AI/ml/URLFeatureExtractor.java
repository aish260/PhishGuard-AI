
package PhishGuard.AI.ml;

import java.net.URI;

public class URLFeatureExtractor {

    public static final String[] FEATURES = {
        "URLLength",
        "DomainLength",
        "IsDomainIP",
        "TLDLength",
        "NoOfSubDomain",
        "HasObfuscation",
        "NoOfObfuscatedChar",
        "ObfuscationRatio",
        "NoOfLettersInURL",
        "LetterRatioInURL",
        "NoOfDegitsInURL",
        "DegitRatioInURL",
        "NoOfEqualsInURL",
        "NoOfQMarkInURL",
        "NoOfAmpersandInURL",
        "NoOfOtherSpecialCharsInURL",
        "SpacialCharRatioInURL",
        "IsHTTPS"
    };

    public static double[] extract(String url) {

        url = url.trim();

        String normalized = url.matches(
            "^[a-zA-Z][a-zA-Z0-9+.-]*://.*"
        ) ? url : "http://" + url;

        String host = "";

        try {
            host = URI.create(normalized).getHost();

            if (host == null) {
                host = "";
            }

        } catch (Exception ignored) {
            host = "";
        }

        host = host.toLowerCase();

        int urlLength = url.length();
        int domainLength = host.length();

        boolean isIP = host.matches(
            "\\d{1,3}(\\.\\d{1,3}){3}"
        );

        String[] parts = host.isEmpty()
            ? new String[0] : host.split("\\.");

        int tldLength = parts.length > 0
            ? parts[parts.length - 1].length() : 0;

        int subdomains = Math.max(0, parts.length - 2);

        int obfuscated = 0;

        for (int i = 0; i < url.length() - 2; i++) {
            if (url.charAt(i) == '%'
                && url.substring(i + 1, i + 3)
                    .matches("[0-9a-fA-F]{2}")) {
                obfuscated++;
            }
        }

        int letters = 0;
        int digits = 0;
        int equals = 0;
        int questions = 0;
        int ampersands = 0;
        int otherSpecial = 0;

        for (char c : url.toCharArray()) {

            if (Character.isLetter(c)) {
                letters++;
            }

            if (Character.isDigit(c)) {
                digits++;
            }

            if (c == '=') equals++;
            if (c == '?') questions++;
            if (c == '&') ampersands++;

            if (!Character.isLetterOrDigit(c)
                && c != '/' && c != '.'
                && c != '-' && c != '_'
                && c != ':' && c != '%'
                && c != '?' && c != '='
                && c != '&' && c != '#') {

                otherSpecial++;
            }
        }

        double safeLength = Math.max(1, urlLength);

        boolean https = url.toLowerCase()
            .startsWith("https://");

        return new double[] {
            urlLength,
            domainLength,
            isIP ? 1 : 0,
            tldLength,
            subdomains,
            obfuscated > 0 ? 1 : 0,
            obfuscated,
            obfuscated / safeLength,
            letters,
            letters / safeLength,
            digits,
            digits / safeLength,
            equals,
            questions,
            ampersands,
            otherSpecial,
            otherSpecial / safeLength,
            https ? 1 : 0
        };
    }
}
