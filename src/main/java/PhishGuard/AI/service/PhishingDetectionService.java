
package PhishGuard.AI.service;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

import PhishGuard.AI.ScanHistory;
import PhishGuard.AI.User;
import PhishGuard.AI.dto.ScanExplanation;
import PhishGuard.AI.ml.URLFeatureExtractor;
import PhishGuard.AI.repository.ScanHistoryRepository;
import jakarta.annotation.PostConstruct;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.core.SerializationHelper;

@Service
public class PhishingDetectionService {

    private final ScanHistoryRepository scanHistoryRepository;

    private RandomForest mlModel;
    private Instances modelHeader;

    private static final String[] FEATURES =
            URLFeatureExtractor.FEATURES;

    private static final String[] SUSPICIOUS_WORDS = {
        "login", "verify", "verification", "secure",
        "account", "update", "password", "bank"
    };

    public PhishingDetectionService(
            ScanHistoryRepository scanHistoryRepository) {
        this.scanHistoryRepository = scanHistoryRepository;
    }

    @PostConstruct
    public void loadModel() {
        try {
            mlModel = (RandomForest) SerializationHelper.read(
                    "ml-model/phishing-model.model"
            );

            ArrayList<Attribute> attributes = new ArrayList<>();

            for (String feature : FEATURES) {
                attributes.add(new Attribute(feature));
            }

            ArrayList<String> labels =
                    new ArrayList<>(Arrays.asList("0", "1"));

            attributes.add(new Attribute("label", labels));

            modelHeader = new Instances(
                    "PhishingURLDataset", attributes, 0
            );

            modelHeader.setClassIndex(
                    modelHeader.numAttributes() - 1
            );

            System.out.println("ML model loaded successfully!");

        } catch (Exception e) {
            mlModel = null;
            modelHeader = null;

            System.err.println(
                    "ML model could not be loaded: " + e.getMessage()
            );
        }
    }

    public String analyzeURL(String url, User user) {
    return analyzeURLWithDetails(url, user).getSummary();
}

    // New detailed analysis for the threat explanation feature.
    public ScanExplanation analyzeURLWithDetails(String url, User user) {

        String lowerURL = url.toLowerCase();

        int ruleRisk = 0;
        List<String> reasons = new ArrayList<>();

        // Check suspicious keywords. Each matched keyword adds 10 points.
        for (String word : SUSPICIOUS_WORDS) {
            if (lowerURL.contains(word)) {
                ruleRisk += 10;
                reasons.add(
                        "Keyword '" + word + "' matched (+10 rule points)."
                );
            }
        }

        // Check for @ symbol.
        if (url.contains("@")) {
            ruleRisk += 25;
            reasons.add(
                    "An @ character was found (+25 rule points). It can make the actual destination harder to identify."
            );
        }

        // Check for an IP address in the URL.
        if (url.matches(".*https?://\\\\d+\\\\.\\\\d+\\\\.\\\\d+\\\\.\\\\d+.*")) {
            ruleRisk += 25;
            reasons.add(
                    "An IPv4 address is used instead of a domain name (+25 rule points)."
            );
        }

        // Check URL length.
        if (url.length() > 100) {
            ruleRisk += 15;
            reasons.add(
                    "The URL is longer than 100 characters (+15 rule points)."
            );
        }

        int uncappedRuleRisk = ruleRisk;
        ruleRisk = Math.min(ruleRisk, 100);

        if (uncappedRuleRisk > 100) {
            reasons.add(
                    "The raw rule score was " + uncappedRuleRisk
                    + " and was capped at 100/100."
            );
        }

        if (reasons.isEmpty()) {
            reasons.add(
                    "No suspicious indicators were detected by the configured rule-based checks."
            );
        }

        // Machine learning prediction.
        int mlRisk = -1;

        if (mlModel != null) {
            try {
                mlRisk = predictMLRisk(url);
            } catch (Exception e) {
                System.err.println(
                        "ML prediction failed: " + e.getMessage()
                );
            }
        }

        // Combine rule-based and ML scores.
        int riskScore = ruleRisk;

        if (mlRisk >= 0) {
            riskScore = (int) Math.round(
                    (ruleRisk * 0.4) + (mlRisk * 0.6)
            );
        }

        // Check URLhaus.
        Boolean urlhausListed = checkURLhaus(url);

        String urlhausStatus;

        if (Boolean.TRUE.equals(urlhausListed)) {
            riskScore = 100;
            urlhausStatus = "Known malicious URL";
            reasons.add(
                    "URLhaus identifies this URL as a known malicious URL."
            );
        } else if (Boolean.FALSE.equals(urlhausListed)) {
            urlhausStatus = "Not listed";
        } else {
            urlhausStatus = "Check unavailable";
        }

        // Explain how the final score was produced.
        if (Boolean.TRUE.equals(urlhausListed)) {
            reasons.add(
                    "Final score: URLhaus confirmed a known malicious URL, "
                    + "so the risk score was raised to 100/100."
            );
        } else if (mlRisk >= 0) {
            reasons.add(
                    "Score calculation: (rule score " + ruleRisk
                    + " × 40%) + (ML phishing estimate " + mlRisk
                    + " × 60%) = " + riskScore + "/100."
            );
        } else {
            reasons.add(
                    "The ML model was unavailable, so the final score uses "
                    + "the rule-based score only: " + riskScore + "/100."
            );
        }

        reasons.add(
                "The HTTPS scheme is displayed as a security observation, "
                + "but it does not add or subtract points in the current scoring rules."
        );

        String result;

if (riskScore < 30) {
    result = "Likely Safe";
} else if (riskScore <= 60) {
    result = "Suspicious";
} else {
    result = "Potential Danger";
}

        if (reasons.isEmpty()) {
            reasons.add(
                    "No suspicious indicators were detected by the configured rule-based checks."
            );
        }

        // Generate safety recommendation.
        String recommendation;

if (Boolean.TRUE.equals(urlhausListed)) {
    recommendation =
            "Avoid visiting this URL. Do not enter passwords, payment details, or personal information.";
} else if (riskScore > 60) {
    recommendation =
            "Treat this URL as dangerous. Avoid visiting it or entering sensitive information.";
} else if (riskScore >= 30) {
    recommendation =
            "This URL has suspicious indicators. Verify the website through its official domain before proceeding.";
} else {
    recommendation =
            "No strong warning was detected by the current checks. Still verify the website address before sharing sensitive information.";
}

        // Save scan under the authenticated user.
ScanHistory scan = new ScanHistory(
        url,
        riskScore,
        result,
        user
);

scanHistoryRepository.save(scan);

        // Preserve the original response format.
        String summary = result + " | Risk Score: "
                + riskScore + "/100";

        if (mlRisk >= 0) {
            summary += " | ML Risk: " + mlRisk + "/100";
        } else {
            summary += " | ML: Unavailable";
        }

        if (Boolean.TRUE.equals(urlhausListed)) {
            summary += " | URLhaus: Known malicious URL";
        } else if (Boolean.FALSE.equals(urlhausListed)) {
            summary += " | URLhaus: Not listed";
        } else {
            summary += " | URLhaus: Check unavailable";
        }

        int mlLegitimateRisk =
                mlRisk >= 0 ? 100 - mlRisk : -1;

        return new ScanExplanation(
                url,
                result,
                riskScore,
                ruleRisk,
                mlRisk,
                mlLegitimateRisk,
                urlhausStatus,
                reasons,
                recommendation,
                summary
        );
    }

    private int predictMLRisk(String url) throws Exception {

        double[] values = extractFeatures(url);

        DenseInstance instance = new DenseInstance(
                1.0, new double[modelHeader.numAttributes()]
        );

        instance.setDataset(modelHeader);

        for (int i = 0; i < values.length; i++) {
            instance.setValue(i, values[i]);
        }

        instance.setMissing(modelHeader.classIndex());

        double[] probabilities =
                mlModel.distributionForInstance(instance);

        System.out.println("\n===== ML DIAGNOSTICS =====");
        System.out.println("URL: " + url);
        System.out.println(
                "Class 0 (Phishing): " + probabilities[0]
        );
        System.out.println(
                "Class 1 (Legitimate): " + probabilities[1]
        );

        System.out.println("Feature values:");

        for (int i = 0; i < values.length; i++) {
            System.out.println(
                    URLFeatureExtractor.FEATURES[i]
                    + " = " + values[i]
            );
        }

        System.out.println("==========================");
System.out.println("Class attribute: " + modelHeader.classAttribute().name());

for (int i = 0; i < probabilities.length; i++) {
    System.out.println(
        "Class " + i + " = "
        + modelHeader.classAttribute().value(i)
        + " | Probability = " + probabilities[i]
    );
}
        return (int) Math.round(probabilities[0] * 100);
    }

    private double[] extractFeatures(String url) {
        return URLFeatureExtractor.extract(url);
    }

    private Boolean checkURLhaus(String url) {

        String authKey = System.getenv("URLHAUS_AUTH_KEY");

        if (authKey == null || authKey.isBlank()) {
            return null;
        }

        try {
            String formData = "url=" +
                    URLEncoder.encode(url, StandardCharsets.UTF_8);

            HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(5))
                    .build();

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(
                            "https://urlhaus-api.abuse.ch/v1/url/"))
                    .timeout(Duration.ofSeconds(10))
                    .header("Auth-Key", authKey)
                    .header("Content-Type",
                            "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(formData))
                    .build();

            HttpResponse<String> response = client.send(
                    request,
                    HttpResponse.BodyHandlers.ofString()
            );

            if (response.statusCode() != 200) {
                return null;
            }

            String body = response.body();

            if (Pattern.compile(
                    "\"query_status\"\\s*:\\s*\"ok\"")
                    .matcher(body).find()) {
                return true;
            }

            if (Pattern.compile(
                    "\"query_status\"\\s*:\\s*\"no_results\"")
                    .matcher(body).find()) {
                return false;
            }

            return null;

        } catch (IOException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }
}
