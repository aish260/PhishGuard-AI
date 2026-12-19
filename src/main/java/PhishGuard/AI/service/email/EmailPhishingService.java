
package PhishGuard.AI.service.email;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

import PhishGuard.AI.dto.EmailScanRequest;
import PhishGuard.AI.dto.EmailScanResult;

@Service
public class EmailPhishingService {

    private static final String[] URGENT_WORDS = {
        "urgent", "immediately", "act now",
        "account suspended", "account blocked",
        "limited time", "final warning"
    };

    private static final String[] SENSITIVE_WORDS = {
        "password", "otp", "one-time password",
        "bank details", "credit card",
        "debit card", "pin number", "cvv"
    };

    private static final String[] FINANCIAL_WORDS = {
        "payment required", "claim your prize",
        "won a prize", "free money",
        "transfer money", "refund pending"
    };

    private static final Pattern URL_PATTERN =
        Pattern.compile("https?://[^\\s<>\"']+",
                Pattern.CASE_INSENSITIVE);

    public EmailScanResult analyzeEmail(EmailScanRequest request) {

        String sender = safe(request.getSender()).toLowerCase();
        String subject = safe(request.getSubject()).toLowerCase();
        String body = safe(request.getBody()).toLowerCase();

        String content = subject + " " + body;

        int riskScore = 0;
        List<String> reasons = new ArrayList<>();
        List<String> urls = new ArrayList<>();

        // Check urgent language.
        for (String word : URGENT_WORDS) {
            if (content.contains(word)) {
                riskScore += 10;
                reasons.add(
                    "Urgency indicator detected: '" + word
                    + "' (+10 points)."
                );
            }
        }

        // Check requests for sensitive information.
        for (String word : SENSITIVE_WORDS) {
            if (content.contains(word)) {
                riskScore += 15;
                reasons.add(
                    "Sensitive-information term detected: '"
                    + word + "' (+15 points)."
                );
            }
        }

        // Check financial bait.
        for (String word : FINANCIAL_WORDS) {
            if (content.contains(word)) {
                riskScore += 15;
                reasons.add(
                    "Possible financial bait detected: '"
                    + word + "' (+15 points)."
                );
            }
        }

        // Extract links.
        Matcher matcher = URL_PATTERN.matcher(
            safe(request.getBody())
        );

        while (matcher.find()) {
            String foundUrl = matcher.group();

            while (foundUrl.matches(".*[.,!?;:]$")) {
                foundUrl = foundUrl.substring(
                    0, foundUrl.length() - 1
                );
            }

            if (!urls.contains(foundUrl)) {
                urls.add(foundUrl);
            }
        }

        if (!urls.isEmpty()) {
            riskScore += 10;
            reasons.add(
                "The email contains " + urls.size()
                + " link(s). Verify their destinations before opening (+10 points)."
            );
        }

        // Check shortened links.
        for (String url : urls) {
            if (url.matches(
                "(?i)^https?://(bit\\.ly|tinyurl\\.com|t\\.co|"
                + "is\\.gd|cutt\\.ly)/.*"
            )) {
                riskScore += 15;
                reasons.add(
                    "A shortened URL was detected. Its final destination "
                    + "is not immediately visible (+15 points)."
                );
                break;
            }
        }

        // Basic sender warning.
        if (sender.contains("@") &&
                (sender.contains("no-reply") ||
                 sender.contains("support") ||
                 sender.contains("security"))) {

            reasons.add(
                "The sender uses a common service-style name. "
                + "Verify the actual email domain independently."
            );
        }

        riskScore = Math.min(riskScore, 100);

        if (reasons.isEmpty()) {
            reasons.add(
                "No configured suspicious email indicators were detected."
            );
        }

        String result;
        String recommendation;

        if (riskScore >= 50) {
            result = "Potential Phishing";
            recommendation =
                "Treat this email with caution. Do not open suspicious "
                + "links or share passwords, OTPs or financial information.";
        } else if (riskScore >= 25) {
            result = "Suspicious Email";
            recommendation =
                "Review the sender and links carefully. Verify unexpected "
                + "requests through an official communication channel.";
        } else {
            result = "No Strong Warning Detected";
            recommendation =
                "The configured checks found few warning signs. "
                + "This does not guarantee that the email is genuine.";
        }

        return new EmailScanResult(
            riskScore,
            result,
            reasons,
            urls,
            recommendation
        );
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }
}
