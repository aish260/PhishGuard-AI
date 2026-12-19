
package PhishGuard.AI.dto;

import java.util.List;

public class EmailScanResult {

    private int riskScore;
    private String result;
    private List<String> reasons;
    private List<String> extractedUrls;
    private String recommendation;

    public EmailScanResult(
            int riskScore,
            String result,
            List<String> reasons,
            List<String> extractedUrls,
            String recommendation) {

        this.riskScore = riskScore;
        this.result = result;
        this.reasons = List.copyOf(reasons);
        this.extractedUrls = List.copyOf(extractedUrls);
        this.recommendation = recommendation;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getResult() {
        return result;
    }

    public List<String> getReasons() {
        return reasons;
    }

    public List<String> getExtractedUrls() {
        return extractedUrls;
    }

    public String getRecommendation() {
        return recommendation;
    }
}
