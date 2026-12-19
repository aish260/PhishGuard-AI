
package PhishGuard.AI.dto;

import java.util.List;

public class ScanExplanation {

    private final String url;
    private final String result;
    private final int riskScore;
    private final int ruleRisk;
    private final int mlRisk;
    private final int mlLegitimateRisk;
    private final String urlhausStatus;
    private final List<String> reasons;
    private final String recommendation;
    private final String summary;

    public ScanExplanation(
            String url,
            String result,
            int riskScore,
            int ruleRisk,
            int mlRisk,
            int mlLegitimateRisk,
            String urlhausStatus,
            List<String> reasons,
            String recommendation,
            String summary) {

        this.url = url;
        this.result = result;
        this.riskScore = riskScore;
        this.ruleRisk = ruleRisk;
        this.mlRisk = mlRisk;
        this.mlLegitimateRisk = mlLegitimateRisk;
        this.urlhausStatus = urlhausStatus;
        this.reasons = List.copyOf(reasons);
        this.recommendation = recommendation;
        this.summary = summary;
    }

    public String getUrl() {
        return url;
    }

    public String getResult() {
        return result;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public int getRuleRisk() {
        return ruleRisk;
    }

    public int getMlRisk() {
        return mlRisk;
    }

    public int getMlLegitimateRisk() {
        return mlLegitimateRisk;
    }

    public String getUrlhausStatus() {
        return urlhausStatus;
    }

    public List<String> getReasons() {
        return reasons;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public String getSummary() {
        return summary;
    }
}
