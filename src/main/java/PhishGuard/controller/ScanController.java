
package PhishGuard.controller;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import PhishGuard.AI.EmailScanHistory;
import PhishGuard.AI.ScanHistory;
import PhishGuard.AI.User;
import PhishGuard.AI.dto.EmailScanRequest;
import PhishGuard.AI.dto.EmailScanResult;
import PhishGuard.AI.dto.ScanExplanation;
import PhishGuard.AI.repository.EmailScanHistoryRepository;
import PhishGuard.AI.repository.ScanHistoryRepository;
import PhishGuard.AI.repository.UserRepository;
import PhishGuard.AI.service.PhishingDetectionService;
import PhishGuard.AI.service.email.EmailPhishingService;
@RestController
@RequestMapping("/api")
public class ScanController {

    private final PhishingDetectionService detectionService;
    private final ScanHistoryRepository scanHistoryRepository;
    private final EmailScanHistoryRepository emailScanHistoryRepository;
    private final EmailPhishingService emailPhishingService;
    private final UserRepository userRepository;

    public ScanController(
            PhishingDetectionService detectionService,
            ScanHistoryRepository scanHistoryRepository,
            EmailScanHistoryRepository emailScanHistoryRepository,
            EmailPhishingService emailPhishingService,
            UserRepository userRepository) {

        this.detectionService = detectionService;
        this.scanHistoryRepository = scanHistoryRepository;
        this.emailScanHistoryRepository = emailScanHistoryRepository;
        this.emailPhishingService = emailPhishingService;
        this.userRepository = userRepository;
    }

    // Get the currently authenticated application user
    private User getCurrentUser(UserDetails principal) {

        return userRepository.findByEmail(principal.getUsername())
                .orElseThrow(() ->
                    new UsernameNotFoundException("User account not found"));
    }

    // URL scanner
    @PostMapping("/scan")
    public String scanURL(
            @RequestBody String url,
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);

        System.out.println("URL received by backend: " + url);

        return detectionService.analyzeURL(url, user);
    }

    // Detailed URL scanner
    @PostMapping(
        value = "/scan-details",
        consumes = MediaType.TEXT_PLAIN_VALUE,
        produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ScanExplanation scanURLWithDetails(
            @RequestBody String url,
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);

        System.out.println("Detailed scan requested: " + url);

        return detectionService.analyzeURLWithDetails(url, user);
    }

    
    
@PostMapping(
    value = "/scan-email",
    consumes = MediaType.APPLICATION_JSON_VALUE,
    produces = MediaType.APPLICATION_JSON_VALUE
)
public EmailScanResult scanEmail(
        @RequestBody EmailScanRequest request,
        @AuthenticationPrincipal UserDetails principal) {

    User user = getCurrentUser(principal);

    EmailScanResult analysis =
            emailPhishingService.analyzeEmail(request);

    int riskScore = analysis.getRiskScore();

    String verdict;

    if (riskScore < 30) {
        verdict = "Likely Safe";
    } else if (riskScore <= 60) {
        verdict = "Suspicious";
    } else {
        verdict = "Potential Danger";
    }

    EmailScanResult result = new EmailScanResult(
            riskScore,
            verdict,
            analysis.getReasons(),
            analysis.getExtractedUrls(),
            analysis.getRecommendation()
    );

    EmailScanHistory history = new EmailScanHistory(
            request.getSender(),
            request.getSubject(),
            riskScore,
            verdict,
            user
    );

    emailScanHistoryRepository.save(history);

    return result;
}


    // URL-only history - current user's records
    @GetMapping("/history")
    public List<Map<String, Object>> getScanHistory(
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);

        List<Map<String, Object>> history = new ArrayList<>();

        for (ScanHistory scan :
                scanHistoryRepository.findAllByUser_IdOrderByScannedAtDesc(user.getId())) {

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", scan.getId());
            item.put("url", scan.getUrl());
            item.put("riskScore", scan.getRiskScore());
            item.put("result", scan.getResult());
            item.put("scannedAt", scan.getScannedAt());

            history.add(item);
        }

        return history;
    }

    // Combined URL and email history - current user's records
    @GetMapping("/history/all")
    public List<Map<String, Object>> getAllScanHistory(
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);

        List<Map<String, Object>> combined = new ArrayList<>();

        for (ScanHistory scan :
                scanHistoryRepository.findAllByUser_IdOrderByScannedAtDesc(user.getId())) {

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", scan.getId());
            item.put("type", "URL");
            item.put("target", scan.getUrl());
            item.put("sender", null);
            item.put("subject", null);
            item.put("riskScore", scan.getRiskScore());
            item.put("result", scan.getResult());
            item.put("scannedAt", scan.getScannedAt());

            combined.add(item);
        }

        for (EmailScanHistory scan :
                emailScanHistoryRepository.findAllByUser_IdOrderByScannedAtDesc(user.getId())) {

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", scan.getId());
            item.put("type", "EMAIL");
            item.put("target", scan.getSubject());
            item.put("sender", scan.getSender());
            item.put("subject", scan.getSubject());
            item.put("riskScore", scan.getRiskScore());
            item.put("result", scan.getResult());
            item.put("scannedAt", scan.getScannedAt());

            combined.add(item);
        }

        combined.sort(
            Comparator.<Map<String, Object>, LocalDateTime>comparing(
                item -> (LocalDateTime) item.get("scannedAt"),
                Comparator.nullsLast(Comparator.reverseOrder())
            )
        );

        return combined;
    }

    // Clear only the current user's URL history
    @DeleteMapping("/history")
    public String clearURLHistory(
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);

        scanHistoryRepository.deleteAllByUser_Id(user.getId());

        return "Your URL scan history has been cleared successfully!";
    }

    // Clear only the current user's URL and email history
    @Transactional
    @DeleteMapping("/history/all")
    public String clearAllHistory(
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);

        scanHistoryRepository.deleteAllByUser_Id(user.getId());
        emailScanHistoryRepository.deleteAllByUser_Id(user.getId());

        return "Your URL and email scan history has been cleared successfully!";
    }

    // URL-only statistics - current user
    @GetMapping("/stats")
    public Map<String, Long> getStatistics(
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);
        Long userId = user.getId();

        long total = scanHistoryRepository.countByUser_Id(userId);
        long safe = scanHistoryRepository
                .countByUser_IdAndResultContaining(userId, "Likely Safe");
        long phishing = scanHistoryRepository
                .countByUser_IdAndResultContaining(userId, "Potential Phishing");

        return Map.of(
            "totalScans", total,
            "safeScans", safe,
            "phishingScans", phishing
        );
    }

    
@GetMapping("/stats/all")
public Map<String, Long> getAllStatistics(
        @AuthenticationPrincipal UserDetails principal) {

    User user = getCurrentUser(principal);
    Long userId = user.getId();

    long urlTotal = scanHistoryRepository.countByUser_Id(userId);
    long emailTotal = emailScanHistoryRepository.countByUser_Id(userId);

    long safe =
        scanHistoryRepository.countByUser_IdAndResultContaining(userId, "Likely Safe")
        + emailScanHistoryRepository.countByUser_IdAndResultContaining(userId, "Likely Safe");

    long suspicious =
        scanHistoryRepository.countByUser_IdAndResultContaining(userId, "Suspicious")
        + emailScanHistoryRepository.countByUser_IdAndResultContaining(userId, "Suspicious");

    long danger =
        scanHistoryRepository.countByUser_IdAndResultContaining(userId, "Potential Danger")
        + emailScanHistoryRepository.countByUser_IdAndResultContaining(userId, "Potential Danger")
        + scanHistoryRepository.countByUser_IdAndResultContaining(userId, "Potential Phishing")
        + emailScanHistoryRepository.countByUser_IdAndResultContaining(userId, "Potential Phishing");

    return Map.of(
        "totalScans", urlTotal + emailTotal,
        "urlScans", urlTotal,
        "emailScans", emailTotal,
        "safeScans", safe,
        "suspiciousScans", suspicious,
        "potentialDangerScans", danger,
        "phishingScans", danger
    );
}

}
