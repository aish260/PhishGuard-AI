
package PhishGuard.AI;

import java.time.LocalDateTime;

import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "email_scan_history")
public class EmailScanHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String sender;
    private String subject;
    private int riskScore;
    private String result;
    private LocalDateTime scannedAt;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id")
    private User user;

    public EmailScanHistory() {
    }

    public EmailScanHistory(
            String sender,
            String subject,
            int riskScore,
            String result,
            User user) {

        this.sender = sender;
        this.subject = subject;
        this.riskScore = riskScore;
        this.result = result;
        this.scannedAt = LocalDateTime.now();
        this.user = user;
    }

    public Long getId() {
        return id;
    }

    public String getSender() {
        return sender;
    }

    public String getSubject() {
        return subject;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getResult() {
        return result;
    }

    public LocalDateTime getScannedAt() {
        return scannedAt;
    }

    public User getUser() {
        return user;
    }
}
