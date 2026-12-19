
package PhishGuard.AI.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import PhishGuard.AI.EmailScanHistory;

public interface EmailScanHistoryRepository
        extends JpaRepository<EmailScanHistory, Long> {

    List<EmailScanHistory> findAllByUser_IdOrderByScannedAtDesc(Long userId);

    long countByUser_Id(Long userId);

    long countByUser_IdAndResultContaining(Long userId, String result);

    void deleteAllByUser_Id(Long userId);
}
