
package PhishGuard.AI.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import PhishGuard.AI.ScanHistory;

@Repository
public interface ScanHistoryRepository
        extends JpaRepository<ScanHistory, Long> {

    List<ScanHistory> findAllByUser_IdOrderByScannedAtDesc(Long userId);

    long countByUser_Id(Long userId);

    long countByUser_IdAndResultContaining(Long userId, String result);

    void deleteAllByUser_Id(Long userId);
}
