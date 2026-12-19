package PhishGuard.AI;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication(scanBasePackages = "PhishGuard")
public class PhishguardAiApplication {

    public static void main(String[] args) {
        SpringApplication.run(PhishguardAiApplication.class, args);
    }
}