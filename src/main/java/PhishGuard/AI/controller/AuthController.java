// TEST


package PhishGuard.AI.controller;

import java.util.Locale;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.server.ResponseStatusException;

import PhishGuard.AI.User;
import PhishGuard.AI.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
@Controller
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthController(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/register")
    public String register() {
        return "register";
    }

    @PostMapping("/register")
    public String createAccount(
            @RequestParam String fullName,
            @RequestParam String email,
            @RequestParam String password,
            @RequestParam String confirmPassword,
            Model model) {

        fullName = fullName.trim();
        email = email.trim().toLowerCase(Locale.ROOT);

        if (fullName.isBlank() || email.isBlank()
                || password.isBlank()) {
            model.addAttribute("error", "Please fill in all fields.");
            return "register";
        }

        if (!password.equals(confirmPassword)) {
            model.addAttribute("error", "Passwords do not match.");
            return "register";
        }

        if (password.length() < 8) {
            model.addAttribute(
                    "error",
                    "Password must contain at least 8 characters."
            );
            return "register";
        }

        if (userRepository.existsByEmail(email)) {
            model.addAttribute(
                    "error",
                    "An account with this email already exists."
            );
            return "register";
        }

        User user = new User(
                fullName,
                email,
                passwordEncoder.encode(password)
        );

        userRepository.save(user);

        return "redirect:/login?registered";
    }

    // Get the profile of the currently logged-in user.
    @GetMapping("/api/profile")
    @ResponseBody
    public Map<String, String> getProfile(
            @AuthenticationPrincipal UserDetails principal) {

        User user = getCurrentUser(principal);

        return Map.of(
                "fullName", user.getFullName(),
                "email", user.getEmail()
        );
    }

    // Update the logged-in user's profile.
    
@PutMapping("/api/profile")
@ResponseBody
public Map<String, String> updateProfile(
        @AuthenticationPrincipal UserDetails principal,
        @RequestBody Map<String, String> request,
        HttpServletRequest httpRequest) {

    User user = getCurrentUser(principal);

    String fullName = request.getOrDefault("fullName", "").trim();
    String email = request.getOrDefault("email", "")
            .trim().toLowerCase(Locale.ROOT);

    if (fullName.isBlank() || email.isBlank()) {
        throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Name and email are required."
        );
    }

    if (!email.equals(user.getEmail())
            && userRepository.existsByEmail(email)) {
        throw new ResponseStatusException(
                HttpStatus.CONFLICT,
                "This email address is already registered."
        );
    }

    user.setFullName(fullName);
    user.setEmail(email);

    userRepository.save(user);

    // Refresh the authenticated user's identity
    Authentication currentAuth =
            SecurityContextHolder.getContext().getAuthentication();

    UserDetails updatedPrincipal =
            org.springframework.security.core.userdetails.User
                    .withUsername(user.getEmail())
                    .password(user.getPassword())
                    .authorities(currentAuth.getAuthorities())
                    .build();

    UsernamePasswordAuthenticationToken updatedAuth =
            new UsernamePasswordAuthenticationToken(
                    updatedPrincipal,
                    currentAuth.getCredentials(),
                    currentAuth.getAuthorities()
            );

    updatedAuth.setDetails(currentAuth.getDetails());

    SecurityContext newContext =
            SecurityContextHolder.createEmptyContext();

    newContext.setAuthentication(updatedAuth);

    SecurityContextHolder.setContext(newContext);

    // Save updated authentication in the existing session
    httpRequest.getSession(true).setAttribute(
            HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
            newContext
    );

    return Map.of(
            "message", "Profile updated successfully.",
            "fullName", user.getFullName(),
            "email", user.getEmail()
    );
}


    // Change the logged-in user's password.
    @PostMapping("/api/profile/change-password")
    @ResponseBody
    public Map<String, String> changePassword(
            @AuthenticationPrincipal UserDetails principal,
            @RequestBody Map<String, String> request) {

        User user = getCurrentUser(principal);

        String currentPassword =
                request.getOrDefault("currentPassword", "");

        String newPassword =
                request.getOrDefault("newPassword", "");

        String confirmPassword =
                request.getOrDefault("confirmPassword", "");

        if (currentPassword.isBlank()
                || newPassword.isBlank()
                || confirmPassword.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Please fill in all password fields."
            );
        }

        if (!passwordEncoder.matches(
                currentPassword, user.getPassword())) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Your current password is incorrect."
            );
        }

        if (newPassword.length() < 8) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "New password must contain at least 8 characters."
            );
        }

        if (!newPassword.equals(confirmPassword)) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "New passwords do not match."
            );
        }

        if (passwordEncoder.matches(
                newPassword, user.getPassword())) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "New password must be different from your current password."
            );
        }

        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        return Map.of(
                "message",
                "Password changed successfully. Please log in again if required."
        );
    }

    private User getCurrentUser(UserDetails principal) {
        if (principal == null) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Please log in."
            );
        }

        return userRepository.findByEmail(principal.getUsername())
                .orElseThrow(() ->
                        new ResponseStatusException(
                                HttpStatus.NOT_FOUND,
                                "User profile not found."
                        ));
    }
    // PROFILE UPDATE TEST
}
// SAVE TEST