package com.re.ss19.security;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.concurrent.TimeUnit;

public class InsecureTokenService {

    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private SecretKey getSigningKey() {
        String envKey = System.getenv("JWT_SECRET_KEY");
        if (envKey == null || envKey.length() < 32) {
            throw new IllegalStateException(
                "JWT_SECRET_KEY must be set and at least 32 characters. Current: " +
                (envKey == null ? "null" : envKey.length() + " chars")
            );
        }
        return Keys.hmacShaKeyFor(envKey.getBytes(StandardCharsets.UTF_8));
    }

    public String generateAccessToken(String username) {
        long expMs = TimeUnit.MINUTES.toMillis(ACCESS_TOKEN_EXPIRATION_MINUTES);
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expMs);
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(now)
                .setExpiration(expiryDate)
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token);
            return true;
        } catch (ExpiredJwtException e) {
            System.out.println("Token expired: " + e.getMessage());
            return false;
        } catch (SignatureException e) {
            System.out.println("Invalid signature: " + e.getMessage());
            return false;
        } catch (Exception e) {
            System.out.println("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        InsecureTokenService service = new InsecureTokenService();
        String username = "testUser";

        String validToken = service.generateAccessToken(username);
        System.out.println("=== Valid Token ===");
        System.out.println("Token: " + validToken);
        System.out.println("Status: " + (service.validateToken(validToken) ? "VALID" : "INVALID"));

        System.out.println();
        System.out.println("=== Attacker tries to forge token with wrong secret key ===");
        String attackerKey = "AnEasilyGuessedKeyThatIsDifferent12345";
        SecretKey wrongKey = Keys.hmacShaKeyFor(attackerKey.getBytes(StandardCharsets.UTF_8));
        String forgedToken = Jwts.builder()
                .setSubject("admin")
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(15)))
                .signWith(wrongKey, SignatureAlgorithm.HS256)
                .compact();
        System.out.println("Forged Token: " + forgedToken);
        System.out.println("Forged Token validated: " + (service.validateToken(forgedToken) ? "ACCEPTED (BUG!)" : "REJECTED"));

        System.out.println();
        System.out.println("=== Token expiration test (15 minutes) ===");
        long expMs = TimeUnit.MINUTES.toMillis(ACCESS_TOKEN_EXPIRATION_MINUTES);
        System.out.println("Expiration time: " + expMs + " ms = " + ACCESS_TOKEN_EXPIRATION_MINUTES + " minutes");
        System.out.println("Demo complete. Token will expire after 15 minutes.");
    }
}
