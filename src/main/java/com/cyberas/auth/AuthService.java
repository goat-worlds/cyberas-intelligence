package com.cyberas.auth;

import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.transaction.Transactional;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import com.cyberas.security.PasswordHasher;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

@ApplicationScoped
public class AuthService {

    @Inject
    EntityManager em;

    @Inject
    PasswordHasher passwordHasher;

    /** Signing secret, provided by CYBERAS_JWT_SECRET. Must be at least 32 characters. */
    @ConfigProperty(name = "cyberas.jwt.secret")
    String jwtSecret;

    private static final Logger LOG = Logger.getLogger(AuthService.class);

    @Transactional
    public User createUser(String email, String password, String role) {
        // Check if user already exists
        try {
            em.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
                    .setParameter("email", email)
                    .getSingleResult();
            throw new RuntimeException("Utilisateur déjà existant");
        } catch (NoResultException e) {
            // User doesn't exist, continue
        }

        User user = new User();
        user.email = email;
        user.password = hashPassword(password);
        user.role = role;
        user.status = "email_pending";
        user.createdAt = Instant.now();

        em.persist(user);
        return user;
    }

    @Transactional
    public void saveVerificationCode(long userId, String code) {
        VerificationCode vc = new VerificationCode();
        vc.userId = userId;
        vc.code = code;
        vc.expiresAt = Instant.now().plus(30, ChronoUnit.MINUTES);
        em.persist(vc);
    }

    @Transactional
    public boolean verifyCode(String email, String code) {
        try {
            User user = em.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
                    .setParameter("email", email)
                    .getSingleResult();

            VerificationCode vc = em.createQuery("SELECT vc FROM VerificationCode vc WHERE vc.userId = :userId AND vc.code = :code", VerificationCode.class)
                    .setParameter("userId", user.id)
                    .setParameter("code", code)
                    .getSingleResult();

            if (vc.expiresAt.isBefore(Instant.now())) {
                return false;
            }

            user.status = "active";
            em.merge(user);
            em.remove(vc);
            return true;
        } catch (NoResultException e) {
            return false;
        }
    }

    public boolean validateCredentials(String email, String password) {
        try {
            User user = em.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
                    .setParameter("email", email)
                    .getSingleResult();
            return checkPassword(password, user.password) && "active".equals(user.status);
        } catch (NoResultException e) {
            return false;
        }
    }

    public User findByEmail(String email) {
        try {
            return em.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
                    .setParameter("email", email)
                    .getSingleResult();
        } catch (NoResultException e) {
            return null;
        }
    }

    public String generateToken(String email) {
        SecretKey key = signingKey();
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + 86400000); // 24 hours

        return Jwts.builder()
                .setSubject(email)
                .setIssuedAt(now)
                .setExpiration(expiryDate)
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    public String validateToken(String token) throws Exception {
        if (token.startsWith("Bearer ")) {
            token = token.substring(7);
        }

        SecretKey key = signingKey();
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getSubject();
    }

    public String getUserRole(String email) {
        try {
            User user = em.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
                    .setParameter("email", email)
                    .getSingleResult();
            return user.role;
        } catch (NoResultException e) {
            return null;
        }
    }

    private SecretKey signingKey() {
        if (jwtSecret == null || jwtSecret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException("CYBERAS_JWT_SECRET must be set and at least 32 characters long");
        }
        return Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
    }

    private String hashPassword(String password) {
        return passwordHasher.hash(password);
    }

    private boolean checkPassword(String password, String hash) {
        return passwordHasher.verify(password, hash);
    }
}
