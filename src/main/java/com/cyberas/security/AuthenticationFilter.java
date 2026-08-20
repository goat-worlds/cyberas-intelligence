package com.cyberas.security;

import com.cyberas.auth.AuthService;
import com.cyberas.auth.User;
import com.cyberas.common.ErrorResponse;
import com.cyberas.common.Role;
import com.cyberas.common.Secured;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.ext.Provider;

import java.security.Principal;
import java.util.Arrays;

/**
 * Enforces JWT authentication and RBAC on resources annotated with {@link Secured}.
 */
@Provider
@Priority(Priorities.AUTHENTICATION)
public class AuthenticationFilter implements ContainerRequestFilter {

    @Context
    ResourceInfo resourceInfo;

    @Inject
    AuthService authService;

    @Inject
    CurrentUser currentUser;

    @Override
    public void filter(ContainerRequestContext requestContext) {
        Secured secured = resolveAnnotation();
        if (secured == null) {
            return;
        }

        String header = requestContext.getHeaderString(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.startsWith("Bearer ")) {
            abort(requestContext, 401, "Authentification requise");
            return;
        }

        User user;
        try {
            String email = authService.validateToken(header);
            user = authService.findByEmail(email);
        } catch (Exception e) {
            abort(requestContext, 401, "Token invalide ou expiré");
            return;
        }
        if (user == null || !"active".equals(user.status)) {
            abort(requestContext, 401, "Compte inactif ou inconnu");
            return;
        }

        Role role = Role.from(user.role);
        Role[] allowed = secured.value();
        if (allowed.length > 0 && Arrays.stream(allowed).noneMatch(r -> r == role || role == Role.ADMIN)) {
            abort(requestContext, 403, "Accès refusé pour le rôle " + role.legacyName());
            return;
        }

        currentUser.set(user);
        requestContext.setSecurityContext(new SecurityContext() {
            @Override
            public Principal getUserPrincipal() {
                return () -> user.email;
            }

            @Override
            public boolean isUserInRole(String r) {
                return Role.from(r) == role;
            }

            @Override
            public boolean isSecure() {
                return "https".equalsIgnoreCase(requestContext.getUriInfo().getRequestUri().getScheme());
            }

            @Override
            public String getAuthenticationScheme() {
                return "Bearer";
            }
        });
    }

    private Secured resolveAnnotation() {
        if (resourceInfo.getResourceMethod() != null
                && resourceInfo.getResourceMethod().isAnnotationPresent(Secured.class)) {
            return resourceInfo.getResourceMethod().getAnnotation(Secured.class);
        }
        if (resourceInfo.getResourceClass() != null
                && resourceInfo.getResourceClass().isAnnotationPresent(Secured.class)) {
            return resourceInfo.getResourceClass().getAnnotation(Secured.class);
        }
        return null;
    }

    private void abort(ContainerRequestContext ctx, int status, String message) {
        ctx.abortWith(Response.status(status).entity(new ErrorResponse(message)).build());
    }
}
