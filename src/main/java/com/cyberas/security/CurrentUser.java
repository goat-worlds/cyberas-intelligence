package com.cyberas.security;

import com.cyberas.auth.User;
import com.cyberas.common.Role;
import jakarta.enterprise.context.RequestScoped;

@RequestScoped
public class CurrentUser {

    private User user;

    public void set(User user) {
        this.user = user;
    }

    public User get() {
        return user;
    }

    public boolean isAuthenticated() {
        return user != null;
    }

    public Role role() {
        return user == null ? null : Role.from(user.role);
    }

    public String email() {
        return user == null ? null : user.email;
    }

    public Long id() {
        return user == null ? null : user.id;
    }
}
